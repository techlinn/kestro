use crate::loader::elf::dwarf_expression::describe as describe_expression;
use crate::loader::elf::dynamic::Dynamic;
use crate::loader::elf::eh_frame::UnwindExpression;
use crate::loader::elf::headers::{
    ElfHeaders, SECTION_ALLOC, SEGMENT_DYNAMIC, SEGMENT_EXECUTE, SEGMENT_LOAD, SEGMENT_WRITE,
    Section, Segment, ident_mismatch,
};
use crate::loader::elf::mapping::section_name;
use crate::loader::elf::notes::note_facts;
use crate::loader::fields::{bytes_at, printable_name};
use crate::loader::image::Bitness;
use crate::loader::overview::{
    Anomaly, LayoutRow, Overview, Permissions, entropy, leading_magic, quoted, readable,
    runtime_markers,
};
use crate::loader::program::{Program, RootKind};

const SEGMENT_INTERP: u32 = 3;
const SEGMENT_NOTE: u32 = 4;
const SEGMENT_READ: u32 = 4;
const SECTION_NOBITS: u32 = 8;
const SECTION_PROGBITS: u32 = 1;
const SECTION_TLS: u64 = 0x400;
const SECTION_INDEX_ESCAPE: usize = 0xFFFF;
const TAG_NEEDED: u64 = 1;
const PAGE: u64 = 0x1000;
const LONGEST_INTERPRETER: u64 = 4096;
const SHOWN_LIBRARIES: usize = 8;
const SHOWN_EXPRESSIONS: usize = 8;
const LONGEST_COMMENT: usize = 256;

pub(super) fn describe(
    headers: &ElfHeaders,
    dynamic: &Dynamic,
    program: &Program,
    expressions: &[UnwindExpression],
) -> Overview {
    let file = program.image.file();
    let mut overview = Overview::new(file.len(), kind(headers), "segments");

    overview.fact("runtime", runtime(headers, program));
    let entry = entry(headers, &mut overview);
    overview.fact("entry", entry);
    overview.fact("init routines", init_routines(program));
    let interpreter = interpreter(headers, file, &mut overview);
    overview.fact("interpreter", interpreter);
    overview.fact("libraries", libraries(dynamic, program));
    overview.fact("program headers", segment_summary(headers));
    let section_headers = section_headers(headers, file, &mut overview);
    overview.fact("section headers", section_headers);
    overview.fact("build", build(headers, file));
    overview.fact("overlay", overlay(headers, file));
    report_expressions(expressions, program, &mut overview);

    for (index, segment) in headers
        .segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| segment.kind == SEGMENT_LOAD)
    {
        overview
            .layout
            .push(segment_row(index, segment, file, &mut overview.anomalies));
    }
    for text in load_overlaps(headers) {
        overview.anomaly("load-overlap", text);
    }
    if let Some(text) = ident_mismatch(&headers.ident, headers.layout) {
        overview.anomaly("ident", text);
    }
    if let Some((offset, address)) = dynamic.moved {
        overview.anomaly(
            "dynamic",
            format!(
                "PT_DYNAMIC holds other entries at file offset {offset:#x} than at its address {address:#x}; the dynamic linker reads the address"
            ),
        );
    }
    overview
}

fn kind(headers: &ElfHeaders) -> String {
    let width = if headers.layout.bits() == 64 {
        "ELF64"
    } else {
        "ELF32"
    };
    let machine = if headers.ident.machine == 62 {
        "x86-64"
    } else {
        "x86"
    };
    let has_interpreter = headers
        .segments
        .iter()
        .any(|segment| segment.kind == SEGMENT_INTERP);
    let role = match (headers.position_independent, has_interpreter) {
        (false, _) => "executable",
        (true, true) => "PIE executable",
        (true, false) => "shared object or static PIE",
    };
    format!("{width} {machine} {role}")
}

fn runtime(headers: &ElfHeaders, program: &Program) -> String {
    let mut found = runtime_markers(&program.image);
    let table = headers.segment_table;
    let after_table = table
        .offset
        .saturating_add(table.entry_len.saturating_mul(table.count));
    let upx = usize::try_from(after_table)
        .ok()
        .and_then(|at| bytes_at(program.image.file(), at + 4, 4));
    if upx == Some(b"UPX!") {
        found.push(format!(
            "UPX: pack header right after the program headers at file offset {after_table:#x}"
        ));
    }
    if found.is_empty() {
        return "native".to_string();
    }
    found.join("; ")
}

fn load_segments(headers: &ElfHeaders) -> impl Iterator<Item = (usize, &Segment)> {
    headers
        .segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| segment.kind == SEGMENT_LOAD)
}

fn entry(headers: &ElfHeaders, overview: &mut Overview) -> String {
    let address = headers.entry;
    let is_library = headers.position_independent
        && !headers
            .segments
            .iter()
            .any(|segment| segment.kind == SEGMENT_INTERP);
    if address == 0 && is_library {
        return "none (shared object)".to_string();
    }

    let containing = load_segments(headers).find(|(_, segment)| {
        (segment.address..segment.address.saturating_add(segment.memory_len)).contains(&address)
    });
    let Some((index, segment)) = containing else {
        let text =
            format!("{address:#x} is outside every loadable segment: nothing is mapped there");
        overview.anomaly("entry-placement", format!("entry point {text}"));
        return text;
    };

    let backed = address - segment.address < segment.file_len;
    let executable = segment.flags & SEGMENT_EXECUTE != 0;
    let place = format!("{address:#x} in LOAD{index}");
    match (backed, executable) {
        (true, true) => format!("{place}: file-backed, executable"),
        (false, _) => {
            let text = format!(
                "{place}, in its zero-filled part: code must be written there before it runs"
            );
            overview.anomaly("entry-placement", format!("entry point {text}"));
            text
        }
        (true, false) => {
            let text = format!(
                "{place}, which is not executable: it runs only for 32-bit x86 files without PT_GNU_STACK"
            );
            overview.anomaly("entry-placement", format!("entry point {text}"));
            text
        }
    }
}

fn report_expressions(
    expressions: &[UnwindExpression],
    program: &Program,
    overview: &mut Overview,
) {
    let pointer = program.image.pointer_width.pointer_bytes();
    for expression in expressions.iter().take(SHOWN_EXPRESSIONS) {
        let text = format!(
            "the unwind table for {:#x} computes {} with a DWARF expression: {}",
            expression.function,
            expression.rule,
            describe_expression(&expression.bytes, pointer)
        );
        overview.anomaly("unwind-expression", text);
    }
    let hidden = expressions.len().saturating_sub(SHOWN_EXPRESSIONS);
    if hidden > 0 {
        let text = format!("{hidden} more unwind table expressions");
        overview.anomaly("unwind-expression", text);
    }
}

fn init_routines(program: &Program) -> String {
    let count = program
        .roots
        .iter()
        .filter(|root| root.kind == RootKind::InitRoutine)
        .count();
    if count == 0 {
        "none".to_string()
    } else {
        count.to_string()
    }
}

fn interpreter(headers: &ElfHeaders, file: &[u8], overview: &mut Overview) -> String {
    let interpreters: Vec<&Segment> = headers
        .segments
        .iter()
        .filter(|segment| segment.kind == SEGMENT_INTERP)
        .collect();
    let Some(first) = interpreters.first() else {
        return "none".to_string();
    };
    if interpreters.len() > 1 {
        overview.anomaly(
            "interpreter",
            format!(
                "{} PT_INTERP headers; the kernel uses only the first",
                interpreters.len()
            ),
        );
    }
    if first.file_len < 2 || first.file_len > LONGEST_INTERPRETER {
        overview.anomaly(
            "interpreter",
            format!(
                "PT_INTERP is {} bytes long: the kernel refuses to run the file",
                first.file_len
            ),
        );
    }

    let bytes = usize::try_from(first.offset)
        .ok()
        .zip(usize::try_from(first.file_len).ok())
        .and_then(|(offset, len)| bytes_at(file, offset, len));
    let Some(bytes) = bytes else {
        overview.anomaly(
            "interpreter",
            "PT_INTERP points outside the file".to_string(),
        );
        return "unreadable".to_string();
    };
    if bytes.last() != Some(&0) {
        overview.anomaly(
            "interpreter",
            "the interpreter path does not end in a zero byte: the kernel refuses to run the file"
                .to_string(),
        );
    }
    quoted(bytes.strip_suffix(&[0]).unwrap_or(bytes))
}

fn libraries(dynamic: &Dynamic, program: &Program) -> String {
    let Some(strings) = dynamic.value(5) else {
        return "none (no dynamic section)".to_string();
    };
    let names: Vec<String> = dynamic
        .values(TAG_NEEDED)
        .filter_map(|offset| program.image.bytes_from(strings.checked_add(offset)?))
        .map(|bytes| printable_name(bytes.split(|&byte| byte == 0).next().unwrap_or(&[])))
        .collect();
    if names.is_empty() {
        return "none".to_string();
    }

    let shown = names
        .iter()
        .take(SHOWN_LIBRARIES)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let more = names.len().saturating_sub(SHOWN_LIBRARIES);
    let rest = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    format!("{}: {shown}{rest}", names.len())
}

fn segment_summary(headers: &ElfHeaders) -> String {
    let mut names: Vec<(String, usize)> = Vec::new();
    for segment in &headers.segments {
        let name = segment_kind(segment.kind);
        let found = names.iter().position(|entry| entry.0 == name);
        match found {
            Some(index) => names[index].1 += 1,
            None => names.push((name, 1)),
        }
    }
    let parts: Vec<String> = names
        .iter()
        .map(|(name, count)| repeated(name, *count))
        .collect();
    parts.join(", ")
}

fn repeated(name: &str, count: usize) -> String {
    if count > 1 {
        format!("{name} x{count}")
    } else {
        name.to_string()
    }
}

fn segment_kind(kind: u32) -> String {
    match kind {
        SEGMENT_LOAD => "LOAD".to_string(),
        SEGMENT_DYNAMIC => "DYNAMIC".to_string(),
        SEGMENT_INTERP => "INTERP".to_string(),
        SEGMENT_NOTE => "NOTE".to_string(),
        6 => "PHDR".to_string(),
        7 => "TLS".to_string(),
        0x6474_E550 => "GNU_EH_FRAME".to_string(),
        0x6474_E551 => "GNU_STACK".to_string(),
        0x6474_E552 => "GNU_RELRO".to_string(),
        0x6474_E553 => "GNU_PROPERTY".to_string(),
        other => format!("{other:#x}"),
    }
}

fn section_headers(headers: &ElfHeaders, file: &[u8], overview: &mut Overview) -> String {
    let table = headers.section_table;
    if table.count == 0 {
        return if table.offset == 0 {
            "none (the kernel never needs them)".to_string()
        } else {
            "count is zero".to_string()
        };
    }

    let entry_len = if headers.layout.bits() == 64 { 64 } else { 40 };
    let table_end = table
        .offset
        .checked_add(table.entry_len.saturating_mul(table.count));
    let names_valid = (headers.section_names as u64) < table.count
        || headers.section_names == SECTION_INDEX_ESCAPE;
    let valid = table.entry_len == entry_len
        && table_end.is_some_and(|end| end <= file.len() as u64)
        && names_valid;
    if !valid {
        let text = format!(
            "section header table ({} entries of {} bytes at file offset {:#x}) is invalid; the kernel ignores it, kestro uses the program headers",
            table.count, table.entry_len, table.offset
        );
        overview.anomaly("section-headers", text);
        return "invalid (ignored)".to_string();
    }

    let disagreeing = headers
        .sections
        .iter()
        .filter(|section| disagrees(headers, section))
        .count();
    if disagreeing > 0 {
        overview.anomaly("sections-disagree", format!("{disagreeing} allocated sections disagree with the program headers; the kernel maps only the program headers"));
    }
    format!(
        "{}, {}",
        table.count,
        if disagreeing == 0 {
            "consistent with the program headers"
        } else {
            "some disagree with the program headers"
        }
    )
}

fn disagrees(headers: &ElfHeaders, section: &Section) -> bool {
    let thread_local_bss = section.kind == SECTION_NOBITS && section.flags & SECTION_TLS != 0;
    if section.flags & SECTION_ALLOC == 0 || thread_local_bss || section.len == 0 {
        return false;
    }
    let containing = load_segments(headers)
        .map(|(_, segment)| segment)
        .find(|segment| {
            section.address >= segment.address
                && section.address.saturating_add(section.len)
                    <= segment.address.saturating_add(segment.memory_len)
        });
    match containing {
        None => true,
        Some(segment) => {
            section.kind == SECTION_PROGBITS
                && section.offset != segment.offset + (section.address - segment.address)
        }
    }
}

fn build(headers: &ElfHeaders, file: &[u8]) -> String {
    let wide = headers.layout == Bitness::Bits64;
    let mut parts = note_facts(headers, file, wide);
    parts.extend(comment(headers, file));
    if parts.is_empty() {
        return "nothing recorded".to_string();
    }
    parts.join("; ")
}

fn comment(headers: &ElfHeaders, file: &[u8]) -> Option<String> {
    let names_at = headers.sections.get(headers.section_names)?.offset;
    let section = headers
        .sections
        .iter()
        .find(|section| section_name(file, names_at, section) == ".comment")?;
    let bytes = bytes_at(
        file,
        usize::try_from(section.offset).ok()?,
        usize::try_from(section.len).ok()?.min(LONGEST_COMMENT),
    )?;
    let texts: Vec<String> = bytes
        .split(|&byte| byte == 0)
        .filter(|text| !text.is_empty())
        .map(readable)
        .collect();
    (!texts.is_empty()).then(|| format!("compiler {}", texts.join(", ")))
}

fn overlay(headers: &ElfHeaders, file: &[u8]) -> String {
    let segment_end = headers
        .segments
        .iter()
        .map(|segment| segment.offset.saturating_add(segment.file_len))
        .max()
        .unwrap_or(0);
    let section_end = headers
        .sections
        .iter()
        .filter(|section| section.kind != SECTION_NOBITS)
        .map(|section| section.offset.saturating_add(section.len))
        .max()
        .unwrap_or(0);
    let table = headers.section_table;
    let table_end = if table.count == 0 {
        0
    } else {
        table
            .offset
            .saturating_add(table.entry_len.saturating_mul(table.count))
    };
    let start = segment_end.max(section_end).max(table_end);
    let Some(data) = usize::try_from(start)
        .ok()
        .and_then(|at| file.get(at..))
        .filter(|data| !data.is_empty())
    else {
        return "none".to_string();
    };

    let entropy = entropy(data)
        .map(|bits| format!(", entropy {bits:.2}"))
        .unwrap_or_default();
    format!(
        "{} bytes at file offset {start:#x}, starts with {}{entropy}",
        data.len(),
        leading_magic(data)
    )
}

fn load_overlaps(headers: &ElfHeaders) -> Vec<String> {
    let loads: Vec<(usize, u64, u64)> = headers
        .segments
        .iter()
        .enumerate()
        .filter(|(_, segment)| segment.kind == SEGMENT_LOAD)
        .map(|(index, segment)| {
            let start = segment.address - segment.address % PAGE;
            let end = segment.address.saturating_add(segment.memory_len);
            (index, start, end.saturating_add(PAGE - 1) / PAGE * PAGE)
        })
        .collect();
    let mut found = Vec::new();
    for (position, &(later, start, end)) in loads.iter().enumerate() {
        let earlier = loads.iter().take(position);
        found.extend(earlier.filter(|entry| entry.1 < end && start < entry.2).map(|entry| {
            let (from, to) = (start.max(entry.1), end.min(entry.2));
            format!("LOAD{later} overlaps LOAD{} in pages {from:#x}..{to:#x}; the kernel maps LOAD{later} later, so its bytes win there", entry.0)
        }));
    }
    found.truncate(16);
    found
}

fn segment_row(
    index: usize,
    segment: &Segment,
    file: &[u8],
    anomalies: &mut Vec<Anomaly>,
) -> LayoutRow {
    let name = format!("LOAD{index}");
    let mut notes = Vec::new();
    if segment.offset.saturating_add(segment.file_len) > file.len() as u64 {
        notes.push("file range past end of file".to_string());
        let text = format!(
            "{name}: file range ends at {:#x}, past the end of the file ({:#x}); touching those pages raises SIGBUS (truncated or crafted)",
            segment.offset.saturating_add(segment.file_len),
            file.len()
        );
        anomalies.push(Anomaly {
            rule: "segment-past-eof",
            text,
        });
    }
    if segment.file_len > segment.memory_len {
        notes.push("file size above memory size".to_string());
        anomalies.push(Anomaly {
            rule: "kernel-refuses",
            text: format!("{name}: p_filesz exceeds p_memsz; the kernel refuses to run the file"),
        });
    }
    if segment.offset % PAGE != segment.address % PAGE {
        notes.push("offset and address not page-congruent".to_string());
        anomalies.push(Anomaly { rule: "kernel-refuses", text: format!("{name}: file offset and address differ modulo the page size; the kernel refuses to map it") });
    }

    let start = usize::try_from(segment.offset)
        .unwrap_or(usize::MAX)
        .min(file.len());
    let end = start
        .saturating_add(usize::try_from(segment.file_len).unwrap_or(usize::MAX))
        .min(file.len());
    LayoutRow {
        name,
        address: segment.address,
        memory_size: segment.memory_len,
        file_offset: segment.offset,
        file_size: segment.file_len,
        permissions: Permissions {
            read: segment.flags & SEGMENT_READ != 0,
            write: segment.flags & SEGMENT_WRITE != 0,
            execute: segment.flags & SEGMENT_EXECUTE != 0,
        },
        entropy: entropy(&file[start..end]),
        note: notes.join("; "),
    }
}
