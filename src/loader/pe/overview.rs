use std::fmt::Write as _;

use crate::loader::fields::{c_string_at, printable_name};
use crate::loader::overview::{
    Anomaly, LayoutRow, Overview, Permissions, counted_noun, leading_magic,
};
use crate::loader::pe::headers::{
    CLR_IL_ONLY, DIR_CLR, DIR_EXPORT, DIR_SECURITY, PAGE, PeHeaders, SECTION_EXECUTE,
    SECTION_HEADER_BYTES, SECTION_WRITE, SECTOR, SectionHeader,
};
use crate::loader::pe::unwind::UnwindIssues;
use crate::loader::program::{Program, RootKind};

const SECTION_READ: u32 = 0x4000_0000;
const FILE_DLL: u16 = 0x2000;
const FILE_SYSTEM: u16 = 0x1000;
const LONGEST_NAME: usize = 260;

pub(super) fn describe(headers: &PeHeaders, program: &Program, unwind: &UnwindIssues) -> Overview {
    let file = program.image.file();
    let mut overview = Overview::new(file.len(), kind(headers), "sections");

    overview.fact("runtime", runtime(headers, program));
    let entry = entry(headers, &mut overview.anomalies);
    overview.fact("entry", entry);
    let tls_callbacks = tls_callbacks(program, &mut overview.anomalies);
    overview.fact("tls callbacks", tls_callbacks);
    overview.fact("imports", imports(program));
    overview.fact("exports", exports(headers, program));
    overview.fact("overlay", overlay(file, headers));

    for section in &headers.sections {
        overview.layout.push(section_row(file, headers, section));
    }
    section_anomalies(&mut overview, file, headers);
    header_anomalies(&mut overview, headers);
    unwind_anomalies(&mut overview, unwind);
    overview
}

fn unwind_anomalies(overview: &mut Overview, unwind: &UnwindIssues) {
    if unwind.unsorted {
        let text = "the exception table is not sorted by address".to_string();
        overview.anomaly("exception-table", text);
    }
    if unwind.overlapping > 0 {
        let text = format!(
            "{} exception table entries overlap the entry before them",
            unwind.overlapping
        );
        overview.anomaly("exception-table", text);
    }
    if unwind.outside > 0 {
        let text = format!(
            "{} exception table entries cover no executable code",
            unwind.outside
        );
        overview.anomaly("exception-table", text);
    }
}

fn kind(headers: &PeHeaders) -> String {
    let file_header = &headers.file_header;
    let width = if headers.bitness.bits() == 64 {
        "PE32+ x86-64"
    } else {
        "PE32 x86"
    };
    let role = match file_header.characteristics {
        flags if flags & FILE_SYSTEM != 0 => "driver",
        flags if flags & FILE_DLL != 0 => "DLL",
        _ => "executable",
    };
    let subsystem = match file_header.subsystem {
        1 => "native",
        2 => "Windows GUI",
        3 => "Windows console",
        9 => "Windows CE GUI",
        10..=13 => "EFI",
        16 => "boot application",
        _ => "unknown subsystem",
    };
    format!("{width} {role}, {subsystem}")
}

fn runtime(headers: &PeHeaders, program: &Program) -> String {
    let mut found = Vec::new();
    found.extend(dotnet(headers, program));
    if headers
        .sections
        .iter()
        .any(|section| section_name(section) == ".managed")
    {
        found.push(".managed section: consistent with .NET NativeAOT".to_string());
    }
    if found.is_empty() {
        return "native".to_string();
    }
    found.join("; ")
}

fn dotnet(headers: &PeHeaders, program: &Program) -> Option<String> {
    let directory = headers.directories[DIR_CLR];
    if directory.rva == 0 {
        return None;
    }
    let flags = program
        .image
        .load(headers.va(u64::from(directory.rva)) + 16, 4);
    Some(match flags {
        Some(flags) if flags & CLR_IL_ONLY != 0 => {
            ".NET IL-only: native code is only the loader stub".to_string()
        }
        Some(_) => ".NET mixed-mode: native code and IL".to_string(),
        None => ".NET (CLR header unreadable)".to_string(),
    })
}

fn section_name(section: &SectionHeader) -> String {
    printable_name(section.name.split(|&byte| byte == 0).next().unwrap_or(&[]))
}

fn has_raw_data(section: &SectionHeader) -> bool {
    section.raw_size > 0 && section.raw_pointer != 0
}

fn is_flat(headers: &PeHeaders) -> bool {
    u64::from(headers.section_alignment) < PAGE
}

fn entry(headers: &PeHeaders, anomalies: &mut Vec<Anomaly>) -> String {
    let rva = u64::from(headers.entry_rva);
    let address = headers.va(rva);
    let is_dll = headers.file_header.characteristics & FILE_DLL != 0;
    if rva == 0 && is_dll {
        return "none (DLL without an entry point)".to_string();
    }
    if is_flat(headers) {
        return format!("{address:#x} in the flat image (whole file mapped read-write-execute)");
    }

    let (text, problem) = entry_placement(headers, rva);
    let text = format!("{address:#x} {text}");
    if let Some(rule) = problem {
        anomalies.push(Anomaly {
            rule,
            text: format!("entry point {text}"),
        });
    }
    text
}

fn entry_placement(headers: &PeHeaders, rva: u64) -> (String, Option<&'static str>) {
    if rva < u64::from(headers.size_of_headers) {
        return (
            "is in the headers: it runs only if the header page is executable".to_string(),
            Some("entry-placement"),
        );
    }
    let containing = headers.sections.iter().enumerate().find(|(_, section)| {
        let start = u64::from(section.virtual_address);
        (start..start + section.mapped_size().next_multiple_of(PAGE)).contains(&rva)
    });
    let Some((index, section)) = containing else {
        return (
            "is outside every section: nothing is mapped there".to_string(),
            Some("entry-placement"),
        );
    };

    let name = section_name(section);
    let backed = rva - u64::from(section.virtual_address)
        < u64::from(section.raw_size).min(section.mapped_size());
    let executable = section.characteristics & SECTION_EXECUTE != 0;
    let last = if index + 1 == headers.sections.len() {
        ", last section"
    } else {
        ""
    };
    match (backed, executable) {
        (true, true) => (format!("in {name}: file-backed, executable{last}"), None),
        (false, _) => (
            format!("in the zero-filled part of {name}: code must be written there before it runs"),
            Some("entry-placement"),
        ),
        (true, false) => (
            format!("in {name}, which is not marked executable"),
            Some("entry-placement"),
        ),
    }
}

fn tls_callbacks(program: &Program, anomalies: &mut Vec<Anomaly>) -> String {
    let callbacks: Vec<u64> = program
        .roots
        .iter()
        .filter(|root| root.kind == RootKind::TlsCallback)
        .map(|root| root.address)
        .collect();
    if callbacks.is_empty() {
        return "none".to_string();
    }

    let mut listed = Vec::new();
    for &callback in &callbacks {
        let region = program.image.region_at(callback);
        let name = region.map_or("unmapped".to_string(), |region| region.name.clone());
        listed.push(format!("{callback:#x} ({name})"));
        if !program.image.is_executable(callback) {
            let text = format!(
                "TLS callback {callback:#x} is not in file-backed executable code ({name})"
            );
            anomalies.push(Anomaly {
                rule: "tls-target",
                text,
            });
        }
    }
    format!("{}: {}", callbacks.len(), listed.join(", "))
}

fn imports(program: &Program) -> String {
    if program.imports.is_empty() {
        return "none".to_string();
    }
    let mut libraries: Vec<&str> = program
        .imports
        .iter()
        .filter_map(|import| import.name.split('!').next())
        .collect();
    libraries.sort_unstable();
    libraries.dedup();
    let by_ordinal = program
        .imports
        .iter()
        .filter(|import| import.name.contains("!#"))
        .count();

    let ordinals = if by_ordinal > 0 {
        format!(", {by_ordinal} by ordinal")
    } else {
        String::new()
    };
    format!(
        "{} from {}{ordinals}",
        counted_noun(program.imports.len() as u64, "function", "functions"),
        counted_noun(libraries.len() as u64, "library", "libraries")
    )
}

fn exports(headers: &PeHeaders, program: &Program) -> String {
    let directory = headers.directories[DIR_EXPORT];
    let image = &program.image;
    let at = headers.va(u64::from(directory.rva));
    let counts = (
        image.load(at + 20, 4),
        image.load(at + 24, 4),
        image.load(at + 12, 4),
    );
    let (Some(functions), Some(named), Some(name_rva)) = counts else {
        return "none".to_string();
    };
    if directory.rva == 0 {
        return "none".to_string();
    }

    let name = image
        .bytes_from(headers.va(name_rva))
        .and_then(|bytes| c_string_at(bytes, 0, LONGEST_NAME));
    let functions_at = headers.va(image.load(at + 28, 4).unwrap_or(0));
    let exported_rvas = image
        .table(functions_at, 4, functions)
        .filter_map(|entry| image.load(entry, 4));
    let range = u64::from(directory.rva)..u64::from(directory.rva) + u64::from(directory.size);
    let forwarded = exported_rvas.filter(|rva| range.contains(rva)).count();
    let dll = name.map_or(String::new(), |name| {
        format!(", module name {}", printable_name(name))
    });
    format!("{functions} ({named} by name, {forwarded} forwarded){dll}")
}

fn overlay_start(file: &[u8], headers: &PeHeaders) -> u64 {
    let sections = headers
        .sections
        .iter()
        .filter(|section| has_raw_data(section));
    let end = sections
        .map(|section| section.raw_start() + section.raw_len())
        .max()
        .unwrap_or(0);
    end.max(u64::from(headers.size_of_headers))
        .min(file.len() as u64)
}

fn certificate(file: &[u8], headers: &PeHeaders) -> Option<(u64, u64)> {
    let directory = headers.directories[DIR_SECURITY];
    let (offset, size) = (u64::from(directory.rva), u64::from(directory.size));
    (directory.rva != 0 && size > 0 && offset.saturating_add(size) <= file.len() as u64)
        .then_some((offset, size))
}

fn overlay(file: &[u8], headers: &PeHeaders) -> String {
    let start = overlay_start(file, headers);
    let size = file.len() as u64 - start;
    if size == 0 {
        return "none".to_string();
    }

    let certificate = certificate(file, headers)
        .filter(|&(offset, size)| offset >= start && offset + size == file.len() as u64);
    let data_end = certificate.map_or(file.len() as u64, |(offset, _)| offset);
    let data = usize::try_from(start)
        .ok()
        .zip(usize::try_from(data_end).ok())
        .and_then(|(from, to)| file.get(from..to))
        .unwrap_or_default();
    let mut text = format!("{size} bytes at file offset {start:#x}");
    match certificate {
        Some((_, signature)) if signature == size => {
            return format!("{text}: the Authenticode signature only");
        }
        Some((_, signature)) => {
            let _ = write!(text, ", of which the last {signature} are the signature");
        }
        None => {}
    }
    if !data.is_empty() {
        let _ = write!(text, ", starts with {}", leading_magic(data));
    }
    text
}

fn section_row(file: &[u8], headers: &PeHeaders, section: &SectionHeader) -> LayoutRow {
    let flags = section.characteristics;
    LayoutRow {
        name: section_name(section),
        address: headers.va(u64::from(section.virtual_address)),
        memory_size: section.mapped_size(),
        file_offset: u64::from(section.raw_pointer),
        file_size: u64::from(section.raw_size),
        permissions: Permissions {
            read: flags & SECTION_READ != 0,
            write: flags & SECTION_WRITE != 0,
            execute: flags & SECTION_EXECUTE != 0,
        },
        note: section_note(file, headers, section),
    }
}

fn section_note(file: &[u8], headers: &PeHeaders, section: &SectionHeader) -> String {
    let mut notes = Vec::new();
    if section.virtual_size == 0 {
        notes.push("virtual size 0, raw size used".to_string());
    }
    if has_raw_data(section)
        && section.raw_start() + section.raw_len() > (file.len() as u64).next_multiple_of(SECTOR)
    {
        notes.push("raw data past end of file".to_string());
    }
    if let Some(unmapped) = never_mapped(headers, section) {
        notes.push(format!("{unmapped} file bytes never mapped"));
    }
    if !is_flat(headers) && section.raw_size > 0 && u64::from(section.raw_pointer) % SECTOR != 0 {
        notes.push(format!("raw pointer read from {:#x}", section.raw_start()));
    }
    if section.raw_size == 0 && section.characteristics & SECTION_EXECUTE != 0 {
        notes.push("executable with no file data".to_string());
    }
    notes.join("; ")
}

fn never_mapped(headers: &PeHeaders, section: &SectionHeader) -> Option<u64> {
    let alignment = u64::from(headers.file_header.file_alignment);
    if section.virtual_size == 0 || !alignment.is_power_of_two() {
        return None;
    }
    let mapped = u64::from(section.virtual_size).next_multiple_of(alignment);
    u64::from(section.raw_size)
        .checked_sub(mapped)
        .filter(|&extra| extra > 0)
}

fn section_anomalies(overview: &mut Overview, file: &[u8], headers: &PeHeaders) {
    let image_end = u64::from(headers.size_of_image).next_multiple_of(PAGE);
    let file_end = (file.len() as u64).next_multiple_of(SECTOR);
    for section in &headers.sections {
        let name = section_name(section);
        let memory_end =
            u64::from(section.virtual_address) + section.mapped_size().next_multiple_of(PAGE);
        let raw_end = section.raw_start() + section.raw_len();
        if has_raw_data(section)
            && (u64::from(section.raw_pointer) >= file.len() as u64 || raw_end > file_end)
        {
            let text = format!(
                "{name}: raw data ends at {raw_end:#x}, past the end of the file ({:#x}); the image cannot be mapped as written",
                file.len()
            );
            overview.anomaly("truncated", text);
        }
        if memory_end > image_end {
            overview.anomaly("past-image-size", format!("{name} ends at RVA {memory_end:#x}, beyond SizeOfImage ({image_end:#x}); the loader refuses it"));
        }
        if let Some(unmapped) = never_mapped(headers, section) {
            overview.anomaly(
                "raw-beyond-virtual",
                format!("{name}: {unmapped} file bytes beyond its virtual size are never mapped"),
            );
        }
    }
    overlap_anomalies(overview, headers);
}

fn overlap_anomalies(overview: &mut Overview, headers: &PeHeaders) {
    let mut memory: Vec<(u64, u64, String)> = headers
        .sections
        .iter()
        .filter(|section| section.mapped_size() > 0)
        .map(|section| {
            (
                u64::from(section.virtual_address),
                section.mapped_size(),
                section_name(section),
            )
        })
        .collect();
    memory.sort();
    for pair in memory.windows(2) {
        if pair[0].0 + pair[0].1 > pair[1].0 {
            overview.anomaly(
                "overlapping-sections",
                format!("{} and {} overlap in memory", pair[0].2, pair[1].2),
            );
        }
    }

    let table_end = section_table_end(headers);
    for section in headers
        .sections
        .iter()
        .filter(|section| has_raw_data(section))
    {
        if section.raw_start() < table_end && !is_flat(headers) {
            let text = format!(
                "{}: file data starts at {:#x}, inside the headers (which end at {table_end:#x})",
                section_name(section),
                section.raw_start()
            );
            overview.anomaly("section-data-in-headers", text);
        }
    }
}

fn section_table_end(headers: &PeHeaders) -> u64 {
    let file_header = &headers.file_header;
    let start = file_header.nt_offset + 4 + 20 + file_header.optional_len;
    (start + SECTION_HEADER_BYTES * headers.sections.len()) as u64
}

fn header_anomalies(overview: &mut Overview, headers: &PeHeaders) {
    let table_end = section_table_end(headers);
    if u64::from(headers.size_of_headers) < table_end {
        let text = format!(
            "SizeOfHeaders ({:#x}) ends before the section table does ({table_end:#x}); the loader maps the table anyway",
            headers.size_of_headers
        );
        overview.anomaly("small-header-size", text);
    }
    if !is_flat(headers) {
        return;
    }
    let matching = headers.file_header.file_alignment == headers.section_alignment
        && headers
            .sections
            .iter()
            .all(|section| section.virtual_address == section.raw_pointer);
    if !matching {
        overview.anomaly("flat-layout", "flat image whose sections do not sit at the same file and memory offsets: it will not load".to_string());
    }
}
