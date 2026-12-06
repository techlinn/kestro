use std::fmt::Write as _;

use crate::loader::fields::{c_string_at, printable_name, u32_at};
use crate::loader::overview::{
    Anomaly, LayoutRow, Overview, Permissions, counted_noun, entropy, leading_magic, readable,
    runtime_markers,
};
use crate::loader::pe::authenticode::signer;
use crate::loader::pe::headers::{
    CLR_IL_ONLY, DIR_CLR, DIR_DEBUG, DIR_EXPORT, DIR_SECURITY, PAGE, PeHeaders, SECTION_EXECUTE,
    SECTION_HEADER_BYTES, SECTION_WRITE, SECTOR, SectionHeader,
};
use crate::loader::pe::unwind::UnwindIssues;
use crate::loader::pe::version::version_text;
use crate::loader::program::{Program, RootKind};

const SECTION_READ: u32 = 0x4000_0000;
const FILE_DLL: u16 = 0x2000;
const FILE_SYSTEM: u16 = 0x1000;
const DEBUG_CODEVIEW: u64 = 2;
const DEBUG_REPRO: u64 = 16;
const DEBUG_ENTRY_LEN: u64 = 28;
const MOST_DEBUG_ENTRIES: u64 = 64;
const CODEVIEW_RSDS: u32 = 0x5344_5352;
const RICH: u32 = 0x6863_6952;
const DANS: u32 = 0x536E_6144;
const LFANEW: usize = 0x3c;
const SHOWN_BUILDS: usize = 6;
const MOST_EMBEDDED: usize = 8;
const LONGEST_DOS_STUB: usize = 0x1000;
const LONGEST_PATH: usize = 260;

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
    overview.fact("signature", signature(file, headers));
    let version = version_text(&program.image, headers);
    overview.fact("version", version.unwrap_or_else(|| "none".to_string()));
    let (build, repro) = build(headers, program);
    overview.fact("build", build);
    overview.fact("timestamp", timestamp(headers.file_header.timestamp, repro));

    for section in &headers.sections {
        overview.layout.push(section_row(file, headers, section));
    }
    section_anomalies(&mut overview, file, headers);
    header_anomalies(&mut overview, headers);
    rich_anomaly(&mut overview, file, headers);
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
    found.extend(runtime_markers(&program.image));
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

struct Rich {
    entries: Vec<(u32, u32)>,
    key: u32,
    checksum: u32,
}

fn rich_header(file: &[u8], nt_offset: usize) -> Option<Rich> {
    let end = nt_offset.min(file.len());
    let rich = (0x40..end.saturating_sub(4))
        .step_by(4)
        .find(|&at| u32_at(file, at) == Some(RICH))?;
    let key = u32_at(file, rich + 4)?;
    let start = (0x40..rich)
        .step_by(4)
        .rev()
        .find(|&at| u32_at(file, at).map(|word| word ^ key) == Some(DANS))?;
    let entries: Vec<(u32, u32)> = (start + 16..rich)
        .step_by(8)
        .filter_map(|at| Some((u32_at(file, at)? ^ key, u32_at(file, at + 4)? ^ key)))
        .collect();
    let stub = file.get(..start)?;
    let mut checksum = u32::try_from(start).ok()?;
    for (at, &byte) in stub.iter().enumerate() {
        let skipped = (LFANEW..LFANEW + 4).contains(&at);
        let turn = u32::try_from(at % 32).ok()?;
        if !skipped {
            checksum = checksum.wrapping_add(u32::from(byte).rotate_left(turn));
        }
    }
    for &(id, count) in &entries {
        checksum = checksum.wrapping_add(id.rotate_left(count));
    }
    Some(Rich {
        entries,
        key,
        checksum,
    })
}

fn rich_text(rich: &Rich) -> String {
    let mut builds: Vec<u32> = rich.entries.iter().map(|&(id, _)| id & 0xffff).collect();
    builds.sort_unstable_by(|left, right| right.cmp(left));
    builds.dedup();
    let shown: Vec<String> = builds
        .iter()
        .filter(|&&build| build != 0)
        .take(SHOWN_BUILDS)
        .map(u32::to_string)
        .collect();
    let state = if rich.key == rich.checksum {
        "checksum valid"
    } else {
        "checksum invalid"
    };
    let mut text = format!("Rich header with {} entries, {state}", rich.entries.len());
    if !shown.is_empty() {
        let _ = write!(text, ", tool builds {}", shown.join(" "));
    }
    text
}

fn rich_anomaly(overview: &mut Overview, file: &[u8], headers: &PeHeaders) {
    let Some(rich) = rich_header(file, headers.file_header.nt_offset) else {
        return;
    };
    if rich.key != rich.checksum {
        let text = format!(
            "the Rich header key {:#x} does not match its checksum {:#x}, so the DOS stub or the Rich entries were edited after linking",
            rich.key, rich.checksum
        );
        overview.anomaly("rich-checksum", text);
    }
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
        .and_then(|bytes| c_string_at(bytes, 0, LONGEST_PATH));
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
    if let Some(bits) = entropy(data) {
        let _ = write!(text, ", entropy {bits:.2}");
    }
    let found = embedded(data);
    if !found.is_empty() {
        let places: Vec<String> = found
            .iter()
            .map(|&(kind, at)| format!("{kind} at file offset {:#x}", start + at as u64))
            .collect();
        let _ = write!(text, ", holds {}", places.join(", "));
    }
    text
}

fn embedded(data: &[u8]) -> Vec<(&'static str, usize)> {
    let mut found = Vec::new();
    let mut at = 0;
    while found.len() < MOST_EMBEDDED {
        let Some(step) = data
            .get(at..)
            .and_then(|rest| rest.iter().position(|&byte| byte == b'M' || byte == 0x7f))
        else {
            break;
        };
        at += step;
        if let Some(kind) = executable_at(data, at) {
            found.push((kind, at));
        }
        at += 1;
    }
    found
}

fn executable_at(data: &[u8], at: usize) -> Option<&'static str> {
    let rest = data.get(at..)?;
    if rest.starts_with(b"\x7fELF") {
        let valid = matches!(rest.get(4..7)?, [1 | 2, 1 | 2, 1]);
        return valid.then_some("an ELF");
    }
    if !rest.starts_with(b"MZ") {
        return None;
    }
    let header = usize::try_from(u32_at(rest, LFANEW)?).ok()?;
    let plausible = (0x40..LONGEST_DOS_STUB).contains(&header);
    (plausible && rest.get(header..header + 4)? == b"PE\0\0").then_some("a PE")
}

fn signature(file: &[u8], headers: &PeHeaders) -> String {
    match certificate(file, headers) {
        Some((offset, size)) => {
            let mut text = format!(
                "Authenticode present, not verified: {size} bytes at file offset {offset:#x}"
            );
            if let Some((subject, issuer)) = signer(file, (offset, size)) {
                let _ = write!(text, "; signed by {subject:?}, issued by {issuer:?}");
            }
            text
        }
        None => "none".to_string(),
    }
}

fn build(headers: &PeHeaders, program: &Program) -> (String, bool) {
    let directory = headers.directories[DIR_DEBUG];
    let image = &program.image;
    let (major, minor) = headers.file_header.linker;
    let mut parts = vec![format!("linker {major}.{minor}")];
    if let Some(rich) = rich_header(image.file(), headers.file_header.nt_offset) {
        parts.push(rich_text(&rich));
    }
    let mut repro = false;

    let count = if directory.rva == 0 {
        0
    } else {
        (u64::from(directory.size) / DEBUG_ENTRY_LEN).min(MOST_DEBUG_ENTRIES)
    };
    let start = headers.va(u64::from(directory.rva));
    for entry in image.table(start, DEBUG_ENTRY_LEN, count) {
        match image.load(entry + 12, 4) {
            Some(DEBUG_REPRO) => repro = true,
            Some(DEBUG_CODEVIEW) => parts.extend(pdb_path(program, entry)),
            _ => {}
        }
    }
    (parts.join("; "), repro)
}

fn pdb_path(program: &Program, entry: u64) -> Option<String> {
    let file = program.image.file();
    let offset = usize::try_from(program.image.load(entry + 24, 4)?).ok()?;
    if u32_at(file, offset)? != CODEVIEW_RSDS {
        return None;
    }
    let age = u32_at(file, offset + 20)?;
    let path = c_string_at(file, offset + 24, LONGEST_PATH)?;
    let guid = pdb_guid(file.get(offset + 4..offset + 20)?)?;
    let key = format!("{}{age:X}", guid.replace('-', ""));
    Some(format!(
        "pdb {} (GUID {guid}, age {age}, symbol store key {key})",
        readable(path)
    ))
}

fn pdb_guid(bytes: &[u8]) -> Option<String> {
    let first = u32::from_le_bytes(bytes.get(0..4)?.try_into().ok()?);
    let second = u16::from_le_bytes(bytes.get(4..6)?.try_into().ok()?);
    let third = u16::from_le_bytes(bytes.get(6..8)?.try_into().ok()?);
    let tail = bytes
        .get(8..16)?
        .iter()
        .fold(String::new(), |mut text, byte| {
            let _ = write!(text, "{byte:02X}");
            text
        });
    let (clock, node) = tail.split_at(4);
    Some(format!(
        "{first:08X}-{second:04X}-{third:04X}-{clock}-{node}"
    ))
}

fn timestamp(seconds: u32, repro: bool) -> String {
    if repro {
        return format!("{seconds:#010x}, a hash (reproducible build), not a date");
    }
    if seconds == 0 {
        return "zero".to_string();
    }
    format!("{seconds:#010x} ({})", utc_date(u64::from(seconds)))
}

fn utc_date(seconds: u64) -> String {
    let days = (seconds / 86_400).cast_signed();
    let rest = seconds % 86_400;
    let shifted = days + 719_468; // days from 0000-03-01 to 1970-01-01
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

fn section_row(file: &[u8], headers: &PeHeaders, section: &SectionHeader) -> LayoutRow {
    let flags = section.characteristics;
    let start =
        usize::try_from(section.raw_start()).map_or(file.len(), |start| start.min(file.len()));
    let end = (start + section.raw_size as usize).min(file.len());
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
        entropy: entropy(&file[start..end]),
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
