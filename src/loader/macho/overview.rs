use std::fmt::Write as _;

use crate::loader::fields::{bytes_at, c_string_at, printable_name, u32_at};
use crate::loader::macho::{MachHeaders, Segment};
use crate::loader::overview::{LayoutRow, Overview, Permissions, counted_noun, entropy};
use crate::loader::program::Program;

const LOAD_DYLIB: [u32; 3] = [0xc, 0x8000_0018, 0x8000_001f];
const SHOWN_LIBRARIES: usize = 8;
const LONGEST_PATH: usize = 1024;

pub(super) fn describe(program: &Program, headers: &MachHeaders) -> Overview {
    let file = program.image.file();
    let mut overview = Overview::new(file.len(), kind(headers), "segments");
    let entry = program
        .entry
        .map_or_else(|| "none".to_string(), |entry| format!("{entry:#x}"));
    overview.fact("entry", entry);
    overview.fact("libraries", libraries(file, headers));
    for segment in &headers.segments {
        overview.layout.push(row(file, segment));
    }
    overview
}

fn kind(headers: &MachHeaders) -> String {
    let role = match headers.file_kind {
        2 => "executable",
        6 => "dynamic library",
        8 => "bundle",
        other => return format!("Mach-O 64-bit x86-64, file type {other}"),
    };
    let mut text = format!("Mach-O 64-bit x86-64 {role}");
    if let Some((offset, count)) = headers.fat {
        let arches = counted_noun(u64::from(count), "architecture", "architectures");
        let _ = write!(text, ", slice at {offset:#x} of a fat file with {arches}");
    }
    text
}

pub(super) fn library_names(file: &[u8], headers: &MachHeaders) -> Vec<String> {
    headers
        .commands
        .iter()
        .filter(|command| LOAD_DYLIB.contains(&command.kind))
        .filter_map(|command| {
            let offset = usize::try_from(u32_at(file, command.at + 8)?).ok()?;
            let path = c_string_at(file, command.at.checked_add(offset)?, LONGEST_PATH)?;
            let name = path.rsplit(|&byte| byte == b'/').next().unwrap_or(path);
            Some(printable_name(name))
        })
        .collect()
}

fn libraries(file: &[u8], headers: &MachHeaders) -> String {
    let names = library_names(file, headers);
    if names.is_empty() {
        return "none".to_string();
    }
    let shown: Vec<&str> = names
        .iter()
        .take(SHOWN_LIBRARIES)
        .map(String::as_str)
        .collect();
    format!("{}: {}", names.len(), shown.join(", "))
}

fn row(file: &[u8], segment: &Segment) -> LayoutRow {
    let offset = usize::try_from(segment.offset).unwrap_or(usize::MAX);
    let len = usize::try_from(segment.file_len).unwrap_or(0);
    let bytes = bytes_at(file, offset, len).unwrap_or_default();
    LayoutRow {
        name: segment.name.clone(),
        address: segment.address,
        memory_size: segment.memory_len,
        file_offset: segment.offset,
        file_size: segment.file_len,
        permissions: Permissions {
            read: segment.protection & 1 != 0,
            write: segment.protection & 2 != 0,
            execute: segment.protection & 4 != 0,
        },
        entropy: entropy(bytes),
        note: String::new(),
    }
}
