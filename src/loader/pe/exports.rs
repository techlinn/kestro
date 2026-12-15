use std::collections::HashSet;

use crate::loader::fields::{c_string_at, printable_name};
use crate::loader::image::Image;
use crate::loader::pe::headers::{DIR_EXPORT, PeHeaders};
use crate::loader::program::{Program, RootKind};

const LONGEST_NAME: usize = 512;

pub(super) fn read_exports(program: &mut Program, headers: &PeHeaders) {
    let directory = headers.directories[DIR_EXPORT];
    if directory.rva == 0 {
        return;
    }
    let base = headers.image_base;
    let at = headers.va(u64::from(directory.rva));
    let Some(tables) = export_tables(&program.image, at) else {
        return;
    };

    let names = export_names(program, base, &tables);
    let forwarders = u64::from(directory.rva)..u64::from(directory.rva) + u64::from(directory.size);
    let image = &program.image;
    let rvas: Vec<u64> = image
        .table(base + tables.functions, 4, tables.function_count)
        .filter_map(|at| image.load(at, 4))
        .collect();
    let with_name: HashSet<u64> = names
        .iter()
        .filter_map(|entry| rvas.get(usize::try_from(entry.0).ok()?).copied())
        .collect();
    for (index, rva) in (0u64..).zip(rvas.iter().copied()) {
        if rva == 0 || forwarders.contains(&rva) {
            continue;
        }

        program.add_root(base + rva, RootKind::Export);
        if let Ok(found) = names.binary_search_by_key(&index, |entry| entry.0) {
            program.add_export_name(base + rva, &names[found].1);
        } else if !with_name.contains(&rva) {
            let ordinal = tables.ordinal_base.saturating_add(index);
            program.add_export_name(base + rva, &format!("Ordinal_{ordinal}"));
        }
    }
}

struct ExportTables {
    ordinal_base: u64,
    function_count: u64,
    name_count: u64,
    functions: u64,
    names: u64,
    ordinals: u64,
}

fn export_tables(image: &Image, at: u64) -> Option<ExportTables> {
    let slots = image.file().len() as u64 / 4;
    Some(ExportTables {
        ordinal_base: image.load(at + 16, 4)?,
        function_count: image.load(at + 20, 4)?.min(slots),
        name_count: image.load(at + 24, 4)?.min(slots),
        functions: image.load(at + 28, 4)?,
        names: image.load(at + 32, 4)?,
        ordinals: image.load(at + 36, 4)?,
    })
}

fn record_name(ranges: &mut Vec<(u64, u64)>, address: u64, len: u64) {
    if let Some((start, size)) = ranges.last_mut()
        && start.checked_add(*size) == Some(address)
    {
        *size += len;
        return;
    }
    ranges.push((address, len));
}

fn export_names(program: &mut Program, base: u64, tables: &ExportTables) -> Vec<(u64, String)> {
    let image = &program.image;
    let mut names = Vec::new();

    let names_at = image.table(base + tables.names, 4, tables.name_count);
    let ordinals_at = image.table(base + tables.ordinals, 2, tables.name_count);
    for (name_at, ordinal_at) in names_at.zip(ordinals_at) {
        let (Some(name_rva), Some(function_index)) =
            (image.load(name_at, 4), image.load(ordinal_at, 2))
        else {
            break;
        };
        let address = base + name_rva;
        let bytes = image.bytes_from(address).unwrap_or_default();
        let raw = c_string_at(bytes, 0, LONGEST_NAME).unwrap_or_default();
        if !raw.is_empty() && bytes.get(raw.len()) == Some(&0) && image.is_executable(address) {
            let len = u64::try_from(raw.len() + 1).unwrap_or_default();
            record_name(&mut program.inline_names, address, len);
        }
        names.push((function_index, printable_name(raw)));
    }

    names.sort();
    names.dedup_by_key(|entry| entry.0);
    names
}
