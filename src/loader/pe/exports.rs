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
    let at = base + u64::from(directory.rva);
    let Some(tables) = export_tables(&program.image, at) else {
        return;
    };

    let names = export_names(&program.image, base, &tables);
    let forwarders = u64::from(directory.rva)..u64::from(directory.rva) + u64::from(directory.size);
    for index in 0..tables.function_count {
        let Some(rva) = program.image.load(base + tables.functions + index * 4, 4) else {
            break;
        };
        if rva == 0 || forwarders.contains(&rva) {
            continue;
        }

        program.add_root(base + rva, RootKind::Export);
        if let Ok(found) = names.binary_search_by_key(&index, |entry| entry.0) {
            program.add_export_name(base + rva, names[found].1.clone());
        }
    }
}

struct ExportTables {
    function_count: u64,
    name_count: u64,
    functions: u64,
    names: u64,
    ordinals: u64,
}

fn export_tables(image: &Image, at: u64) -> Option<ExportTables> {
    let slots = image.file().len() as u64 / 4;
    Some(ExportTables {
        function_count: image.load(at + 20, 4)?.min(slots),
        name_count: image.load(at + 24, 4)?.min(slots),
        functions: image.load(at + 28, 4)?,
        names: image.load(at + 32, 4)?,
        ordinals: image.load(at + 36, 4)?,
    })
}

fn export_names(image: &Image, base: u64, tables: &ExportTables) -> Vec<(u64, String)> {
    let mut names = Vec::new();

    for index in 0..tables.name_count {
        let Some(name_rva) = image.load(base + tables.names + index * 4, 4) else {
            break;
        };
        let Some(function_index) = image.load(base + tables.ordinals + index * 2, 2) else {
            break;
        };
        let raw = image
            .bytes_from(base + name_rva)
            .and_then(|bytes| c_string_at(bytes, 0, LONGEST_NAME));
        names.push((function_index, printable_name(raw.unwrap_or(&[]))));
    }

    names.sort();
    names.dedup_by_key(|entry| entry.0);
    names
}
