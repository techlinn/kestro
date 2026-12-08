use crate::loader::fields::{c_string_at, printable_name};
use crate::loader::image::{Bitness, Image};
use crate::loader::pe::headers::{DIR_DELAY_IMPORT, DIR_IMPORT, PeHeaders};
use crate::loader::program::Import;

const IMPORT_DESCRIPTOR_LEN: u64 = 20;
const DELAY_DESCRIPTOR_LEN: u64 = 32;
const DELAY_USES_RVA: u64 = 1;
const LONGEST_NAME: usize = 512;
const ORDINALS: &str = include_str!("ordinals.txt");

struct ThunkTable {
    module: String,
    lookup: u64,
    slots: u64,
    names: u64,
}

pub(super) fn read_imports(image: &Image, headers: &PeHeaders) -> Vec<Import> {
    let mut imports = Vec::new();

    let mut tables = import_tables(image, headers);
    tables.extend(delay_import_tables(image, headers));
    for table in &tables {
        read_thunks(image, table, &mut imports);
    }

    imports
}

fn import_tables(image: &Image, headers: &PeHeaders) -> Vec<ThunkTable> {
    let directory = headers.directories[DIR_IMPORT];
    let mut tables = Vec::new();
    if directory.rva == 0 {
        return tables;
    }

    let start = headers.va(u64::from(directory.rva));
    tables.extend(
        image
            .table(start, IMPORT_DESCRIPTOR_LEN, u64::MAX)
            .map_while(|at| import_descriptor(image, headers, at)),
    );

    tables
}

fn import_descriptor(image: &Image, headers: &PeHeaders, at: u64) -> Option<ThunkTable> {
    let lookup_rva = image.load(at, 4)?;
    let name_rva = image.load(at + 12, 4)?;
    let slots_rva = image.load(at + 16, 4)?;
    if name_rva == 0 || slots_rva == 0 {
        return None;
    }

    let base = headers.image_base;
    let lookup = if lookup_rva == 0 {
        slots_rva
    } else {
        lookup_rva
    };
    Some(ThunkTable {
        module: module_name(image, base + name_rva),
        lookup: base + lookup,
        slots: base + slots_rva,
        names: base,
    })
}

fn delay_import_tables(image: &Image, headers: &PeHeaders) -> Vec<ThunkTable> {
    let directory = headers.directories[DIR_DELAY_IMPORT];
    let mut tables = Vec::new();
    if directory.rva == 0 {
        return tables;
    }

    let start = headers.va(u64::from(directory.rva));
    let limit = u64::from(directory.size) / DELAY_DESCRIPTOR_LEN;
    tables.extend(
        image
            .table(start, DELAY_DESCRIPTOR_LEN, limit)
            .map_while(|at| delay_descriptor(image, headers, at)),
    );

    tables
}

fn delay_descriptor(image: &Image, headers: &PeHeaders, at: u64) -> Option<ThunkTable> {
    let attributes = image.load(at, 4)?;
    let name = image.load(at + 4, 4)?;
    let slots = image.load(at + 12, 4)?;
    let lookup = image.load(at + 16, 4)?;
    if name == 0 || slots == 0 || lookup == 0 {
        return None;
    }

    let base = if attributes & DELAY_USES_RVA != 0 {
        headers.image_base
    } else {
        0
    };
    Some(ThunkTable {
        module: module_name(image, base + name),
        lookup: base + lookup,
        slots: base + slots,
        names: base,
    })
}

fn module_name(image: &Image, at: u64) -> String {
    let raw = image
        .bytes_from(at)
        .and_then(|bytes| c_string_at(bytes, 0, LONGEST_NAME))
        .unwrap_or(&[]);
    let lower = printable_name(raw).to_ascii_lowercase();
    lower
        .strip_suffix(".dll")
        .map(str::to_string)
        .unwrap_or(lower)
}

fn read_thunks(image: &Image, table: &ThunkTable, imports: &mut Vec<Import>) {
    let width = image.bitness.pointer_bytes();
    let ordinal_flag = match image.bitness {
        Bitness::Bits32 => 1u64 << 31,
        Bitness::Bits64 => 1u64 << 63,
    };

    for at in image.table(table.lookup, width as u64, u64::MAX) {
        let step = at - table.lookup;
        let Some(thunk) = image.bytes_at(at, width).map(thunk_value) else {
            break;
        };
        if thunk == 0 {
            break;
        }

        let function = if thunk & ordinal_flag != 0 {
            ordinal_name(&table.module, thunk & 0xFFFF)
        } else {
            hint_name(image, table.names.saturating_add(thunk))
        };
        imports.push(Import {
            slot: table.slots + step,
            name: format!("{}!{}", table.module, function),
        });
    }
}

fn thunk_value(bytes: &[u8]) -> u64 {
    let mut wide = [0u8; 8];
    wide[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(wide)
}

fn hint_name(image: &Image, thunk: u64) -> String {
    let at = thunk.saturating_add(2);
    let raw = image
        .bytes_from(at)
        .and_then(|bytes| c_string_at(bytes, 0, LONGEST_NAME))
        .unwrap_or(&[]);
    printable_name(raw)
}

pub(crate) fn ordinal_name(module: &str, ordinal: u64) -> String {
    let lower = module.to_ascii_lowercase();
    let module = lower.strip_suffix(".dll").unwrap_or(&lower);
    let wanted = ordinal.to_string();
    ORDINALS
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            Some((fields.next()?, fields.next()?, fields.next()?))
        })
        .find(|&(owner, number, _)| owner == module && number == wanted)
        .map_or_else(|| format!("#{ordinal}"), |(_, _, name)| name.to_string())
}
