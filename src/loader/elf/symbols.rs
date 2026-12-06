use std::collections::HashMap;

use crate::loader::elf::dynamic::{Dynamic, dynamic_symbol, dynamic_symbol_count};
use crate::loader::elf::headers::{
    ElfHeaders, SECTION_ALLOC, SECTION_DYNSYM, SECTION_SYMTAB, Section, TYPE_OBJECT, word_at,
};
use crate::loader::fields::{c_string_at, printable_name, u8_at, u16_at, u32_at};
use crate::loader::image::Bitness;
use crate::loader::program::{NameSpan, Program, RANK_LOADER, RANK_TABLE, RootKind};

const SECTION_SYMTAB_SHNDX: u32 = 18;
const KIND_NONE: u8 = 0;
const KIND_OBJECT: u8 = 1;
const KIND_FUNCTION: u8 = 2;
const KIND_IFUNC: u8 = 10;
const LONGEST_NAME: usize = 1024;
const MOST_DISAGREEMENTS: usize = 16;
// reserved indexes below SHN_XINDEX, such as SHN_ABS, name no section
const FIRST_RESERVED: u16 = 0xff00;
const EXTENDED_INDEX: u16 = 0xffff;

pub(super) fn read_symbols(
    program: &mut Program,
    headers: &ElfHeaders,
    dynamic: &Dynamic,
) -> Vec<String> {
    let tables: Vec<(usize, &Section)> = headers
        .sections
        .iter()
        .enumerate()
        .filter(|(_, section)| section.kind == SECTION_SYMTAB || section.kind == SECTION_DYNSYM)
        .collect();
    if tables.is_empty() {
        read_dynamic_symbols(program, dynamic);
        return Vec::new();
    }
    let mut loader_spans = Vec::new();
    let mut table_spans = Vec::new();

    for (index, table) in tables {
        let extended = headers
            .sections
            .iter()
            .find(|section| section.kind == SECTION_SYMTAB_SHNDX && section.link as usize == index);
        let Some(strings) = headers.sections.get(table.link as usize) else {
            continue;
        };
        let found = read_symbol_section(program, headers, (table, extended), strings);
        if table.kind == SECTION_DYNSYM {
            loader_spans.extend(found);
        } else {
            table_spans.extend(found);
        }
    }
    program.merge_duplicates();
    let loader_names: HashMap<&str, u64> = loader_spans
        .iter()
        .map(|&(span, address)| (program.name_text(span), address))
        .collect();
    let table_names: Vec<(&str, u64)> = table_spans
        .iter()
        .map(|&(span, address)| (program.name_text(span), address))
        .collect();
    disagreements(&loader_names, &table_names)
}

fn disagreements(loader_names: &HashMap<&str, u64>, table_names: &[(&str, u64)]) -> Vec<String> {
    let mut found: Vec<String> = table_names
        .iter()
        .filter_map(|&(name, address)| {
            let loader = *loader_names.get(name)?;
            (loader != address).then(|| {
                format!("{name} is at {loader:#x} in .dynsym and {address:#x} in .symtab; the loader uses .dynsym")
            })
        })
        .collect();
    found.sort();
    found.dedup();
    found.truncate(MOST_DISAGREEMENTS);
    found
}

fn read_dynamic_symbols(program: &mut Program, dynamic: &Dynamic) {
    for index in 0..dynamic_symbol_count(&program.image, dynamic) {
        let Some(symbol) = dynamic_symbol(&program.image, dynamic, index) else {
            break;
        };
        if !symbol.defined {
            continue;
        }
        let name = printable_name(symbol.name);
        let (value, is_function) = (symbol.value, symbol.is_function);
        if is_function && program.image.is_backed(value) {
            program.add_root(value, RootKind::Symbol);
        }
        program.add_ranked_symbol(value, &name, (is_function, None), RANK_LOADER);
    }
}

fn read_symbol_section(
    program: &mut Program,
    headers: &ElfHeaders,
    (table, extended): (&Section, Option<&Section>),
    strings: &Section,
) -> Vec<(NameSpan, u64)> {
    let bitness = headers.layout;
    let rank = if table.kind == SECTION_DYNSYM {
        RANK_LOADER
    } else {
        RANK_TABLE
    };
    let mut found = Vec::new();
    let entry_len: u64 = if bitness == Bitness::Bits64 { 24 } else { 16 };
    let count = table.len.min(program.image.file().len() as u64) / entry_len;

    for index in 0..count {
        let at = table.offset.saturating_add(index * entry_len);
        let Some(at) = usize::try_from(at).ok() else {
            break;
        };
        let Some(TableSymbol {
            value: address,
            name: (name_at, name_len),
            kind,
            size,
            section,
        }) = section_symbol(program.image.file(), bitness, at, strings)
        else {
            continue;
        };
        let Some(base) = allocated(program.image.file(), headers, extended, index, section) else {
            continue;
        };
        let address = if headers.ident.kind == TYPE_OBJECT {
            base.wrapping_add(address)
        } else {
            address
        };

        let is_function = kind == KIND_FUNCTION || kind == KIND_IFUNC;
        if kind == KIND_IFUNC {
            program.resolvers.push(address);
        }
        let dotted = program.image.file().get(name_at) == Some(&b'.');
        let label = kind == KIND_NONE && !dotted;
        if !(is_function || kind == KIND_OBJECT || label) {
            continue;
        }
        let Some(name) = program.store_file_text(name_at, name_len) else {
            continue;
        };
        found.push((name, address));
        add_symbol(program, address, name, (is_function, size), rank);
    }
    found
}

fn allocated(
    file: &[u8],
    headers: &ElfHeaders,
    extended: Option<&Section>,
    index: u64,
    section: u16,
) -> Option<u64> {
    let section = match (section, extended) {
        (EXTENDED_INDEX, Some(extended)) => {
            let at = extended.offset.saturating_add(index * 4);
            usize::try_from(at)
                .ok()
                .and_then(|at| u32_at(file, at))
                .and_then(|real| usize::try_from(real).ok())
                .unwrap_or(0)
        }
        (EXTENDED_INDEX, None) => return None,
        (section, _) => usize::from(section),
    };
    headers
        .sections
        .get(section)
        .filter(|section| section.flags & SECTION_ALLOC != 0)
        .map(|section| section.address)
}

struct TableSymbol {
    value: u64,
    name: (usize, usize),
    kind: u8,
    size: Option<u64>,
    section: u16,
}

fn section_symbol(
    file: &[u8],
    bitness: Bitness,
    at: usize,
    strings: &Section,
) -> Option<TableSymbol> {
    let name_offset = u64::from(u32_at(file, at)?);
    let (info, section, value, size) = match bitness {
        Bitness::Bits64 => (
            u8_at(file, at + 4)?,
            u16_at(file, at + 6)?,
            word_at(file, bitness, at + 8)?,
            word_at(file, bitness, at + 16)?,
        ),
        Bitness::Bits32 => (
            u8_at(file, at + 12)?,
            u16_at(file, at + 14)?,
            word_at(file, bitness, at + 4)?,
            word_at(file, bitness, at + 8)?,
        ),
    };
    if section == 0 || (FIRST_RESERVED..EXTENDED_INDEX).contains(&section) {
        return None;
    }

    let name_at = usize::try_from(strings.offset.checked_add(name_offset)?).ok()?;
    let raw = c_string_at(file, name_at, LONGEST_NAME)?;
    Some(TableSymbol {
        value,
        name: (name_at, raw.len()),
        kind: info & 0xF,
        size: (size > 0).then_some(size),
        section,
    })
}

fn add_symbol(
    program: &mut Program,
    address: u64,
    name: NameSpan,
    (is_function, size): (bool, Option<u64>),
    rank: u8,
) {
    if is_function && program.image.is_backed(address) {
        let end = size.and_then(|size| address.checked_add(size));
        program.add_root_spanning(address, RootKind::Symbol, end);
    }
    program.add_spanned_symbol(address, name, (is_function, size), rank);
}
