use crate::loader::elf::dynamic::{Dynamic, dynamic_symbol, dynamic_symbol_count};
use crate::loader::elf::headers::{ElfHeaders, SECTION_DYNSYM, SECTION_SYMTAB, Section, word_at};
use crate::loader::fields::{c_string_at, printable_name, u8_at, u16_at, u32_at};
use crate::loader::image::Bitness;
use crate::loader::program::{Program, RootKind};

const KIND_OBJECT: u8 = 1;
const KIND_FUNCTION: u8 = 2;
const KIND_IFUNC: u8 = 10;
const LONGEST_NAME: usize = 1024;

pub(super) fn read_symbols(program: &mut Program, headers: &ElfHeaders, dynamic: &Dynamic) {
    let tables: Vec<&Section> = headers
        .sections
        .iter()
        .filter(|section| section.kind == SECTION_SYMTAB || section.kind == SECTION_DYNSYM)
        .collect();
    if tables.is_empty() {
        read_dynamic_symbols(program, dynamic);
        return;
    }

    for table in tables {
        let Some(strings) = headers.sections.get(table.link as usize) else {
            continue;
        };
        read_symbol_section(program, headers.bitness, table, strings);
    }
}

fn read_dynamic_symbols(program: &mut Program, dynamic: &Dynamic) {
    for index in 0..dynamic_symbol_count(&program.image, dynamic) {
        let Some(symbol) = dynamic_symbol(&program.image, dynamic, index) else {
            break;
        };
        if !symbol.defined {
            continue;
        }
        add_symbol(program, symbol.value, symbol.name, symbol.is_function);
    }
}

fn read_symbol_section(
    program: &mut Program,
    bitness: Bitness,
    table: &Section,
    strings: &Section,
) {
    let entry_len: u64 = if bitness == Bitness::Bits64 { 24 } else { 16 };
    let count = table.len.min(program.image.file().len() as u64) / entry_len;

    for index in 0..count {
        let at = table.offset.saturating_add(index * entry_len);
        let Some(at) = usize::try_from(at).ok() else {
            break;
        };
        let Some((address, name, kind)) =
            section_symbol(program.image.file(), bitness, at, strings)
        else {
            continue;
        };

        let is_function = kind == KIND_FUNCTION || kind == KIND_IFUNC;
        if is_function || kind == KIND_OBJECT {
            add_symbol(program, address, name, is_function);
        }
    }
}

fn section_symbol(
    file: &[u8],
    bitness: Bitness,
    at: usize,
    strings: &Section,
) -> Option<(u64, String, u8)> {
    let name_offset = u64::from(u32_at(file, at)?);
    let (info, section, value) = match bitness {
        Bitness::Bits64 => (
            u8_at(file, at + 4)?,
            u16_at(file, at + 6)?,
            word_at(file, bitness, at + 8)?,
        ),
        Bitness::Bits32 => (
            u8_at(file, at + 12)?,
            u16_at(file, at + 14)?,
            word_at(file, bitness, at + 4)?,
        ),
    };
    if section == 0 {
        return None;
    }

    let name_at = usize::try_from(strings.offset.checked_add(name_offset)?).ok()?;
    let raw = c_string_at(file, name_at, LONGEST_NAME)?;
    Some((value, printable_name(raw), info & 0xF))
}

fn add_symbol(program: &mut Program, address: u64, name: String, is_function: bool) {
    if is_function && program.image.is_backed(address) {
        program.add_root(address, RootKind::Symbol);
    }
    program.add_symbol(address, name, is_function);
}
