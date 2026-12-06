use std::collections::HashMap;

use crate::loader::fields::{bytes_at, c_string_at, printable_name, u8_at, u16_at, u32_at};
use crate::loader::image::Bitness;
use crate::loader::object::{
    FIRST_ADDRESS, Fixup, ObjectParts, ObjectSymbol, PlacedSection, Relocation, build_object, place,
};
use crate::loader::overview::{LayoutRow, Overview, Permissions, entropy};
use crate::loader::program::{FileFormat, Import, Program, RANK_TABLE, RootKind};

const MACHINE_I386: u16 = 0x14c;
const MACHINE_AMD64: u16 = 0x8664;
const HEADER_LEN: usize = 20;
const SECTION_LEN: usize = 40;
const SYMBOL_LEN: usize = 18;
const RELOCATION_LEN: usize = 10;
const MOST_SECTIONS: u16 = 4096;
const MOST_SYMBOLS: u32 = 4_000_000;
const CODE: u32 = 0x20;
const UNINITIALIZED: u32 = 0x80;
const SKIPPED: u32 = 0x200 | 0x800 | 0x0200_0000;
const EXECUTE: u32 = 0x2000_0000;
const WRITE: u32 = 0x8000_0000;
const MANY_RELOCATIONS: u32 = 0x0100_0000;
const FUNCTION_TYPE: u16 = 0x20;
const EXTERNAL: u8 = 2;
const STATIC: u8 = 3;
const ABSOLUTE: u16 = 0xffff;
const LONGEST_NAME: usize = 1024;

struct CoffSection {
    name: String,
    raw_len: u64,
    raw_at: u64,
    relocations_at: u64,
    relocation_count: u32,
    flags: u32,
    address: u64,
}

pub(super) fn is_coff_object(file: &[u8]) -> bool {
    let (Some(machine), Some(sections), Some(symbols), Some(optional)) = (
        u16_at(file, 0),
        u16_at(file, 2),
        u32_at(file, 8),
        u16_at(file, 16),
    ) else {
        return false;
    };
    let table_end = HEADER_LEN + SECTION_LEN * usize::from(sections);
    [MACHINE_I386, MACHINE_AMD64].contains(&machine)
        && optional == 0
        && (1..=MOST_SECTIONS).contains(&sections)
        && table_end <= file.len()
        && usize::try_from(symbols).is_ok_and(|symbols| symbols <= file.len())
}

pub(super) fn read_coff_object(file: Vec<u8>, describe: bool) -> Program {
    let wide = u16_at(&file, 0) == Some(MACHINE_AMD64);
    let bitness = if wide {
        Bitness::Bits64
    } else {
        Bitness::Bits32
    };
    let mut sections = read_sections(&file);
    let mut next = FIRST_ADDRESS;
    for section in &mut sections {
        if section.flags & SKIPPED == 0 && section.raw_len > 0 {
            section.address = place(&mut next, section.raw_len, alignment(section.flags));
        }
    }
    let symbols = read_symbols(&file, &sections);
    let relocations: Vec<Relocation> = sections
        .iter()
        .flat_map(|section| section_relocations(&file, section, wide))
        .collect();
    let named = named_symbols(&file, &sections);
    let parts = ObjectParts {
        mode: bitness,
        pointer_width: bitness,
        sections: sections
            .iter()
            .filter(|section| section.address != 0)
            .map(placed)
            .collect(),
        relocations,
        symbols,
    };
    let object = build_object(file, &parts);
    let mut program = Program::new(FileFormat::Pe, object.image);
    program.imports.extend(
        object
            .imports
            .into_iter()
            .map(|(slot, name)| Import { slot, name }),
    );
    for (address, name, code) in named {
        if code {
            program.add_root(address, RootKind::Symbol);
        }
        program.add_ranked_symbol(address, &name, (code, None), RANK_TABLE);
    }
    for section in parts.sections.iter().filter(|section| section.code) {
        program.add_root(section.address, RootKind::Symbol);
    }
    if describe {
        program.overview = Some(coff_overview(&program, &parts, wide));
    }
    program
}

fn alignment(flags: u32) -> u64 {
    match (flags >> 20) & 0xf {
        0 => 16,
        power => 1 << (power - 1),
    }
}

fn placed(section: &CoffSection) -> PlacedSection {
    PlacedSection {
        address: section.address,
        offset: section.raw_at,
        len: section.raw_len,
        backed: section.flags & UNINITIALIZED == 0 && section.raw_at != 0,
        name: section.name.clone(),
        code: section.flags & (CODE | EXECUTE) != 0,
        writable: section.flags & WRITE != 0,
    }
}

fn read_sections(file: &[u8]) -> Vec<CoffSection> {
    let count = u16_at(file, 2).unwrap_or(0);
    (0..usize::from(count))
        .filter_map(|index| read_section(file, HEADER_LEN + index * SECTION_LEN))
        .collect()
}

fn read_section(file: &[u8], at: usize) -> Option<CoffSection> {
    let raw = bytes_at(file, at, 8)?;
    let short = &raw[..raw.iter().position(|&byte| byte == 0).unwrap_or(8)];
    let name = match short.strip_prefix(b"/") {
        Some(digits) => long_name(file, digits).unwrap_or_else(|| printable_name(short)),
        None => printable_name(short),
    };
    Some(CoffSection {
        name,
        raw_len: u64::from(u32_at(file, at + 16)?),
        raw_at: u64::from(u32_at(file, at + 20)?),
        relocations_at: u64::from(u32_at(file, at + 24)?),
        relocation_count: u32::from(u16_at(file, at + 32)?),
        flags: u32_at(file, at + 36)?,
        address: 0,
    })
}

fn long_name(file: &[u8], digits: &[u8]) -> Option<String> {
    let offset: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
    let strings = string_table(file)?;
    let raw = c_string_at(file, strings.checked_add(offset)?, LONGEST_NAME)?;
    Some(printable_name(raw))
}

fn string_table(file: &[u8]) -> Option<usize> {
    let symbols = usize::try_from(u32_at(file, 8)?).ok()?;
    let count = usize::try_from(u32_at(file, 12)?.min(MOST_SYMBOLS)).ok()?;
    symbols.checked_add(count * SYMBOL_LEN)
}

fn symbol_name(file: &[u8], at: usize) -> Option<String> {
    let raw = bytes_at(file, at, 8)?;
    if raw[..4] != [0, 0, 0, 0] {
        let end = raw.iter().position(|&byte| byte == 0).unwrap_or(8);
        return Some(printable_name(&raw[..end]));
    }
    let offset = usize::try_from(u32_at(file, at + 4)?).ok()?;
    let strings = string_table(file)?;
    Some(printable_name(c_string_at(
        file,
        strings.checked_add(offset)?,
        LONGEST_NAME,
    )?))
}

fn symbol_records(file: &[u8]) -> Vec<(u64, usize)> {
    let (Some(table), Some(count)) = (u32_at(file, 8), u32_at(file, 12)) else {
        return Vec::new();
    };
    let table = usize::try_from(table).unwrap_or(usize::MAX);
    let count = u64::from(count.min(MOST_SYMBOLS));
    let mut records = Vec::new();
    let mut index = 0;
    while index < count {
        let at = table.saturating_add(usize::try_from(index).unwrap_or(0) * SYMBOL_LEN);
        let Some(aux) = u8_at(file, at + 17) else {
            break;
        };
        records.push((index, at));
        index += 1 + u64::from(aux);
    }
    records
}

enum Resolved {
    Undefined,
    At(u64),
    Unknown,
}

fn symbol_value(file: &[u8], at: usize, sections: &[CoffSection]) -> Resolved {
    let (Some(value), Some(section)) = (u32_at(file, at + 8), u16_at(file, at + 12)) else {
        return Resolved::Unknown;
    };
    let value = u64::from(value);
    match section {
        0 => Resolved::Undefined,
        ABSOLUTE => Resolved::At(value),
        number => usize::from(number)
            .checked_sub(1)
            .and_then(|index| sections.get(index))
            .filter(|section| section.address != 0)
            .map_or(Resolved::Unknown, |section| {
                Resolved::At(section.address + value)
            }),
    }
}

fn read_symbols(file: &[u8], sections: &[CoffSection]) -> HashMap<u64, ObjectSymbol> {
    symbol_records(file)
        .into_iter()
        .filter_map(|(index, at)| {
            let value = match symbol_value(file, at, sections) {
                Resolved::Undefined => None,
                Resolved::At(address) => Some(address),
                Resolved::Unknown => return None,
            };
            let name = symbol_name(file, at)?;
            Some((index, ObjectSymbol { value, name }))
        })
        .collect()
}

fn named_symbols(file: &[u8], sections: &[CoffSection]) -> Vec<(u64, String, bool)> {
    symbol_records(file)
        .into_iter()
        .filter_map(|(_, at)| {
            let Resolved::At(address) = symbol_value(file, at, sections) else {
                return None;
            };
            let name = symbol_name(file, at)?;
            let function = u16_at(file, at + 14) == Some(FUNCTION_TYPE);
            let class = u8_at(file, at + 16)?;
            let section = usize::from(u16_at(file, at + 12)?).checked_sub(1)?;
            let code = sections.get(section)?.flags & (CODE | EXECUTE) != 0;
            let kept = if code {
                function || class == EXTERNAL
            } else {
                class == EXTERNAL || class == STATIC
            };
            (kept && !name.starts_with(['.', '$'])).then_some((address, name, code))
        })
        .collect()
}

fn section_relocations(file: &[u8], section: &CoffSection, wide: bool) -> Vec<Relocation> {
    let Ok(start) = usize::try_from(section.relocations_at) else {
        return Vec::new();
    };
    let overflow = section.flags & MANY_RELOCATIONS != 0 && section.relocation_count == 0xffff;
    let (first, count) = if overflow {
        (1, u32_at(file, start).unwrap_or(0))
    } else {
        (0, section.relocation_count)
    };
    (first..count)
        .filter_map(|index| {
            let at = start.checked_add(usize::try_from(index).ok()? * RELOCATION_LEN)?;
            read_relocation(file, at, section, wide)
        })
        .collect()
}

fn read_relocation(
    file: &[u8],
    at: usize,
    section: &CoffSection,
    wide: bool,
) -> Option<Relocation> {
    let offset = u64::from(u32_at(file, at)?);
    let symbol = u64::from(u32_at(file, at + 4)?);
    let kind = u16_at(file, at + 8)?;
    let fixup = match (wide, kind) {
        (true, 1) => Fixup::Absolute(8),
        (true, 2 | 3) | (false, 6 | 7) => Fixup::Absolute(4),
        (true, 4..=9) => Fixup::Relative(4, 4 + u64::from(kind - 4)),
        (false, 0x14) => Fixup::Relative(4, 4),
        _ => return None,
    };
    if offset >= section.raw_len || section.flags & UNINITIALIZED != 0 || section.address == 0 {
        return None;
    }
    Some(Relocation {
        place: section.address + offset,
        file_at: usize::try_from(section.raw_at.checked_add(offset)?).ok()?,
        fixup,
        symbol,
        addend: None,
    })
}

fn coff_overview(program: &Program, parts: &ObjectParts, wide: bool) -> Overview {
    let file = program.image.file();
    let machine = if wide { "x86-64" } else { "x86" };
    let mut overview = Overview::new(file.len(), format!("COFF object, {machine}"), "sections");
    overview.fact(
        "imports",
        format!("{} undefined symbols", program.imports.len()),
    );
    for section in &parts.sections {
        let offset = usize::try_from(section.offset).unwrap_or(usize::MAX);
        let len = usize::try_from(section.len).unwrap_or(0);
        let bytes = section
            .backed
            .then(|| bytes_at(file, offset, len))
            .flatten()
            .unwrap_or_default();
        overview.layout.push(LayoutRow {
            name: section.name.clone(),
            address: section.address,
            memory_size: section.len,
            file_offset: section.offset,
            file_size: bytes.len() as u64,
            permissions: Permissions {
                read: true,
                write: section.writable,
                execute: section.code,
            },
            entropy: entropy(bytes),
            note: String::new(),
        });
    }
    overview
}
