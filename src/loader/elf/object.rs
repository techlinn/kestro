use std::collections::HashMap;

use crate::loader::elf::headers::{
    ElfHeaders, SECTION_ALLOC, SECTION_EXECINSTR, SECTION_SYMTAB, Section, word_at,
};
use crate::loader::elf::mapping::section_name;
use crate::loader::fields::{c_string_at, printable_name, u8_at, u16_at, u32_at};
use crate::loader::image::Bitness;
use crate::loader::object::{
    FIRST_ADDRESS, Fixup, Object, ObjectParts, ObjectSymbol, PlacedSection, Relocation,
    build_object, place,
};

const SECTION_RELA: u32 = 4;
const SECTION_REL: u32 = 9;
const SECTION_NOBITS: u32 = 8;
const SECTION_WRITE: u64 = 1;
const UNDEFINED: u16 = 0;
const ABSOLUTE: u16 = 0xfff1;
const KIND_SECTION: u8 = 3;
const MOST_RELOCATIONS: u64 = 4_000_000;
const LONGEST_NAME: usize = 1024;

pub(super) fn map_object(file: Vec<u8>, headers: &mut ElfHeaders) -> Object {
    let mut next = FIRST_ADDRESS;
    for section in &mut headers.sections {
        if section.flags & SECTION_ALLOC != 0 && section.len > 0 {
            section.address = place(&mut next, section.len, section.align);
        }
    }
    let names_at = headers
        .sections
        .get(headers.section_names)
        .map_or(0, |names| names.offset);
    let sections = headers
        .sections
        .iter()
        .filter(|section| section.address != 0)
        .map(|section| PlacedSection {
            address: section.address,
            offset: section.offset,
            len: section.len,
            backed: section.kind != SECTION_NOBITS,
            name: section_name(&file, names_at, section),
            code: section.flags & SECTION_EXECINSTR != 0,
            writable: section.flags & SECTION_WRITE != 0,
        })
        .collect();
    let parts = ObjectParts {
        mode: headers.mode,
        pointer_width: headers.layout,
        sections,
        relocations: relocations(&file, headers),
        symbols: symbol_table(&file, headers),
    };
    build_object(file, &parts)
}

fn relocations(file: &[u8], headers: &ElfHeaders) -> Vec<Relocation> {
    let wide = headers.layout == Bitness::Bits64;
    let word = headers.layout.pointer_bytes() as u64;
    let mut found = Vec::new();
    let mut budget = MOST_RELOCATIONS;
    for table in &headers.sections {
        let with_addend = table.kind == SECTION_RELA;
        if !with_addend && table.kind != SECTION_REL {
            continue;
        }
        let target = usize::try_from(table.info)
            .ok()
            .and_then(|index| headers.sections.get(index))
            .filter(|target| target.address != 0 && target.kind != SECTION_NOBITS);
        let Some(target) = target else {
            continue;
        };
        let entry_len = word * if with_addend { 3 } else { 2 };
        let count = entry_count(file, table, entry_len).min(budget);
        budget -= count;
        found.extend((0..count).filter_map(|index| {
            let at = usize::try_from(table.offset + index * entry_len).ok()?;
            read_relocation(file, at, (target, wide, with_addend))
        }));
    }
    found
}

fn entry_count(file: &[u8], table: &Section, entry_len: u64) -> u64 {
    let room = u64::try_from(file.len())
        .unwrap_or(u64::MAX)
        .saturating_sub(table.offset);
    table.len.min(room) / entry_len
}

fn read_relocation(
    file: &[u8],
    at: usize,
    (target, wide, with_addend): (&Section, bool, bool),
) -> Option<Relocation> {
    let bitness = if wide {
        Bitness::Bits64
    } else {
        Bitness::Bits32
    };
    let word = bitness.pointer_bytes();
    let offset = word_at(file, bitness, at)?;
    let info = word_at(file, bitness, at + word)?;
    let (symbol, kind) = if wide {
        (info >> 32, info & 0xffff_ffff)
    } else {
        (info >> 8, info & 0xff)
    };
    let addend = if with_addend {
        let raw = word_at(file, bitness, at + 2 * word)?;
        Some(signed(raw, bitness))
    } else {
        None
    };
    let fixup = match (wide, kind) {
        (true, 1) => Fixup::Absolute(8),
        (true, 10 | 11) | (false, 1) => Fixup::Absolute(4),
        (_, 2 | 4) => Fixup::Relative(4, 0),
        (true, 24) => Fixup::Relative(8, 0),
        (true, 9 | 41 | 42) => Fixup::ThroughSlot,
        _ => return None,
    };
    if offset >= target.len {
        return None;
    }
    Some(Relocation {
        place: target.address + offset,
        file_at: usize::try_from(target.offset.checked_add(offset)?).ok()?,
        fixup,
        symbol,
        addend,
    })
}

fn signed(value: u64, bitness: Bitness) -> i64 {
    match bitness {
        Bitness::Bits64 => i64::from_ne_bytes(value.to_ne_bytes()),
        Bitness::Bits32 => i64::from(i32::from_ne_bytes(
            u32::try_from(value & 0xffff_ffff)
                .unwrap_or(0)
                .to_ne_bytes(),
        )),
    }
}

fn symbol_table(file: &[u8], headers: &ElfHeaders) -> HashMap<u64, ObjectSymbol> {
    let Some(table) = headers
        .sections
        .iter()
        .find(|section| section.kind == SECTION_SYMTAB)
    else {
        return HashMap::new();
    };
    let strings = usize::try_from(table.link)
        .ok()
        .and_then(|index| headers.sections.get(index))
        .map_or(0, |strings| strings.offset);
    let entry_len: u64 = if headers.layout == Bitness::Bits64 {
        24
    } else {
        16
    };
    (0..entry_count(file, table, entry_len))
        .filter_map(|index| {
            let at = usize::try_from(table.offset + index * entry_len).ok()?;
            Some((index, read_symbol(file, headers, at, strings)?))
        })
        .collect()
}

fn read_symbol(file: &[u8], headers: &ElfHeaders, at: usize, strings: u64) -> Option<ObjectSymbol> {
    let (info, section, value) = if headers.layout == Bitness::Bits64 {
        let value = word_at(file, headers.layout, at + 8)?;
        (u8_at(file, at + 4)?, u16_at(file, at + 6)?, value)
    } else {
        let value = u64::from(u32_at(file, at + 4)?);
        (u8_at(file, at + 12)?, u16_at(file, at + 14)?, value)
    };
    let base = headers
        .sections
        .get(usize::from(section))
        .map(|section| section.address)
        .filter(|&address| address != 0);
    let value = match section {
        UNDEFINED => None,
        ABSOLUTE => Some(value),
        _ if info & 0xf == KIND_SECTION => base,
        _ => base.map(|base| base + value),
    };
    let name_offset = u64::from(u32_at(file, at)?);
    let name_at = usize::try_from(strings.checked_add(name_offset)?).ok()?;
    let name = printable_name(c_string_at(file, name_at, LONGEST_NAME).unwrap_or(&[]));
    Some(ObjectSymbol { value, name })
}
