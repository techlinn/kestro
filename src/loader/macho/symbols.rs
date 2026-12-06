use crate::loader::fields::{c_string_at, printable_name, u8_at, u32_at, u64_at};
use crate::loader::macho::{MachHeaders, Section};
use crate::loader::program::{Program, RANK_TABLE, RootKind};

const SYMBOL_TABLE: u32 = 0x2;
const FUNCTION_STARTS: u32 = 0x26;
const SYMBOL_LEN: usize = 16;
const MOST_SYMBOLS: u32 = 4_000_000;
const DEBUG_KINDS: u8 = 0xe0;
const KIND_MASK: u8 = 0x0e;
const IN_SECTION: u8 = 0x0e;
const LONGEST_NAME: usize = 4096;
const MOST_STARTS: usize = 4_000_000;

pub(super) struct SymbolTable {
    pub(super) symbols: usize,
    pub(super) count: u32,
    pub(super) strings: usize,
}

pub(super) fn symbol_table(file: &[u8], headers: &MachHeaders) -> Option<SymbolTable> {
    let command = headers
        .commands
        .iter()
        .find(|command| command.kind == SYMBOL_TABLE)?;
    Some(SymbolTable {
        symbols: usize::try_from(u32_at(file, command.at + 8)?).ok()?,
        count: u32_at(file, command.at + 12)?.min(MOST_SYMBOLS),
        strings: usize::try_from(u32_at(file, command.at + 16)?).ok()?,
    })
}

pub(super) fn symbol_name(file: &[u8], table: &SymbolTable, index: u32) -> Option<String> {
    let at = table
        .symbols
        .checked_add(usize::try_from(index).ok()? * SYMBOL_LEN)?;
    let offset = usize::try_from(u32_at(file, at)?).ok()?;
    let raw = c_string_at(file, table.strings.checked_add(offset)?, LONGEST_NAME)?;
    (!raw.is_empty()).then(|| printable_name(raw))
}

pub(super) fn read_symbols(program: &mut Program, headers: &MachHeaders) {
    let file = program.image.file();
    let Some(table) = symbol_table(file, headers) else {
        return;
    };
    let sections: Vec<&Section> = headers
        .segments
        .iter()
        .flat_map(|segment| &segment.sections)
        .collect();
    let mut found = Vec::new();
    for index in 0..table.count {
        let Some(at) = usize::try_from(index)
            .ok()
            .and_then(|index| table.symbols.checked_add(index * SYMBOL_LEN))
        else {
            break;
        };
        let (Some(kind), Some(section), Some(value)) = (
            u8_at(file, at + 4),
            u8_at(file, at + 5),
            u64_at(file, at + 8),
        ) else {
            break;
        };
        if kind & DEBUG_KINDS != 0 || kind & KIND_MASK != IN_SECTION {
            continue;
        }
        let code = usize::from(section)
            .checked_sub(1)
            .and_then(|index| sections.get(index))
            .is_some_and(|section| section.is_code());
        found.extend(symbol_name(file, &table, index).map(|name| (value, name, code)));
    }
    for (address, name, code) in found {
        if code {
            program.add_root(address, RootKind::Symbol);
        }
        program.add_ranked_symbol(address, &name, (code, None), RANK_TABLE);
    }
}

pub(super) fn read_function_starts(program: &mut Program, headers: &MachHeaders) {
    let file = program.image.file();
    let Some(command) = headers
        .commands
        .iter()
        .find(|command| command.kind == FUNCTION_STARTS)
    else {
        return;
    };
    let (Some(offset), Some(len)) = (u32_at(file, command.at + 8), u32_at(file, command.at + 12))
    else {
        return;
    };
    let Some(text) = headers
        .segments
        .iter()
        .find(|segment| segment.offset == 0 && segment.file_len > 0)
    else {
        return;
    };
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let end = start
        .saturating_add(usize::try_from(len).unwrap_or(0))
        .min(file.len());
    let data = file.get(start..end).unwrap_or_default();
    let mut address = text.address;
    let mut starts = Vec::new();
    let mut rest = data;
    while starts.len() < MOST_STARTS {
        let Some((delta, after)) = uleb(rest) else {
            break;
        };
        if delta == 0 {
            break;
        }
        address = address.wrapping_add(delta);
        starts.push(address);
        rest = after;
    }
    for start in starts {
        program.add_root(start, RootKind::Symbol);
    }
}

fn uleb(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let mut value = 0u64;
    for (index, &byte) in bytes.iter().enumerate().take(10) {
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Some((value, &bytes[index + 1..]));
        }
    }
    None
}
