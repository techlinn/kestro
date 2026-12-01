use crate::loader::elf::headers::{ElfHeaders, SEGMENT_DYNAMIC, word_at};
use crate::loader::fields::{c_string_at, printable_name};
use crate::loader::image::{Bitness, Image};
use crate::loader::program::{Import, Program, RootKind};

const TAG_PLT_RELOCS_LEN: u64 = 2;
const TAG_HASH: u64 = 4;
const TAG_STRTAB: u64 = 5;
const TAG_SYMTAB: u64 = 6;
const TAG_RELA: u64 = 7;
const TAG_RELA_LEN: u64 = 8;
const TAG_INIT: u64 = 12;
const TAG_FINI: u64 = 13;
const TAG_REL: u64 = 17;
const TAG_REL_LEN: u64 = 18;
const TAG_PLT_RELOC_KIND: u64 = 20;
const TAG_PLT_RELOCS: u64 = 23;
const TAG_GNU_HASH: u64 = 0x6FFF_FEF5;
const TAG_RELR_LEN: u64 = 35;
const TAG_RELR: u64 = 36;
const ROUTINE_ARRAYS: [(u64, u64); 3] = [(25, 27), (26, 28), (32, 33)]; // init, fini, preinit with their size tags

const RELOC_ABSOLUTE: u64 = 1;
const RELOC_GLOB_DAT: u64 = 6;
const RELOC_JUMP_SLOT: u64 = 7;
const RELOC_RELATIVE: u64 = 8;
const RELOC_IRELATIVE_64: u64 = 37;
const RELOC_IRELATIVE_32: u64 = 42;
const LONGEST_NAME: usize = 1024;

pub(super) struct Dynamic {
    entries: Vec<(u64, u64)>,
}

impl Dynamic {
    pub(super) fn values(&self, tag: u64) -> impl Iterator<Item = u64> + '_ {
        self.entries
            .iter()
            .filter(move |entry| entry.0 == tag)
            .map(|entry| entry.1)
    }

    pub(super) fn value(&self, tag: u64) -> Option<u64> {
        self.entries
            .iter()
            .find(|entry| entry.0 == tag)
            .map(|entry| entry.1)
    }
}

pub(super) struct DynamicSymbol {
    pub(super) name: String,
    pub(super) value: u64,
    pub(super) defined: bool,
    pub(super) is_function: bool,
}

struct RelocTable {
    start: u64,
    len: u64,
    with_addend: bool,
}

pub(super) fn read_dynamic(file: &[u8], headers: &ElfHeaders) -> Dynamic {
    let mut entries = Vec::new();
    let Some(segment) = headers
        .segments
        .iter()
        .find(|segment| segment.kind == SEGMENT_DYNAMIC)
    else {
        return Dynamic { entries };
    };
    let word = headers.bitness.pointer_bytes();
    let Ok(start) = usize::try_from(segment.offset) else {
        return Dynamic { entries };
    };

    for index in 0..file.len() / (2 * word) {
        let at = start.saturating_add(index * 2 * word);
        let (Some(tag), Some(value)) = (
            word_at(file, headers.bitness, at),
            word_at(file, headers.bitness, at.saturating_add(word)),
        ) else {
            break;
        };
        if tag == 0 {
            break;
        }
        entries.push((tag, value));
    }

    Dynamic { entries }
}

pub(super) fn dynamic_symbol(
    image: &Image,
    dynamic: &Dynamic,
    index: u64,
) -> Option<DynamicSymbol> {
    let symbols = dynamic.value(TAG_SYMTAB)?;
    let strings = dynamic.value(TAG_STRTAB)?;
    let wide = image.bitness == Bitness::Bits64;
    let at = symbols.checked_add(index.checked_mul(if wide { 24 } else { 16 })?)?;

    let name_offset = image.load(at, 4)?;
    let (info, section, value) = if wide {
        (
            image.load(at + 4, 1)?,
            image.load(at + 6, 2)?,
            image.load(at + 8, 8)?,
        )
    } else {
        (
            image.load(at + 12, 1)?,
            image.load(at + 14, 2)?,
            image.load(at + 4, 4)?,
        )
    };

    let raw = image
        .bytes_from(strings.checked_add(name_offset)?)
        .and_then(|bytes| c_string_at(bytes, 0, LONGEST_NAME))?;
    let kind = info & 0xF;
    Some(DynamicSymbol {
        name: printable_name(raw),
        value,
        defined: section != 0,
        is_function: kind == 2 || kind == 10,
    })
}

pub(super) fn dynamic_symbol_count(image: &Image, dynamic: &Dynamic) -> u64 {
    if let Some(hash) = dynamic.value(TAG_HASH) {
        return image.load(hash + 4, 4).unwrap_or(0);
    }
    dynamic
        .value(TAG_GNU_HASH)
        .and_then(|hash| gnu_hash_symbol_count(image, hash))
        .unwrap_or(0)
}

fn gnu_hash_symbol_count(image: &Image, hash: u64) -> Option<u64> {
    let bucket_count = image.load(hash, 4)?;
    let first_hashed = image.load(hash + 4, 4)?;
    let bloom_words = image.load(hash + 8, 4)?;
    let buckets = hash + 16 + bloom_words * image.bitness.pointer_bytes() as u64;
    let chains = buckets + bucket_count * 4;

    let mut last = 0;
    for index in 0..bucket_count.min(image.file().len() as u64 / 4) {
        last = last.max(image.load(buckets + index * 4, 4)?);
    }
    if last < first_hashed {
        return Some(first_hashed);
    }

    for index in last..last + image.file().len() as u64 / 4 {
        let chain = image.load(chains + (index - first_hashed) * 4, 4)?;
        if chain & 1 != 0 {
            return Some(index + 1);
        }
    }
    None
}

pub(super) fn read_dynamic_roots(program: &mut Program, dynamic: &Dynamic) {
    for tag in [TAG_INIT, TAG_FINI] {
        if let Some(routine) = dynamic.value(tag).filter(|&routine| routine != 0) {
            program.add_root(routine, RootKind::InitRoutine);
        }
    }

    let width = program.image.bitness.pointer_bytes() as u64;
    for (array_tag, len_tag) in ROUTINE_ARRAYS {
        let (Some(array), Some(len)) = (dynamic.value(array_tag), dynamic.value(len_tag)) else {
            continue;
        };
        read_routine_array(
            program,
            array,
            len.min(program.image.file().len() as u64) / width,
        );
    }
}

fn read_routine_array(program: &mut Program, array: u64, count: u64) {
    let width = program.image.bitness.pointer_bytes() as u64;
    for index in 0..count {
        let Some(routine) = program.image.load_pointer(array + index * width) else {
            break;
        };
        if routine != 0 && routine != u64::MAX {
            program.add_root(routine, RootKind::InitRoutine);
        }
    }
}

pub(super) fn apply_relocations(program: &mut Program, dynamic: &Dynamic) {
    let plt_with_addend = dynamic.value(TAG_PLT_RELOC_KIND) == Some(TAG_RELA);
    let tables = [
        reloc_table(dynamic, TAG_RELA, TAG_RELA_LEN, true),
        reloc_table(dynamic, TAG_REL, TAG_REL_LEN, false),
        reloc_table(dynamic, TAG_PLT_RELOCS, TAG_PLT_RELOCS_LEN, plt_with_addend),
    ];

    let mut relocated = Vec::new();
    for table in tables.iter().flatten() {
        apply_table(program, dynamic, table, &mut relocated);
    }
    program
        .pointer_slots
        .extend(relocated.iter().map(|entry| entry.0));
    program.image.set_relocated(relocated);
    read_packed_relative_slots(program, dynamic);
}

fn read_packed_relative_slots(program: &mut Program, dynamic: &Dynamic) {
    let (Some(table), Some(len)) = (dynamic.value(TAG_RELR), dynamic.value(TAG_RELR_LEN)) else {
        return;
    };
    let width = program.image.bitness.pointer_bytes();
    let word = width as u64;
    let count = len.min(program.image.file().len() as u64) / word;
    let mut next = 0u64;

    for index in 0..count {
        let Some(entry) = program.image.load(table + index * word, width) else {
            break;
        };
        if entry & 1 == 0 {
            program.pointer_slots.push(entry);
            next = entry.wrapping_add(word);
            continue;
        }

        let covered = word * 8 - 1; // one bitmap word describes the next 63 or 31 slots
        let slots = (0..covered)
            .filter(|bit| entry >> (bit + 1) & 1 == 1)
            .map(|bit| next.wrapping_add(bit * word));
        program.pointer_slots.extend(slots);
        next = next.wrapping_add(covered * word);
    }
}

fn reloc_table(
    dynamic: &Dynamic,
    start_tag: u64,
    len_tag: u64,
    with_addend: bool,
) -> Option<RelocTable> {
    Some(RelocTable {
        start: dynamic.value(start_tag)?,
        len: dynamic.value(len_tag)?,
        with_addend,
    })
}

fn apply_table(
    program: &mut Program,
    dynamic: &Dynamic,
    table: &RelocTable,
    relocated: &mut Vec<(u64, u64)>,
) {
    let wide = program.image.bitness == Bitness::Bits64;
    let width = program.image.bitness.pointer_bytes();
    let entry_len = width as u64 * if table.with_addend { 3 } else { 2 };
    let count = table.len.min(program.image.file().len() as u64) / entry_len;

    for index in 0..count {
        let at = table.start.saturating_add(index * entry_len);
        let (Some(slot), Some(info)) = (
            program.image.load(at, width),
            program.image.load(at + width as u64, width),
        ) else {
            break;
        };
        let addend = if table.with_addend {
            program.image.load(at + 2 * width as u64, width)
        } else {
            None
        };
        let (symbol, kind) = if wide {
            (info >> 32, info & 0xFFFF_FFFF)
        } else {
            (info >> 8, info & 0xFF)
        };

        apply_one(
            program,
            dynamic,
            Reloc {
                slot,
                symbol,
                kind,
                addend,
            },
            relocated,
        );
    }
}

#[derive(Clone, Copy)]
struct Reloc {
    slot: u64,
    symbol: u64,
    kind: u64,
    addend: Option<u64>,
}

fn apply_one(
    program: &mut Program,
    dynamic: &Dynamic,
    reloc: Reloc,
    relocated: &mut Vec<(u64, u64)>,
) {
    if reloc.kind == RELOC_RELATIVE {
        relocated.extend(reloc.addend.map(|addend| (reloc.slot, addend)));
        return;
    }
    if reloc.kind == RELOC_IRELATIVE_64 || reloc.kind == RELOC_IRELATIVE_32 {
        let resolver = reloc
            .addend
            .or_else(|| program.image.load_pointer(reloc.slot));
        program
            .roots
            .extend(resolver.map(|address| crate::loader::program::Root {
                address,
                kind: RootKind::Symbol,
            }));
        return;
    }
    if ![RELOC_ABSOLUTE, RELOC_GLOB_DAT, RELOC_JUMP_SLOT].contains(&reloc.kind) {
        return;
    }
    let Some(symbol) = dynamic_symbol(&program.image, dynamic, reloc.symbol) else {
        return;
    };

    if symbol.defined {
        relocated.push((
            reloc.slot,
            symbol.value.wrapping_add(reloc.addend.unwrap_or(0)),
        ));
    } else {
        let name = symbol
            .name
            .split('@')
            .next()
            .unwrap_or_default()
            .to_string();
        program.imports.push(Import {
            slot: reloc.slot,
            name,
        });
    }
}
