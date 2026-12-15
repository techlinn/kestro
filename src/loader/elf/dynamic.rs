use std::collections::HashMap;

use crate::loader::elf::headers::{ElfHeaders, SEGMENT_DYNAMIC, word_at};
use crate::loader::fields::{c_string_at, printable_name};
use crate::loader::image::{Bitness, Image};
use crate::loader::program::{Import, LONGEST_COPY, Program, RootKind};

const TAG_PLT_RELOCS_LEN: u64 = 2;
const TAG_PLT_OFFSET_TABLE: u64 = 3;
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
const TAG_VERSYM: u64 = 0x6FFF_FFF0;
const TAG_VERNEED: u64 = 0x6FFF_FFFE;
const TAG_VERNEEDNUM: u64 = 0x6FFF_FFFF;
const MOST_VERSIONS: u64 = 4096;
const ROUTINE_ARRAYS: [(u64, u64); 3] = [(25, 27), (26, 28), (32, 33)]; // init, fini, preinit with their size tags

struct RelocKinds {
    absolute: u64,
    glob_dat: u64,
    jump_slot: u64,
    relative: u64,
    irelative: u64,
    copy: u64,
}

const X86_64_RELOCS: RelocKinds = RelocKinds {
    absolute: 1,
    glob_dat: 6,
    jump_slot: 7,
    relative: 8,
    irelative: 37,
    copy: 5,
};
const I386_RELOCS: RelocKinds = RelocKinds {
    absolute: 1,
    glob_dat: 6,
    jump_slot: 7,
    relative: 8,
    irelative: 42,
    copy: 5,
};
const LONGEST_NAME: usize = 1024;

pub(super) struct Dynamic {
    entries: Vec<(u64, u64)>,
    first: HashMap<u64, u64>,
    pub(super) moved: Option<(u64, u64)>,
    versions: HashMap<u64, String>,
}

impl Dynamic {
    pub(super) fn values(&self, tag: u64) -> impl Iterator<Item = u64> + '_ {
        self.entries
            .iter()
            .filter(move |entry| entry.0 == tag)
            .map(|entry| entry.1)
    }

    pub(super) fn value(&self, tag: u64) -> Option<u64> {
        self.first.get(&tag).copied()
    }
}

pub(super) struct DynamicSymbol<'i> {
    pub(super) name: &'i [u8],
    pub(super) value: u64,
    pub(super) size: u64,
    pub(super) defined: bool,
    pub(super) is_function: bool,
    pub(super) weak: bool,
}

struct RelocTable {
    start: u64,
    len: u64,
    with_addend: bool,
}

pub(super) fn read_dynamic(image: &Image, headers: &ElfHeaders) -> Dynamic {
    let mut dynamic = Dynamic {
        entries: Vec::new(),
        first: HashMap::new(),
        moved: None,
        versions: HashMap::new(),
    };
    let Some(segment) = headers
        .segments
        .iter()
        .find(|segment| segment.kind == SEGMENT_DYNAMIC)
    else {
        return dynamic;
    };
    let file = image.file();
    let word = headers.layout.pointer_bytes();
    let stride = 2 * word as u64;
    let most = (file.len() / (2 * word)) as u64;
    let mapped = image.table(segment.address, stride, most);
    dynamic.entries = dynamic_entries(|at| image.load(at, word), mapped, word);
    let in_file = (0..most).map_while(|index| segment.offset.checked_add(index * stride));
    let in_file = dynamic_entries(
        |at| {
            usize::try_from(at)
                .ok()
                .and_then(|at| word_at(file, headers.layout, at))
        },
        in_file,
        word,
    );
    if in_file != dynamic.entries {
        dynamic.moved = Some((segment.offset, segment.address));
    }
    for &(tag, value) in &dynamic.entries {
        dynamic.first.entry(tag).or_insert(value);
    }
    dynamic.versions = needed_versions(image, &dynamic);
    dynamic
}

fn needed_versions(image: &Image, dynamic: &Dynamic) -> HashMap<u64, String> {
    let mut versions = HashMap::new();
    let (Some(mut at), Some(strings)) = (dynamic.value(TAG_VERNEED), dynamic.value(TAG_STRTAB))
    else {
        return versions;
    };
    let count = dynamic
        .value(TAG_VERNEEDNUM)
        .unwrap_or(0)
        .min(MOST_VERSIONS);
    for _ in 0..count {
        let Some(next) = needed_file(image, strings, at, &mut versions) else {
            break;
        };
        if next == 0 {
            break;
        }
        at = at.saturating_add(next);
    }
    versions
}

fn needed_file(
    image: &Image,
    strings: u64,
    at: u64,
    versions: &mut HashMap<u64, String>,
) -> Option<u64> {
    let auxiliaries = image.load(at + 2, 2)?.min(MOST_VERSIONS);
    let file = dynamic_string(image, strings, image.load(at + 4, 4)?)?;
    let mut aux = at.checked_add(image.load(at + 8, 4)?)?;
    for _ in 0..auxiliaries {
        let index = image.load(aux + 6, 2)? & 0x7FFF;
        let version = dynamic_string(image, strings, image.load(aux + 8, 4)?)?;
        if (versions.len() as u64) < MOST_VERSIONS {
            versions.insert(index, format!("{file}!@{version}"));
        }
        let next = image.load(aux + 12, 4)?;
        if next == 0 {
            break;
        }
        aux = aux.checked_add(next)?;
    }
    image.load(at + 12, 4)
}

fn dynamic_string(image: &Image, strings: u64, offset: u64) -> Option<String> {
    let raw = image
        .bytes_from(strings.checked_add(offset)?)
        .and_then(|bytes| c_string_at(bytes, 0, LONGEST_NAME))?;
    Some(printable_name(raw))
}

fn versioned_name(image: &Image, dynamic: &Dynamic, index: u64, name: String) -> String {
    let version = dynamic
        .value(TAG_VERSYM)
        .and_then(|table| image.load(table.checked_add(index.checked_mul(2)?)?, 2))
        .and_then(|version| dynamic.versions.get(&(version & 0x7FFF)));
    match version.and_then(|text| text.split_once("!@")) {
        Some((file, version)) => format!("{file}!{name}@{version}"),
        None => name,
    }
}

fn dynamic_entries(
    read: impl Fn(u64) -> Option<u64>,
    at: impl Iterator<Item = u64>,
    word: usize,
) -> Vec<(u64, u64)> {
    let mut entries = Vec::new();
    let word = word as u64;
    for at in at {
        let (Some(tag), Some(value)) = (read(at), read(at.saturating_add(word))) else {
            break;
        };
        if tag == 0 {
            break;
        }
        entries.push((tag, value));
    }
    entries
}

pub(super) fn dynamic_symbol<'i>(
    image: &'i Image,
    dynamic: &Dynamic,
    index: u64,
) -> Option<DynamicSymbol<'i>> {
    let symbols = dynamic.value(TAG_SYMTAB)?;
    let strings = dynamic.value(TAG_STRTAB)?;
    let wide = image.pointer_width == Bitness::Bits64;
    let at = symbols.checked_add(index.checked_mul(if wide { 24 } else { 16 })?)?;

    let name_offset = image.load(at, 4)?;
    let (info, section, value, size) = if wide {
        (
            image.load(at + 4, 1)?,
            image.load(at + 6, 2)?,
            image.load(at + 8, 8)?,
            image.load(at + 16, 8)?,
        )
    } else {
        (
            image.load(at + 12, 1)?,
            image.load(at + 14, 2)?,
            image.load(at + 4, 4)?,
            image.load(at + 8, 4)?,
        )
    };

    let raw = image
        .bytes_from(strings.checked_add(name_offset)?)
        .and_then(|bytes| c_string_at(bytes, 0, LONGEST_NAME))?;
    let kind = info & 0xF;
    Some(DynamicSymbol {
        name: raw,
        value,
        size,
        defined: section != 0,
        is_function: kind == 2 || kind == 10,
        weak: info >> 4 == 2,
    })
}

pub(super) fn dynamic_symbol_count(image: &Image, dynamic: &Dynamic) -> u64 {
    let claimed = match dynamic.value(TAG_HASH) {
        Some(hash) => image.load(hash + 4, 4).unwrap_or(0),
        None => dynamic
            .value(TAG_GNU_HASH)
            .and_then(|hash| gnu_hash_symbol_count(image, hash))
            .unwrap_or(0),
    };
    let (Some(symbols), Some(strings)) = (dynamic.value(TAG_SYMTAB), dynamic.value(TAG_STRTAB))
    else {
        return 0;
    };
    let entry_len = if image.pointer_width == Bitness::Bits64 {
        24
    } else {
        16
    };
    let before_strings = strings
        .checked_sub(symbols)
        .filter(|&gap| gap > 0)
        .map_or(claimed, |gap| gap / entry_len);
    let backed = image.table(symbols, entry_len, claimed.min(before_strings));
    backed.count() as u64
}

fn gnu_hash_symbol_count(image: &Image, hash: u64) -> Option<u64> {
    let bucket_count = image.load(hash, 4)?;
    let first_hashed = image.load(hash + 4, 4)?;
    let bloom_words = image.load(hash + 8, 4)?;
    let buckets = hash + 16 + bloom_words * image.pointer_width.pointer_bytes() as u64;
    let chains = buckets + bucket_count * 4;

    let mut last = 0;
    for at in image.table(buckets, 4, bucket_count) {
        last = last.max(image.load(at, 4)?);
    }
    if last < first_hashed {
        return Some(first_hashed);
    }

    let first_chain = chains + (last - first_hashed) * 4;
    for (index, at) in (last..).zip(image.table(first_chain, 4, u64::MAX)) {
        let chain = image.load(at, 4)?;
        if chain & 1 != 0 {
            return Some(index + 1);
        }
    }
    None
}

pub(super) fn read_dynamic_roots(program: &mut Program, dynamic: &Dynamic) {
    program.offset_table = dynamic
        .value(TAG_PLT_OFFSET_TABLE)
        .filter(|&table| table != 0 && program.image.bitness == Bitness::Bits32);
    let [init, fini, preinit] =
        ROUTINE_ARRAYS.map(|tags| routine_array(&program.image, dynamic, tags));
    let first = dynamic.value(TAG_INIT).filter(|&routine| routine != 0);
    let last = dynamic.value(TAG_FINI).filter(|&routine| routine != 0);
    let startup: Vec<u64> = preinit.iter().chain(&first).chain(&init).copied().collect();
    let routines = startup.iter().chain(&fini).chain(&last);
    for &routine in routines {
        program.add_root(routine, RootKind::InitRoutine);
    }
    program.startup.extend(startup);
}

fn routine_array(image: &Image, dynamic: &Dynamic, (array_tag, len_tag): (u64, u64)) -> Vec<u64> {
    let (Some(array), Some(len)) = (dynamic.value(array_tag), dynamic.value(len_tag)) else {
        return Vec::new();
    };
    let width = image.pointer_width.pointer_bytes() as u64;
    let count = len.min(image.file().len() as u64) / width;
    let end = image.pointer_width.wrap(u64::MAX);
    image
        .table(array, width, count)
        .map_while(|at| image.load_pointer(at))
        .filter(|&routine| routine != 0 && routine != end)
        .collect()
}

pub(super) fn apply_relocations(program: &mut Program, dynamic: &Dynamic) {
    let plt_with_addend = dynamic.value(TAG_PLT_RELOC_KIND) == Some(TAG_RELA);
    let tables = [
        reloc_table(dynamic, TAG_RELA, TAG_RELA_LEN, true),
        reloc_table(dynamic, TAG_REL, TAG_REL_LEN, false),
        reloc_table(dynamic, TAG_PLT_RELOCS, TAG_PLT_RELOCS_LEN, plt_with_addend),
    ];

    let kinds = match program.image.bitness {
        Bitness::Bits64 => &X86_64_RELOCS,
        Bitness::Bits32 => &I386_RELOCS,
    };
    let mut relocated = Vec::new();
    for table in tables.iter().flatten() {
        apply_table(program, dynamic, kinds, table, &mut relocated);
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
    let width = program.image.pointer_width.pointer_bytes();
    let word = width as u64;
    let image = &program.image;
    let words: Vec<u64> = image
        .table(table, word, len / word)
        .map_while(|at| image.load(at, width))
        .collect();
    let most = image.file_len() / width;
    let mut slots = Vec::new();
    let mut next = 0u64;
    for entry in words {
        let covered = word * 8 - 1; // one bitmap word describes the next 63 or 31 slots
        let marked: Vec<u64> = if entry & 1 == 0 {
            next = entry;
            vec![entry]
        } else {
            (0..covered)
                .filter(|bit| entry >> (bit + 1) & 1 == 1)
                .map(|bit| next.wrapping_add(bit * word))
                .collect()
        };
        next = next.wrapping_add(if entry & 1 == 0 { word } else { covered * word });
        slots.extend(marked.into_iter().filter(|&slot| image.is_backed(slot)));
        if slots.len() >= most {
            break;
        }
    }
    slots.truncate(most);
    program.pointer_slots.extend(slots);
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
    kinds: &RelocKinds,
    table: &RelocTable,
    relocated: &mut Vec<(u64, u64)>,
) {
    let wide = program.image.pointer_width == Bitness::Bits64;
    let width = program.image.pointer_width.pointer_bytes();
    let entry_len = width as u64 * if table.with_addend { 3 } else { 2 };
    let entries: Vec<u64> = program
        .image
        .table(table.start, entry_len, table.len / entry_len)
        .collect();

    for at in entries {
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

        let reloc = Reloc {
            slot,
            symbol,
            kind,
            addend,
        };
        if kind == kinds.copy {
            copied(program, dynamic, reloc);
        } else {
            apply_one(program, dynamic, kinds, reloc, relocated);
        }
    }
}

fn copied(program: &mut Program, dynamic: &Dynamic, reloc: Reloc) {
    let Some(symbol) = dynamic_symbol(&program.image, dynamic, reloc.symbol) else {
        return;
    };
    let name = printable_name(
        symbol
            .name
            .split(|&byte| byte == b'@')
            .next()
            .unwrap_or(&[]),
    );
    let name = versioned_name(&program.image, dynamic, reloc.symbol, name);
    let size = symbol.size.clamp(1, LONGEST_COPY);
    program.copied.push((reloc.slot, size, name));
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
    kinds: &RelocKinds,
    reloc: Reloc,
    relocated: &mut Vec<(u64, u64)>,
) {
    let addend = reloc
        .addend
        .or_else(|| program.image.load_pointer(reloc.slot));
    let unbound = reloc.symbol == 0 && reloc.kind == kinds.absolute;
    if reloc.kind == kinds.relative || unbound {
        relocated.extend(addend.map(|addend| (reloc.slot, addend)));
        return;
    }
    if reloc.kind == kinds.irelative {
        let resolvers = addend.map(|address| crate::loader::program::Root {
            address,
            kind: RootKind::Symbol,
            end: None,
        });
        program.roots.extend(resolvers);
        program.startup.extend(addend);
        return;
    }
    let symbolic = [kinds.absolute, kinds.glob_dat, kinds.jump_slot].contains(&reloc.kind);
    if !symbolic || reloc.symbol == 0 {
        return;
    }
    let Some(symbol) = dynamic_symbol(&program.image, dynamic, reloc.symbol) else {
        return;
    };

    if symbol.defined {
        let offset = if reloc.kind == kinds.absolute {
            addend.unwrap_or(0)
        } else {
            reloc.addend.unwrap_or(0)
        };
        relocated.push((reloc.slot, symbol.value.wrapping_add(offset)));
    } else {
        let name = printable_name(
            symbol
                .name
                .split(|&byte| byte == b'@')
                .next()
                .unwrap_or(&[]),
        );
        let name = versioned_name(&program.image, dynamic, reloc.symbol, name);
        if symbol.weak && !name.contains('@') {
            program.weak_imports.push(reloc.slot);
        }
        program.imports.push(Import {
            slot: reloc.slot,
            name,
        });
    }
}
