use crate::loader::fields::{u8_at, u16_at, u32_at, u64_at};
use crate::loader::image::Bitness;

const ELF_MAGIC: u32 = 0x464C_457F;
const CLASS_32: u8 = 1;
const CLASS_64: u8 = 2;
const DATA_LITTLE_ENDIAN: u8 = 1;
pub(super) const TYPE_OBJECT: u16 = 1;
const TYPE_CORE: u16 = 4;
const TYPE_EXECUTABLE: u16 = 2;
const TYPE_SHARED: u16 = 3;
const MACHINE_386: u16 = 3;
const MACHINE_X86_64: u16 = 62;

pub(super) const SEGMENT_LOAD: u32 = 1;
pub(super) const SEGMENT_DYNAMIC: u32 = 2;
pub(super) const SEGMENT_EH_FRAME_HDR: u32 = 0x6474_E550;
pub(super) const SEGMENT_GNU_STACK: u32 = 0x6474_E551;
pub(super) const SEGMENT_EXECUTE: u32 = 1;
pub(super) const SEGMENT_WRITE: u32 = 2;

pub(super) const SECTION_SYMTAB: u32 = 2;
pub(super) const SECTION_DYNSYM: u32 = 11;
pub(super) const SECTION_ALLOC: u64 = 2;
pub(super) const SECTION_EXECINSTR: u64 = 4;

pub(super) struct Segment {
    pub(super) kind: u32,
    pub(super) flags: u32,
    pub(super) offset: u64,
    pub(super) address: u64,
    pub(super) file_len: u64,
    pub(super) memory_len: u64,
    pub(super) align: u64,
}

pub(super) struct Section {
    pub(super) name_offset: u32,
    pub(super) kind: u32,
    pub(super) flags: u64,
    pub(super) address: u64,
    pub(super) offset: u64,
    pub(super) len: u64,
    pub(super) link: u32,
    pub(super) info: u32,
    pub(super) align: u64,
}

pub(super) struct Ident {
    pub(super) class: u8,
    pub(super) data: u8,
    pub(super) machine: u16,
    pub(super) kind: u16,
}

pub(super) struct ElfHeaders {
    pub(super) ident: Ident,
    pub(super) segment_table: Table,
    pub(super) section_table: Table,
    pub(super) layout: Bitness,
    pub(super) mode: Bitness,
    pub(super) entry: u64,
    pub(super) position_independent: bool,
    pub(super) segments: Vec<Segment>,
    pub(super) sections: Vec<Section>,
    pub(super) section_names: usize,
}

#[derive(Clone, Copy)]
pub(super) struct Table {
    pub(super) offset: u64,
    pub(super) entry_len: u64,
    pub(super) count: u64,
}

pub(in crate::loader) fn is_elf(file: &[u8]) -> bool {
    u32_at(file, 0) == Some(ELF_MAGIC)
}

pub(super) fn word_at(file: &[u8], bitness: Bitness, offset: usize) -> Option<u64> {
    match bitness {
        Bitness::Bits32 => u32_at(file, offset).map(u64::from),
        Bitness::Bits64 => u64_at(file, offset),
    }
}

pub(super) fn parse_headers(file: &[u8]) -> Result<ElfHeaders, String> {
    let kind = u16_at(file, 16).ok_or("truncated ELF header")?;
    if kind == TYPE_CORE {
        return Err(
            "core dumps are not supported: a core file holds the memory of a stopped process, not a program, so disassemble the executable it came from"
                .to_string(),
        );
    }
    let machine = u16_at(file, 18).ok_or("truncated ELF header")?;
    if machine != MACHINE_386 && machine != MACHINE_X86_64 {
        return Err(format!("unsupported ELF machine {machine}"));
    }
    if kind != TYPE_EXECUTABLE && kind != TYPE_SHARED && kind != TYPE_OBJECT {
        return Err(format!("unsupported ELF type {kind}"));
    }

    let ident = Ident {
        class: u8_at(file, 4).ok_or("truncated ELF header")?,
        data: u8_at(file, 5).ok_or("truncated ELF header")?,
        machine,
        kind,
    };
    parse_tables(file, ident).ok_or_else(|| "truncated ELF header".to_string())
}

// e_phentsize: 0x36 in ELF64 headers, 0x2a in ELF32; entries are 56 or 32
fn layout_bitness(file: &[u8], ident: &Ident) -> Bitness {
    if ident.machine != MACHINE_X86_64 {
        return Bitness::Bits32;
    }
    if u16_at(file, 0x36) == Some(56) {
        return Bitness::Bits64;
    }
    let x32 = u16_at(file, 0x2a) == Some(32) || ident.class == CLASS_32;
    if x32 {
        Bitness::Bits32
    } else {
        Bitness::Bits64
    }
}

pub(super) fn ident_mismatch(ident: &Ident, layout: Bitness) -> Option<String> {
    if ident.data != DATA_LITTLE_ENDIAN {
        return Some(format!(
            "EI_DATA is {}, not little-endian, but e_machine only decodes as little-endian x86; the kernel ignores EI_DATA and runs the file",
            ident.data
        ));
    }
    let class = match layout {
        Bitness::Bits32 => CLASS_32,
        Bitness::Bits64 => CLASS_64,
    };
    (ident.class != class).then(|| {
        format!(
            "EI_CLASS is {} but the kernel reads ELF{} headers for e_machine {}",
            ident.class,
            layout.bits(),
            ident.machine
        )
    })
}

fn parse_tables(file: &[u8], ident: Ident) -> Option<ElfHeaders> {
    let bitness = layout_bitness(file, &ident);
    let mode = if ident.machine == MACHINE_X86_64 {
        Bitness::Bits64
    } else {
        Bitness::Bits32
    };
    let position_independent = ident.kind == TYPE_SHARED;
    let wide = bitness == Bitness::Bits64;
    let word = bitness.pointer_bytes();
    let entry = word_at(file, bitness, 24)?;
    let segment_table = word_at(file, bitness, 24 + word)?;
    let section_table = word_at(file, bitness, 24 + 2 * word)?;
    let counts = 24 + 3 * word + 4 + 2;

    let segments = Table {
        offset: segment_table,
        entry_len: u64::from(u16_at(file, counts)?),
        count: u64::from(u16_at(file, counts + 2)?),
    };
    let sections = Table {
        offset: section_table,
        entry_len: u64::from(u16_at(file, counts + 4)?),
        count: u64::from(u16_at(file, counts + 6)?),
    };

    Some(ElfHeaders {
        ident,
        segment_table: segments,
        section_table: sections,
        layout: bitness,
        mode,
        entry,
        position_independent,
        segments: read_table(file, &segments, |at| parse_segment(file, wide, at)),
        sections: read_table(file, &sections, |at| parse_section(file, bitness, at)),
        section_names: usize::from(u16_at(file, counts + 8)?),
    })
}

fn read_table<T>(file: &[u8], table: &Table, parse: impl Fn(usize) -> Option<T>) -> Vec<T> {
    let mut entries = Vec::new();

    for index in 0..table.count {
        let at = index
            .checked_mul(table.entry_len)
            .and_then(|skip| table.offset.checked_add(skip));
        let Some(entry) = at
            .and_then(|at| usize::try_from(at).ok())
            .filter(|&at| at < file.len())
            .and_then(&parse)
        else {
            break;
        };
        entries.push(entry);
    }

    entries
}

fn parse_segment(file: &[u8], wide: bool, at: usize) -> Option<Segment> {
    if wide {
        return Some(Segment {
            kind: u32_at(file, at)?,
            flags: u32_at(file, at + 4)?,
            offset: u64_at(file, at + 8)?,
            address: u64_at(file, at + 16)?,
            file_len: u64_at(file, at + 32)?,
            memory_len: u64_at(file, at + 40)?,
            align: u64_at(file, at + 48)?,
        });
    }

    Some(Segment {
        kind: u32_at(file, at)?,
        offset: u64::from(u32_at(file, at + 4)?),
        address: u64::from(u32_at(file, at + 8)?),
        file_len: u64::from(u32_at(file, at + 16)?),
        memory_len: u64::from(u32_at(file, at + 20)?),
        flags: u32_at(file, at + 24)?,
        align: u64::from(u32_at(file, at + 28)?),
    })
}

fn parse_section(file: &[u8], bitness: Bitness, at: usize) -> Option<Section> {
    let word = bitness.pointer_bytes();
    Some(Section {
        name_offset: u32_at(file, at)?,
        kind: u32_at(file, at + 4)?,
        flags: word_at(file, bitness, at + 8)?,
        address: word_at(file, bitness, at + 8 + word)?,
        offset: word_at(file, bitness, at + 8 + 2 * word)?,
        len: word_at(file, bitness, at + 8 + 3 * word)?,
        link: u32_at(file, at + 8 + 4 * word)?,
        info: u32_at(file, at + 12 + 4 * word)?,
        align: word_at(file, bitness, at + 8 + 5 * word)?,
    })
}
