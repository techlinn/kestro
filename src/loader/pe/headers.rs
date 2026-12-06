use crate::loader::fields::{bytes_at, u16_at, u32_at, u64_at, usize_at};
use crate::loader::image::Bitness;

const DOS_MAGIC: u16 = 0x5A4D;
const NT_SIGNATURE: u32 = 0x0000_4550;
const OPTIONAL_MAGIC_PE32: u16 = 0x10B;
const OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x20B;
const MACHINE_I386: u16 = 0x14C;
const MACHINE_AMD64: u16 = 0x8664;
const COFF_HEADER_LEN: usize = 20;
const SECTION_HEADER_LEN: usize = 40;
const DIRECTORY_COUNT: usize = 16;

pub(super) const SECTION_EXECUTE: u32 = 0x2000_0000;
pub(super) const SECTION_WRITE: u32 = 0x8000_0000;
pub(super) const SECTION_CODE: u32 = 0x0000_0020;

pub(super) const DIR_EXPORT: usize = 0;
pub(super) const DIR_IMPORT: usize = 1;
pub(super) const DIR_SECURITY: usize = 4;
pub(super) const DIR_DEBUG: usize = 6;
pub(super) const DIR_CLR: usize = 14;
pub(super) const CLR_IL_ONLY: u64 = 0x1;
pub(super) const DIR_EXCEPTION: usize = 3;
pub(super) const DIR_BASE_RELOC: usize = 5;
pub(super) const DIR_TLS: usize = 9;
pub(super) const DIR_LOAD_CONFIG: usize = 10;
pub(super) const DIR_DELAY_IMPORT: usize = 13;
pub(super) const SECTION_HEADER_BYTES: usize = SECTION_HEADER_LEN;

#[derive(Clone, Copy, Default)]
pub(super) struct Directory {
    pub(super) rva: u32,
    pub(super) size: u32,
}

pub(super) struct SectionHeader {
    pub(super) name: [u8; 8],
    pub(super) virtual_size: u32,
    pub(super) virtual_address: u32,
    pub(super) raw_size: u32,
    pub(super) raw_pointer: u32,
    pub(super) characteristics: u32,
}

pub(super) const SECTOR: u64 = 0x200;
pub(super) const PAGE: u64 = 0x1000;

impl PeHeaders {
    pub(super) fn va(&self, rva: u64) -> u64 {
        self.image_base.wrapping_add(rva)
    }
}

impl SectionHeader {
    pub(super) fn mapped_size(&self) -> u64 {
        u64::from(if self.virtual_size == 0 {
            self.raw_size
        } else {
            self.virtual_size
        })
    }

    pub(super) fn raw_start(&self) -> u64 {
        u64::from(self.raw_pointer) & !(SECTOR - 1)
    }

    pub(super) fn raw_len(&self) -> u64 {
        let unrounded = u64::from(self.raw_size) + (u64::from(self.raw_pointer) & (SECTOR - 1));
        unrounded
            .next_multiple_of(SECTOR)
            .min(self.mapped_size().next_multiple_of(PAGE))
    }
}

pub(super) struct FileHeader {
    pub(super) nt_offset: usize,
    pub(super) timestamp: u32,
    pub(super) characteristics: u16,
    pub(super) optional_len: usize,
    pub(super) linker: (u8, u8),
    pub(super) file_alignment: u32,
    pub(super) subsystem: u16,
}

pub(super) struct PeHeaders {
    pub(super) file_header: FileHeader,
    pub(super) bitness: Bitness,
    pub(super) image_base: u64,
    pub(super) entry_rva: u32,
    pub(super) section_alignment: u32,
    pub(super) size_of_image: u32,
    pub(super) size_of_headers: u32,
    pub(super) directories: [Directory; DIRECTORY_COUNT],
    pub(super) sections: Vec<SectionHeader>,
    pub(super) symbol_table: usize,
    pub(super) symbol_count: usize,
}

pub(in crate::loader) fn is_pe(file: &[u8]) -> bool {
    nt_offset(file).is_some()
}

fn nt_offset(file: &[u8]) -> Option<usize> {
    if u16_at(file, 0)? != DOS_MAGIC {
        return None;
    }
    let offset = usize_at(file, 0x3C)?;
    (u32_at(file, offset)? == NT_SIGNATURE).then_some(offset)
}

pub(super) fn parse_headers(file: &[u8]) -> Result<PeHeaders, String> {
    let nt = nt_offset(file).ok_or("not a PE file")?;
    let coff = nt + 4;
    let optional = coff + COFF_HEADER_LEN;

    let machine = u16_at(file, coff).ok_or("truncated PE header")?;
    if machine != MACHINE_I386 && machine != MACHINE_AMD64 {
        return Err(format!("unsupported PE machine 0x{machine:x}"));
    }
    let bitness = match u16_at(file, optional) {
        Some(OPTIONAL_MAGIC_PE32) => Bitness::Bits32,
        Some(OPTIONAL_MAGIC_PE32_PLUS) => Bitness::Bits64,
        _ => return Err("unsupported PE optional header".to_string()),
    };

    parse_optional(file, nt, bitness).ok_or_else(|| "truncated PE header".to_string())
}

fn parse_file_header(file: &[u8], nt: usize) -> Option<FileHeader> {
    let coff = nt + 4;
    let optional = coff + COFF_HEADER_LEN;
    Some(FileHeader {
        nt_offset: nt,
        timestamp: u32_at(file, coff + 4)?,
        characteristics: u16_at(file, coff + 18)?,
        optional_len: usize::from(u16_at(file, coff + 16)?),
        linker: (*file.get(optional + 2)?, *file.get(optional + 3)?),
        file_alignment: u32_at(file, optional + 36)?,
        subsystem: u16_at(file, optional + 68)?,
    })
}

fn parse_optional(file: &[u8], nt: usize, bitness: Bitness) -> Option<PeHeaders> {
    let coff = nt + 4;
    let optional = coff + COFF_HEADER_LEN;
    let section_count = usize::from(u16_at(file, coff + 2)?);
    let optional_len = usize::from(u16_at(file, coff + 16)?);
    let wide = bitness == Bitness::Bits64;

    let image_base = if wide {
        u64_at(file, optional + 24)?
    } else {
        u64::from(u32_at(file, optional + 28)?)
    };
    let directory_count_at = optional + if wide { 108 } else { 92 };
    let declared = usize_at(file, directory_count_at).unwrap_or(0);
    let directories =
        parse_directories(file, directory_count_at + 4, declared.min(DIRECTORY_COUNT));

    Some(PeHeaders {
        file_header: parse_file_header(file, nt)?,
        bitness,
        image_base,
        entry_rva: u32_at(file, optional + 16)?,
        section_alignment: u32_at(file, optional + 32)?,
        size_of_image: u32_at(file, optional + 56)?,
        size_of_headers: u32_at(file, optional + 60)?,
        directories,
        sections: parse_sections(file, optional + optional_len, section_count),
        symbol_table: usize_at(file, coff + 8)?,
        symbol_count: usize_at(file, coff + 12)?,
    })
}

fn parse_directories(file: &[u8], start: usize, count: usize) -> [Directory; DIRECTORY_COUNT] {
    let mut directories = [Directory::default(); DIRECTORY_COUNT];

    for (index, directory) in directories.iter_mut().enumerate().take(count) {
        let at = start + index * 8;
        let (Some(rva), Some(size)) = (u32_at(file, at), u32_at(file, at + 4)) else {
            break;
        };
        *directory = Directory { rva, size };
    }

    directories
}

fn parse_sections(file: &[u8], start: usize, count: usize) -> Vec<SectionHeader> {
    let mut sections = Vec::new();

    for index in 0..count {
        let Some(header) = index
            .checked_mul(SECTION_HEADER_LEN)
            .and_then(|skip| start.checked_add(skip))
        else {
            break;
        };
        let Some(section) = parse_section(file, header) else {
            break;
        };
        sections.push(section);
    }

    sections
}

fn parse_section(file: &[u8], header: usize) -> Option<SectionHeader> {
    Some(SectionHeader {
        name: bytes_at(file, header, 8)?.try_into().ok()?,
        virtual_size: u32_at(file, header + 8)?,
        virtual_address: u32_at(file, header + 12)?,
        raw_size: u32_at(file, header + 16)?,
        raw_pointer: u32_at(file, header + 20)?,
        characteristics: u32_at(file, header + 36)?,
    })
}
