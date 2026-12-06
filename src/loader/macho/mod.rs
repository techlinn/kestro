mod overview;
mod stubs;
mod symbols;
mod unwind;

use crate::loader::fields::{bytes_at, printable_name, u32_at, u64_at};
use crate::loader::image::{Bitness, Image, Region, Span};
use crate::loader::program::{FileFormat, Program, RootKind};

const MAGIC_64: u32 = 0xfeed_facf;
const MAGIC_32: u32 = 0xfeed_face;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const CPU_X86_64: u32 = 0x0100_0007;
const MOST_FAT_ARCHES: u32 = 20;
const HEADER_LEN: usize = 32;
const MOST_COMMANDS: u32 = 4096;
const SEGMENT_64: u32 = 0x19;
const MAIN: u32 = 0x8000_0028;
const UNIX_THREAD: u32 = 0x5;
const THREAD_STATE_64: u32 = 4;
const SEGMENT_LEN: usize = 72;
const SECTION_LEN: usize = 80;
const PROTECT_WRITE: u32 = 2;
const PROTECT_EXECUTE: u32 = 4;
const PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const SOME_INSTRUCTIONS: u32 = 0x400;
const SECTION_TYPE: u32 = 0xff;

pub(super) struct Command {
    pub(super) kind: u32,
    pub(super) at: usize,
    pub(super) len: usize,
}

pub(super) struct Segment {
    pub(super) name: String,
    pub(super) address: u64,
    pub(super) memory_len: u64,
    pub(super) offset: u64,
    pub(super) file_len: u64,
    pub(super) protection: u32,
    pub(super) sections: Vec<Section>,
}

pub(super) struct Section {
    pub(super) name: String,
    pub(super) address: u64,
    pub(super) len: u64,
    pub(super) flags: u32,
    pub(super) first_indirect: u32,
}

pub(super) struct MachHeaders {
    pub(super) file_kind: u32,
    pub(super) commands: Vec<Command>,
    pub(super) segments: Vec<Segment>,
    pub(super) fat: Option<(u64, u32)>,
}

pub(super) fn is_macho(file: &[u8]) -> bool {
    let little = u32_at(file, 0);
    let big = file
        .get(..4)
        .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
    matches!(little, Some(MAGIC_64 | MAGIC_32)) || is_fat(file, big)
}

fn is_fat(file: &[u8], magic: Option<u32>) -> bool {
    matches!(magic, Some(FAT_MAGIC | FAT_MAGIC_64))
        && big_u32(file, 4).is_some_and(|count| (1..=MOST_FAT_ARCHES).contains(&count))
}

fn big_u32(file: &[u8], at: usize) -> Option<u32> {
    let bytes = file.get(at..at + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn big_u64(file: &[u8], at: usize) -> Option<u64> {
    Some(u64::from(big_u32(file, at)?) << 32 | u64::from(big_u32(file, at + 4)?))
}

type Slice = (Vec<u8>, Option<(u64, u32)>);

fn thin_slice(file: Vec<u8>) -> Result<Slice, String> {
    let magic = big_u32(&file, 0);
    if !is_fat(&file, magic) {
        return Ok((file, None));
    }
    let wide = magic == Some(FAT_MAGIC_64);
    let entry_len = if wide { 32 } else { 20 };
    let count = big_u32(&file, 4).unwrap_or(0);
    for index in 0..usize::try_from(count).unwrap_or(0) {
        let at = 8 + index * entry_len;
        if big_u32(&file, at) != Some(CPU_X86_64) {
            continue;
        }
        let (offset, len) = if wide {
            (big_u64(&file, at + 8), big_u64(&file, at + 16))
        } else {
            (
                big_u32(&file, at + 8).map(u64::from),
                big_u32(&file, at + 12).map(u64::from),
            )
        };
        let slice = offset
            .zip(len)
            .and_then(|(offset, len)| {
                Some((usize::try_from(offset).ok()?, usize::try_from(len).ok()?))
            })
            .and_then(|(offset, len)| bytes_at(&file, offset, len).map(|bytes| (offset, bytes)));
        if let Some((offset, bytes)) = slice {
            return Ok((bytes.to_vec(), Some((offset as u64, count))));
        }
    }
    Err("fat Mach-O file without an x86-64 slice".to_string())
}

pub(super) fn read_macho(file: Vec<u8>, describe: bool) -> Result<Program, String> {
    let (file, fat) = thin_slice(file)?;
    let headers = parse_headers(&file, fat)?;
    let image = map_segments(file, &headers);
    let mut program = Program::new(FileFormat::MachO, image);
    if let Some(entry) = entry_point(&program.image, &headers) {
        program.entry = Some(entry);
        program.add_root(entry, RootKind::Entry);
    }
    program.relocatable = headers.file_kind != EXECUTE;
    symbols::read_symbols(&mut program, &headers);
    symbols::read_function_starts(&mut program, &headers);
    stubs::read_imports(&mut program, &headers);
    unwind::read_unwind_starts(&mut program, &headers);
    if describe {
        program.overview = Some(overview::describe(&program, &headers));
    }
    Ok(program)
}

const EXECUTE: u32 = 2;

fn parse_headers(file: &[u8], fat: Option<(u64, u32)>) -> Result<MachHeaders, String> {
    match u32_at(file, 0) {
        Some(MAGIC_64) => {}
        Some(MAGIC_32) => return Err("32-bit Mach-O files are not supported".to_string()),
        _ => return Err("not a Mach-O file".to_string()),
    }
    let cpu = u32_at(file, 4).ok_or("truncated Mach-O header")?;
    if cpu != CPU_X86_64 {
        return Err(format!("unsupported Mach-O CPU type {cpu:#x}"));
    }
    let file_kind = u32_at(file, 12).ok_or("truncated Mach-O header")?;
    let count = u32_at(file, 16)
        .ok_or("truncated Mach-O header")?
        .min(MOST_COMMANDS);
    let mut commands = Vec::new();
    let mut at = HEADER_LEN;
    for _ in 0..count {
        let (Some(kind), Some(len)) = (u32_at(file, at), u32_at(file, at + 4)) else {
            break;
        };
        let len = usize::try_from(len).unwrap_or(0);
        if len < 8 || at.saturating_add(len) > file.len() {
            break;
        }
        commands.push(Command { kind, at, len });
        at += len;
    }
    let segments = commands
        .iter()
        .filter(|command| command.kind == SEGMENT_64)
        .filter_map(|command| read_segment(file, command))
        .collect();
    Ok(MachHeaders {
        file_kind,
        commands,
        segments,
        fat,
    })
}

pub(super) fn fixed_name(file: &[u8], at: usize) -> String {
    let raw = bytes_at(file, at, 16).unwrap_or(&[]);
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    printable_name(&raw[..end])
}

fn read_segment(file: &[u8], command: &Command) -> Option<Segment> {
    let at = command.at;
    let count = usize::try_from(u32_at(file, at + 64)?).ok()?;
    let room = command.len.saturating_sub(SEGMENT_LEN) / SECTION_LEN;
    let sections = (0..count.min(room))
        .filter_map(|index| read_section(file, at + SEGMENT_LEN + index * SECTION_LEN))
        .collect();
    Some(Segment {
        name: fixed_name(file, at + 8),
        address: u64_at(file, at + 24)?,
        memory_len: u64_at(file, at + 32)?,
        offset: u64_at(file, at + 40)?,
        file_len: u64_at(file, at + 48)?,
        protection: u32_at(file, at + 60)?,
        sections,
    })
}

fn read_section(file: &[u8], at: usize) -> Option<Section> {
    Some(Section {
        name: fixed_name(file, at),
        address: u64_at(file, at + 32)?,
        len: u64_at(file, at + 40)?,
        flags: u32_at(file, at + 64)?,
        first_indirect: u32_at(file, at + 68)?,
    })
}

impl Section {
    pub(super) fn is_code(&self) -> bool {
        self.flags & (PURE_INSTRUCTIONS | SOME_INSTRUCTIONS) != 0
    }

    pub(super) fn kind(&self) -> u32 {
        self.flags & SECTION_TYPE
    }
}

fn map_segments(file: Vec<u8>, headers: &MachHeaders) -> Image {
    let mapped: Vec<&Segment> = headers
        .segments
        .iter()
        .filter(|segment| segment.protection != 0 && segment.memory_len > 0)
        .collect();
    let base = mapped
        .iter()
        .map(|segment| segment.address)
        .min()
        .unwrap_or(0);
    let mut image = Image::new(Bitness::Bits64, base, file);
    image.no_execute = true;
    let file_len = image.file().len();
    for segment in &mapped {
        let first = usize::try_from(segment.offset)
            .unwrap_or(usize::MAX)
            .min(file_len);
        let backed = usize::try_from(segment.file_len.min(segment.memory_len))
            .unwrap_or(0)
            .min(file_len - first);
        image.map_span(Span {
            start: segment.address,
            file_range: first..first + backed,
            virtual_len: segment.memory_len,
        });
        add_regions(&mut image, segment);
    }
    image.sort_regions();
    image
}

fn add_regions(image: &mut Image, segment: &Segment) {
    let executable = segment.protection & PROTECT_EXECUTE != 0;
    let writable = segment.protection & PROTECT_WRITE != 0;
    let sections: Vec<&Section> = segment
        .sections
        .iter()
        .filter(|section| section.len > 0)
        .collect();
    if sections.is_empty() {
        image.add_region(Region {
            start: segment.address,
            end: segment.address.saturating_add(segment.memory_len),
            name: segment.name.clone(),
            executable,
            code: executable,
            writable,
        });
        return;
    }
    for section in sections {
        image.add_region(Region {
            start: section.address,
            end: section.address.saturating_add(section.len),
            name: section.name.clone(),
            executable,
            code: executable && section.is_code(),
            writable,
        });
    }
}

fn entry_point(image: &Image, headers: &MachHeaders) -> Option<u64> {
    let file = image.file();
    for command in &headers.commands {
        if command.kind == MAIN {
            let offset = u64_at(file, command.at + 8)?;
            let text = headers
                .segments
                .iter()
                .find(|segment| segment.offset == 0 && segment.file_len > 0)?;
            return Some(text.address + offset);
        }
        let state = u32_at(file, command.at + 8);
        if command.kind == UNIX_THREAD && state == Some(THREAD_STATE_64) {
            return u64_at(file, command.at + 16 + 16 * 8);
        }
    }
    None
}
