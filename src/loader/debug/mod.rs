use std::fmt::Write as _;
mod forms;
mod inflate;
mod lines;
mod reader;
mod units;

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::loader::debug::forms::Strings;
use crate::loader::debug::inflate::zlib;
use crate::loader::debug::reader::Reader;
use crate::loader::debug::units::{Sections, read_units};
use crate::loader::elf::elf_debug;
use crate::loader::pe::pe_debug;
use crate::loader::program::FileFormat;

pub(super) const STATEMENT: u8 = 1;
pub(super) const END: u8 = 2;
const LARGEST_SECTION: usize = 1 << 30;
const COMPRESSED_ZLIB: u32 = 1;
const COMPRESSED_ZSTD: u32 = 2;

#[derive(Clone, Copy)]
pub(crate) struct Row {
    pub(crate) address: u64,
    pub(crate) file: u32,
    pub(crate) line: u32,
    pub(crate) discriminator: u32,
    pub(crate) flags: u8,
}

impl Row {
    pub(crate) fn is_statement(&self) -> bool {
        self.flags & STATEMENT != 0
    }

    pub(crate) fn is_end(&self) -> bool {
        self.flags & END != 0
    }
}

pub(crate) struct Inline {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) depth: usize,
    pub(crate) name: String,
    pub(crate) call_file: u32,
    pub(crate) call_line: u32,
}

#[derive(Default)]
pub(super) struct Files {
    paths: Vec<String>,
    index: HashMap<String, u32>,
}

impl Files {
    pub(super) fn add(&mut self, path: String) -> u32 {
        if let Some(&known) = self.index.get(&path) {
            return known;
        }
        let next = u32::try_from(self.paths.len()).unwrap_or(u32::MAX);
        self.index.insert(path.clone(), next);
        self.paths.push(path);
        next
    }
}

pub(crate) struct DebugInfo {
    pub(crate) files: Vec<String>,
    pub(crate) rows: Vec<Row>,
    pub(crate) inlines: Vec<Inline>,
    pub(crate) units: usize,
    pub(crate) version: u16,
    pub(crate) origin: String,
}

impl DebugInfo {
    pub(crate) fn rows_at(&self, address: u64) -> &[Row] {
        let after = self.rows.partition_point(|row| row.address <= address);
        let Some(last) = after.checked_sub(1).and_then(|at| self.rows.get(at)) else {
            return &[];
        };
        if last.is_end() {
            return &[];
        }
        let first = self.rows.partition_point(|row| row.address < last.address);
        self.rows.get(first..after).unwrap_or_default()
    }

    pub(crate) fn place(&self, address: u64) -> Option<(&str, u32)> {
        let row = self.rows_at(address).last()?;
        let file = self.files.get(usize::try_from(row.file).ok()?)?;
        (row.line != 0).then_some((file.as_str(), row.line))
    }

    pub(crate) fn inlines_from(&self, start: u64, end: u64) -> &[Inline] {
        let first = self.inlines.partition_point(|inline| inline.start < start);
        let last = self.inlines.partition_point(|inline| inline.start < end);
        self.inlines.get(first..last).unwrap_or_default()
    }
}

#[derive(Default)]
pub(super) struct RawSections<'f> {
    pub(super) named: Vec<(String, Cow<'f, [u8]>)>,
    pub(super) problems: Vec<String>,
}

impl<'f> RawSections<'f> {
    pub(super) fn add(&mut self, name: &str, bytes: &'f [u8], compressed: Option<bool>) {
        let (stem, zipped) = match (name.strip_prefix(".zdebug"), name.strip_prefix("__debug")) {
            (Some(rest), _) => (format!(".debug{rest}"), true),
            (None, Some(rest)) => (format!(".debug{rest}"), false),
            (None, None) => (name.to_string(), false),
        };
        let data = match (compressed, zipped) {
            (Some(wide), _) => self.elf_compressed(&stem, bytes, wide),
            (None, true) => gnu_compressed(bytes),
            (None, false) => Some(Cow::Borrowed(bytes)),
        };
        if let Some(data) = data {
            self.named.push((stem, data));
        }
    }

    fn elf_compressed(&mut self, name: &str, bytes: &[u8], wide: bool) -> Option<Cow<'f, [u8]>> {
        let mut reader = Reader::new(bytes, 0);
        let kind = reader.u32()?;
        let size = if wide {
            reader.u32()?;
            reader.u64()?
        } else {
            u64::from(reader.u32()?)
        };
        reader.take(if wide { 8 } else { 4 })?;
        let limit = usize::try_from(size).ok()?.min(LARGEST_SECTION);
        match kind {
            COMPRESSED_ZLIB => zlib(bytes.get(reader.at..)?, limit).map(Cow::Owned),
            COMPRESSED_ZSTD => {
                self.problems.push(format!(
                    "{name} is zstd compressed, which kestro cannot read"
                ));
                None
            }
            _ => None,
        }
    }

    fn section(&self, name: &str) -> &[u8] {
        self.named
            .iter()
            .find(|(found, _)| found == name)
            .map_or(&[][..], |(_, bytes)| bytes.as_ref())
    }

    pub(super) fn has_debug_info(&self) -> bool {
        !self.section(".debug_info").is_empty() || !self.section(".debug_line").is_empty()
    }
}

fn gnu_compressed(bytes: &[u8]) -> Option<Cow<'static, [u8]>> {
    let header = bytes.get(..12)?;
    if header.get(..4)? != b"ZLIB" {
        return None;
    }
    let size = u64::from_be_bytes(header.get(4..12)?.try_into().ok()?);
    let limit = usize::try_from(size).ok()?.min(LARGEST_SECTION);
    zlib(bytes.get(12..)?, limit).map(Cow::Owned)
}

fn resolved(pending: &units::Pending, found: &units::Found) -> Vec<Inline> {
    let name = found.name(pending.origin);
    pending
        .ranges
        .iter()
        .filter(|(start, end)| start < end)
        .map(|&(start, end)| Inline {
            start,
            end,
            depth: pending.depth,
            name: name.clone(),
            call_file: pending.call_file,
            call_line: pending.call_line,
        })
        .collect()
}

pub(super) fn read(raw: &RawSections<'_>, origin: String) -> Option<DebugInfo> {
    if !raw.has_debug_info() {
        return None;
    }
    let strings = Strings {
        plain: raw.section(".debug_str"),
        of_lines: raw.section(".debug_line_str"),
        offsets: raw.section(".debug_str_offsets"),
    };
    let sections = Sections {
        info: raw.section(".debug_info"),
        abbreviations: raw.section(".debug_abbrev"),
        lines: raw.section(".debug_line"),
        ranges: raw.section(".debug_ranges"),
        range_lists: raw.section(".debug_rnglists"),
        addresses: raw.section(".debug_addr"),
        strings,
    };
    let (mut files, mut rows) = (Files::default(), Vec::new());
    let mut found = read_units(&sections, &mut files, &mut rows);
    rows.sort_by_key(|row| (row.address, row.flags & END == 0));
    let pending = std::mem::take(&mut found.inlined);
    let mut inlines: Vec<Inline> = pending
        .into_iter()
        .flat_map(|one| resolved(&one, &found))
        .collect();
    inlines.sort_by_key(|inline| (inline.start, inline.depth));
    Some(DebugInfo {
        files: files.paths,
        rows,
        inlines,
        units: found.units,
        version: found.version,
        origin,
    })
}

const LARGEST_DEBUG_FILE: u64 = 1 << 31;

#[derive(Default)]
pub(crate) struct DebugResult {
    pub(crate) info: Option<DebugInfo>,
    pub(crate) notes: Vec<String>,
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn read_file(path: &Path) -> Option<Vec<u8>> {
    let size = std::fs::metadata(path).ok()?.len();
    if size > LARGEST_DEBUG_FILE {
        return None;
    }
    std::fs::read(path).ok()
}

fn from_elf_bytes(file: &[u8], origin: String, notes: &mut Vec<String>) -> Option<DebugInfo> {
    let found = elf_debug(file)?;
    let mut raw = RawSections::default();
    for (name, data, compressed) in found.sections {
        raw.add(&name, data, compressed);
    }
    notes.append(&mut raw.problems);
    read(&raw, origin)
}

fn candidates(
    path: Option<&Path>,
    link: (Option<&[u8]>, Option<&str>),
    directories: &[PathBuf],
) -> Vec<(PathBuf, bool)> {
    let mut found = Vec::new();
    if let Some(id) = link.0.filter(|id| id.len() > 1) {
        let hex = id.iter().fold(String::new(), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        });
        for directory in directories {
            let leaf = format!(
                "{}/{}.debug",
                hex.get(..2).unwrap_or_default(),
                hex.get(2..).unwrap_or_default()
            );
            found.push((directory.join(".build-id").join(leaf), false));
        }
    }
    let (Some(name), Some(folder)) = (link.1, path.and_then(Path::parent)) else {
        return found;
    };
    found.push((folder.join(name), true));
    found.push((folder.join(".debug").join(name), true));
    for directory in directories {
        let relative = folder.strip_prefix("/").unwrap_or(folder);
        found.push((directory.join(relative).join(name), true));
    }
    found
}

fn separate(
    file: &[u8],
    path: Option<&Path>,
    directories: &[PathBuf],
    notes: &mut Vec<String>,
) -> Option<DebugInfo> {
    let own = elf_debug(file)?;
    let link = own.link.as_ref().map(|(name, crc)| (name.as_str(), *crc));
    let tried = candidates(
        path,
        (own.build_id.as_deref(), link.map(|(name, _)| name)),
        directories,
    );
    for (candidate, checked) in &tried {
        let Some(bytes) = read_file(candidate) else {
            continue;
        };
        if *checked && link.is_some_and(|(_, crc)| crc32(&bytes) != crc) {
            notes.push(format!(
                "{} does not match the debug link checksum",
                candidate.display()
            ));
            continue;
        }
        if let Some(info) = from_elf_bytes(&bytes, candidate.display().to_string(), notes) {
            return Some(info);
        }
    }
    if !tried.is_empty() {
        let list: Vec<String> = tried
            .iter()
            .map(|(candidate, _)| candidate.display().to_string())
            .collect();
        notes.push(format!(
            "no separate debug file found; tried {}",
            list.join(", ")
        ));
    }
    None
}

pub(super) fn find(
    format: FileFormat,
    file: &[u8],
    path: Option<&Path>,
    directories: &[PathBuf],
) -> DebugResult {
    let mut result = DebugResult::default();
    result.info = match format {
        FileFormat::Elf => from_elf_bytes(file, "the file itself".to_string(), &mut result.notes)
            .or_else(|| separate(file, path, directories, &mut result.notes)),
        FileFormat::Pe => {
            let mut raw = RawSections::default();
            for (name, data) in pe_debug(file) {
                raw.add(&name, data, None);
            }
            result.notes.append(&mut raw.problems);
            read(&raw, "the file itself".to_string())
        }
        FileFormat::MachO => {
            result.notes.push(
                "Mach-O debug information lives in a .dSYM bundle, which kestro does not read"
                    .to_string(),
            );
            None
        }
        FileFormat::Raw => None,
    };
    if result.info.is_none() && result.notes.is_empty() {
        result
            .notes
            .push("the file has no DWARF debug information".to_string());
    }
    result
}
