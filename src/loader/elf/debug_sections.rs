use crate::loader::elf::headers::{ElfHeaders, parse_headers};
use crate::loader::elf::mapping::section_name;
use crate::loader::fields::{bytes_at, c_string_at, u32_at};
use crate::loader::image::Bitness;

const SECTION_NOBITS: u32 = 8;
const SECTION_COMPRESSED: u64 = 0x800;
const NOTE_BUILD_ID: u32 = 3;
const LONGEST_LINK: usize = 4096;

pub(in crate::loader) struct ElfDebug<'f> {
    pub(in crate::loader) sections: Vec<(String, &'f [u8], Option<bool>)>,
    pub(in crate::loader) build_id: Option<Vec<u8>>,
    pub(in crate::loader) link: Option<(String, u32)>,
}

fn build_id(data: &[u8]) -> Option<Vec<u8>> {
    let name_size = usize::try_from(u32_at(data, 0)?).ok()?;
    let size = usize::try_from(u32_at(data, 4)?).ok()?;
    if u32_at(data, 8)? != NOTE_BUILD_ID {
        return None;
    }
    let start = 12usize.checked_add(name_size.next_multiple_of(4))?;
    bytes_at(data, start, size).map(<[u8]>::to_vec)
}

fn debug_link(data: &[u8]) -> Option<(String, u32)> {
    let name = c_string_at(data, 0, LONGEST_LINK)?;
    let at = (name.len() + 1).next_multiple_of(4);
    let crc = u32_at(data, at)?;
    Some((String::from_utf8_lossy(name).into_owned(), crc))
}

fn named(file: &[u8], headers: &ElfHeaders) -> Vec<(String, u64, u64, u64)> {
    let Some(names) = headers.sections.get(headers.section_names) else {
        return Vec::new();
    };
    headers
        .sections
        .iter()
        .filter(|section| section.kind != SECTION_NOBITS)
        .map(|section| {
            (
                section_name(file, names.offset, section),
                section.offset,
                section.len,
                section.flags,
            )
        })
        .collect()
}

pub(in crate::loader) fn elf_debug(file: &[u8]) -> Option<ElfDebug<'_>> {
    let headers = parse_headers(file).ok()?;
    let wide = headers.layout == Bitness::Bits64;
    let mut found = ElfDebug {
        sections: Vec::new(),
        build_id: None,
        link: None,
    };
    for (name, offset, len, flags) in named(file, &headers) {
        let Some(data) = usize::try_from(offset)
            .ok()
            .zip(usize::try_from(len).ok())
            .and_then(|(at, size)| bytes_at(file, at, size))
        else {
            continue;
        };
        match name.as_str() {
            ".note.gnu.build-id" => found.build_id = build_id(data),
            ".gnu_debuglink" => found.link = debug_link(data),
            debug if debug.starts_with(".debug_") || debug.starts_with(".zdebug_") => {
                let compressed = (flags & SECTION_COMPRESSED != 0).then_some(wide);
                found.sections.push((name, data, compressed));
            }
            _ => {}
        }
    }
    Some(found)
}
