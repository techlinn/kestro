use std::fmt::Write as _;

use crate::loader::Image;
use crate::loader::pe::headers::PeHeaders;

const DIR_RESOURCE: usize = 2;
const RT_VERSION: u64 = 16;
const SUBDIRECTORY: u64 = 0x8000_0000;
const FIXED_SIGNATURE: u32 = 0xfeef_04bd;
const LONGEST_VERSION: usize = 0x1_0000;
const MOST_BLOCKS: usize = 256;
const LONGEST_TEXT: usize = 160;
const SHOWN: [(&str, &str); 4] = [
    ("CompanyName", "company"),
    ("FileDescription", "description"),
    ("OriginalFilename", "original name"),
    ("ProductName", "product"),
];

struct Block<'d> {
    key: String,
    value: &'d [u8],
    children: usize,
    end: usize,
}

pub(super) fn version_text(image: &Image, headers: &PeHeaders) -> Option<String> {
    let directory = headers.directories[DIR_RESOURCE];
    if directory.rva == 0 {
        return None;
    }
    let root = headers.va(u64::from(directory.rva));
    let types = entry(image, root, root, Some(RT_VERSION))?;
    let names = entry(image, root, types, None)?;
    let languages = entry(image, root, names, None)?;
    let rva = image.load(languages, 4)?;
    let size = usize::try_from(image.load(languages + 4, 4)?).ok()?;
    let data = image.bytes_at(headers.va(rva), size.min(LONGEST_VERSION))?;
    describe(data)
}

fn entry(image: &Image, root: u64, directory: u64, id: Option<u64>) -> Option<u64> {
    let named = image.load(directory + 12, 2)?;
    let numbered = image.load(directory + 14, 2)?;
    let count = named.checked_add(numbered)?.min(MOST_BLOCKS as u64);
    let found = (0..count)
        .map(|index| directory + 16 + index * 8)
        .find(|&at| id.is_none_or(|id| image.load(at, 4) == Some(id)))?;
    let offset = image.load(found + 4, 4)?;
    Some(root + (offset & !SUBDIRECTORY))
}

fn describe(data: &[u8]) -> Option<String> {
    let root = block(data, 0)?;
    if root.key != "VS_VERSION_INFO" {
        return None;
    }
    let mut text = String::new();
    if let Some(version) = fixed_version(root.value) {
        text.push_str(&version);
    }
    let strings = strings(data, &root);
    for (key, label) in SHOWN {
        if let Some((_, value)) = strings.iter().find(|(name, _)| name == key) {
            let separator = if text.is_empty() { "" } else { ", " };
            let _ = write!(text, "{separator}{label} {value:?}");
        }
    }
    (!text.is_empty()).then_some(text)
}

fn fixed_version(value: &[u8]) -> Option<String> {
    let word = |at: usize| {
        value
            .get(at..at + 4)
            .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    };
    if word(0)? != FIXED_SIGNATURE {
        return None;
    }
    let (high, low) = (word(8)?, word(12)?);
    Some(format!(
        "file {}.{}.{}.{}",
        high >> 16,
        high & 0xffff,
        low >> 16,
        low & 0xffff
    ))
}

fn strings(data: &[u8], root: &Block<'_>) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for info in child_blocks(data, root) {
        if info.key != "StringFileInfo" {
            continue;
        }
        for table in child_blocks(data, &info) {
            found.extend(
                child_blocks(data, &table)
                    .into_iter()
                    .map(|string| (string.key, utf16_text(string.value))),
            );
        }
    }
    found
}

fn child_blocks<'d>(data: &'d [u8], parent: &Block<'_>) -> Vec<Block<'d>> {
    let mut found = Vec::new();
    let mut at = parent.children;
    while at < parent.end && found.len() < MOST_BLOCKS {
        let Some(child) = block(data, at) else {
            break;
        };
        at = child.end.next_multiple_of(4);
        found.push(child);
    }
    found
}

fn block(data: &[u8], at: usize) -> Option<Block<'_>> {
    let half = |offset: usize| {
        data.get(offset..offset + 2)
            .map(|bytes| usize::from(u16::from_le_bytes([bytes[0], bytes[1]])))
    };
    let length = half(at)?;
    let value_len = half(at + 2)?;
    let text = half(at + 4)? == 1;
    let end = at.checked_add(length)?.min(data.len());
    if length < 6 || end <= at + 6 {
        return None;
    }
    let key_units = (at + 6..end)
        .step_by(2)
        .take_while(|&offset| half(offset).is_some_and(|unit| unit != 0))
        .count();
    let key = utf16_text(data.get(at + 6..at + 6 + key_units * 2)?);
    let value_at = (at + 6 + key_units * 2 + 2).next_multiple_of(4);
    let value_bytes = if text { value_len * 2 } else { value_len };
    let value_end = value_at.saturating_add(value_bytes).min(end);
    let value = data.get(value_at.min(value_end)..value_end)?;
    Some(Block {
        key,
        value,
        children: value_end.next_multiple_of(4),
        end,
    })
}

fn utf16_text(bytes: &[u8]) -> String {
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .take_while(|&unit| unit != 0)
        .take(LONGEST_TEXT);
    char::decode_utf16(units)
        .map(|unit| unit.map_or('?', |letter| if letter.is_control() { '?' } else { letter }))
        .collect()
}
