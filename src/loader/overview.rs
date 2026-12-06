use std::fmt::Write as _;

use crate::loader::fields::printable_name;
use crate::loader::image::Image;

const ENTROPY_FLOOR: usize = 4096;
const GO_BUILD_INFO: &[u8] = b"\xff Go buildinf:";
const GO_INLINE_VERSION: u8 = 2;
const RUSTC_PATH: &[u8] = b"/rustc/";
const COMMIT_DIGITS: usize = 40;
const LONGEST_VERSION: usize = 64;

pub(crate) struct Overview {
    pub(crate) file_size: u64,
    pub(crate) kind: String,
    pub(crate) facts: Vec<Fact>,
    pub(crate) layout_name: &'static str,
    pub(crate) layout: Vec<LayoutRow>,
    pub(crate) anomalies: Vec<Anomaly>,
}

pub(crate) struct Fact {
    pub(crate) key: &'static str,
    pub(crate) value: String,
}

pub(crate) struct LayoutRow {
    pub(crate) name: String,
    pub(crate) address: u64,
    pub(crate) memory_size: u64,
    pub(crate) file_offset: u64,
    pub(crate) file_size: u64,
    pub(crate) permissions: Permissions,
    pub(crate) entropy: Option<f64>,
    pub(crate) note: String,
}

#[derive(Clone, Copy)]
pub(crate) struct Permissions {
    pub(crate) read: bool,
    pub(crate) write: bool,
    pub(crate) execute: bool,
}

pub(crate) struct Anomaly {
    pub(crate) rule: &'static str,
    pub(crate) text: String,
}

impl Overview {
    pub(super) fn new(file_size: usize, kind: String, layout_name: &'static str) -> Self {
        Overview {
            file_size: file_size as u64,
            kind,
            facts: Vec::new(),
            layout_name,
            layout: Vec::new(),
            anomalies: Vec::new(),
        }
    }

    pub(super) fn fact(&mut self, key: &'static str, value: String) {
        self.facts.push(Fact { key, value });
    }

    pub(super) fn anomaly(&mut self, rule: &'static str, text: String) {
        self.anomalies.push(Anomaly { rule, text });
    }
}

pub(crate) fn counted_noun(count: u64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

#[expect(
    clippy::cast_precision_loss,
    reason = "byte counts stay far below 2^52"
)]
pub(super) fn entropy(bytes: &[u8]) -> Option<f64> {
    if bytes.len() < ENTROPY_FLOOR {
        return None;
    }
    let mut counts = [0u64; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }

    let total = bytes.len() as f64;
    let bits = counts.iter().filter(|&&count| count > 0).map(|&count| {
        let share = count as f64 / total;
        -share * share.log2()
    });
    Some(bits.sum::<f64>() + 0.0)
}

pub(super) fn leading_magic(bytes: &[u8]) -> String {
    let named = [
        (&b"MZ"[..], "MZ executable"),
        (b"PK\x03\x04", "zip"),
        (b"7z\xbc\xaf\x27\x1c", "7z"),
        (b"Rar!", "rar"),
        (b"\x7fELF", "ELF"),
        (b"UPX!", "UPX pack header"),
        (b"{", "text starting with {"),
        (b"\x1f\x8b", "gzip"),
        (b"MSCF", "cab"),
    ];
    let name = named
        .iter()
        .find(|(magic, _)| bytes.starts_with(magic))
        .map(|(_, name)| *name);
    let hex: Vec<String> = bytes
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    match name {
        Some(name) => format!("{name} ({})", hex.join(" ")),
        None => hex.join(" "),
    }
}

pub(super) fn runtime_markers(image: &Image) -> Vec<String> {
    let mut found = Vec::new();
    found.extend(go_version(image));
    found.extend(rust_commit(image));
    found
}

fn go_version(image: &Image) -> Option<String> {
    for span in 0..image.spans().len() {
        let bytes = image.span_bytes(span);
        let Some(offset) = aligned_find(bytes, GO_BUILD_INFO, 16) else {
            continue;
        };
        let address = image.spans()[span].start + offset as u64;
        let version = inline_go_version(&bytes[offset..]);
        return Some(match version {
            Some(version) => format!("Go {version} (build info at {address:#x})"),
            None => format!("Go (build info at {address:#x})"),
        });
    }
    None
}

fn inline_go_version(header: &[u8]) -> Option<String> {
    let flags = *header.get(GO_BUILD_INFO.len() + 1)?;
    if flags & GO_INLINE_VERSION == 0 {
        return None;
    }
    let len = usize::from(*header.get(32)?);
    let text = header.get(33..33 + len.min(LONGEST_VERSION))?;
    Some(printable_name(text.strip_prefix(b"go").unwrap_or(text)))
}

fn rust_commit(image: &Image) -> Option<String> {
    (0..image.spans().len()).find_map(|span| commit_in(image.span_bytes(span)))
}

fn commit_in(bytes: &[u8]) -> Option<String> {
    let mut from = 0;
    while let Some(found) = find(&bytes[from..], RUSTC_PATH) {
        let digits_at = from + found + RUSTC_PATH.len();
        let commit = bytes
            .get(digits_at..digits_at + COMMIT_DIGITS)
            .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit));
        if let Some(commit) = commit {
            return Some(format!(
                "Rust (rustc commit {})",
                printable_name(&commit[..12])
            ));
        }
        from = digits_at;
    }
    None
}

pub(super) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut from = 0;
    while let Some(position) = haystack.get(from..)?.iter().position(|&byte| byte == first) {
        let at = from + position;
        if haystack.get(at..at + needle.len()) == Some(needle) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

fn aligned_find(haystack: &[u8], needle: &[u8], alignment: usize) -> Option<usize> {
    let mut from = 0;
    while let Some(found) = find(haystack.get(from..)?, needle) {
        let at = from + found;
        if at % alignment == 0 {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

pub(super) fn readable(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&byte| {
            if byte == b' ' || byte.is_ascii_graphic() {
                char::from(byte)
            } else {
                '?'
            }
        })
        .collect()
}

pub(super) fn quoted(bytes: &[u8]) -> String {
    let mut text = String::from("\"");
    for &byte in bytes {
        match byte {
            0x20..=0x7E if byte != b'"' && byte != b'\\' => text.push(char::from(byte)),
            _ => {
                let _ = write!(text, "\\x{byte:02x}");
            }
        }
    }
    text.push('"');
    text
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}
