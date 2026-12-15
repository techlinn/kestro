use std::fmt::Write as _;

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
