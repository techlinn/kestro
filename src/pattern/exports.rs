use std::fmt::Write as _;
use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use crate::pattern::Pattern;
use crate::pattern::yara::Part;

const FULL: u8 = 0xff;
const HIGH: u8 = 0xf0;
const LOW: u8 = 0x0f;
const MACHO_MAGICS: [u32; 5] = [
    0xfeed_face,
    0xfeed_facf,
    0xcefa_edfe,
    0xcffa_edfe,
    0xcafe_babe,
];
const PAIRS_PER_ROW: usize = 6;
const COFF_MACHINES: [[u8; 2]; 2] = [[0x4c, 0x01], [0x64, 0x86]];

pub(crate) fn magic(path: &Path) -> Option<[u8; 4]> {
    let mut head = [0u8; 4];
    File::open(path)
        .and_then(|mut file| file.read_exact(&mut head))
        .ok()?;
    Some(head)
}

pub(crate) fn looks_executable(head: [u8; 4]) -> bool {
    clamav_target(Some(head)) != 0 || COFF_MACHINES.contains(&[head[0], head[1]])
}

pub(crate) fn clamav_target(head: Option<[u8; 4]>) -> u8 {
    match head {
        Some(head) if head.starts_with(b"MZ") => 1,
        Some(head) if head == *b"\x7fELF" => 6,
        Some(head) if MACHO_MAGICS.contains(&u32::from_be_bytes(head)) => 9,
        _ => 0,
    }
}

pub(crate) fn clamav_split(
    first: &[(u8, u8)],
    (low, high): (u64, u64),
    second: &[(u8, u8)],
) -> Option<String> {
    if !anchored(first) && !anchored(second) {
        return None;
    }
    let tail = first
        .iter()
        .rev()
        .take_while(|&&(_, mask)| !expressible(mask))
        .count();
    let lead = second
        .iter()
        .take_while(|&&(_, mask)| !expressible(mask))
        .count();
    let left = first.get(..first.len() - tail)?;
    let right = second.get(lead..)?;
    let slack = u64::try_from(tail + lead).ok()?;
    Some(format!(
        "{}{{{}-{}}}{}",
        tokens(left, true),
        low + slack,
        high + slack,
        tokens(right, true)
    ))
}

pub(crate) fn clamav_body(bytes: &[(u8, u8)]) -> Option<String> {
    anchored(bytes).then(|| tokens(bytes, true))
}

fn anchored(bytes: &[(u8, u8)]) -> bool {
    bytes
        .windows(2)
        .any(|pair| pair[0].1 == FULL && pair[1].1 == FULL)
}

fn expressible(mask: u8) -> bool {
    matches!(mask, FULL | HIGH | LOW)
}

fn tokens(bytes: &[(u8, u8)], braces: bool) -> String {
    let mut body = String::new();
    let mut free = 0usize;
    for &(value, mask) in bytes {
        if !expressible(mask) {
            free += 1;
            continue;
        }
        body.push_str(&gap(free, braces));
        free = 0;
        let _ = match mask {
            FULL => write!(body, "{value:02x}"),
            HIGH => write!(body, "{:x}?", value >> 4),
            _ => write!(body, "?{:x}", value & LOW),
        };
    }
    body.push_str(&gap(free, braces));
    body
}

pub(crate) const NOT_CLAMAV: &str = "not expressible: ClamAV needs two fixed bytes in a row";

pub(crate) fn clamav(pattern: &Pattern, name: &str, target: u8) -> String {
    clamav_body(pattern.bytes()).map_or_else(
        || NOT_CLAMAV.to_string(),
        |body| format!("{name}:{target}:*:{body}"),
    )
}

fn gap(free: usize, braces: bool) -> String {
    match free {
        0 => String::new(),
        _ if free == 1 || !braces => "??".repeat(free),
        _ => format!("{{{free}}}"),
    }
}

pub(crate) fn clamav_parts(parts: &[Part]) -> Option<String> {
    let anchored = parts
        .iter()
        .any(|part| matches!(part, Part::Plain(bytes) if anchored(bytes)));
    anchored.then(|| {
        parts.iter().fold(String::new(), |mut body, part| {
            match part {
                Part::Plain(bytes) => body.push_str(&tokens(bytes, true)),
                Part::Either(own, other) => {
                    let _ = write!(body, "({}|{})", tokens(own, false), tokens(other, false));
                }
            }
            body
        })
    })
}

pub(crate) fn cheat_engine(pattern: &Pattern, name: &str, module: Option<&str>) -> String {
    let bytes = crate::pattern::yara::yara_hex(pattern.bytes());
    let scan = match module {
        Some(module) if !module.contains([',', ')', ' ']) => {
            format!("aobscanmodule({name},{module},{bytes})")
        }
        _ => format!("aobscan({name},{bytes})"),
    };
    format!("[ENABLE]\n{scan}\nregistersymbol({name})\n[DISABLE]\nunregistersymbol({name})\n")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Snippet {
    Rust,
    C,
}

pub(crate) fn parse_snippet(text: &str) -> Result<Snippet, String> {
    match text {
        "rust" => Ok(Snippet::Rust),
        "c" => Ok(Snippet::C),
        other => Err(format!("--format takes rust or c, not {other:?}")),
    }
}

pub(crate) fn snippet(pattern: &Pattern, form: Snippet) -> String {
    match form {
        Snippet::Rust => rust(pattern),
        Snippet::C => c(pattern),
    }
}

fn pair_rows(pattern: &Pattern, (open, close): (&str, &str)) -> String {
    let pairs: Vec<String> = pattern
        .bytes()
        .iter()
        .map(|&(value, mask)| format!("{open}0x{:02x}, 0x{mask:02x}{close}", value & mask))
        .collect();
    pairs
        .chunks(PAIRS_PER_ROW)
        .fold(String::new(), |mut rows, row| {
            let _ = writeln!(rows, "    {},", row.join(", "));
            rows
        })
}

fn rust(pattern: &Pattern) -> String {
    format!(
        "const PATTERN: [(u8, u8); {}] = [\n{}];\n\nfn find(haystack: &[u8]) -> Option<usize> {{\n    haystack.windows(PATTERN.len()).position(|window| {{\n        window\n            .iter()\n            .zip(PATTERN)\n            .all(|(&byte, (value, mask))| byte & mask == value)\n    }})\n}}\n",
        pattern.bytes().len(),
        pair_rows(pattern, ("(", ")"))
    )
}

fn c(pattern: &Pattern) -> String {
    format!(
        "#include <stddef.h>\n\nstatic const unsigned char pattern[{}][2] = {{\n{}}};\n\nstatic long find(const unsigned char *data, size_t size)\n{{\n    size_t length = sizeof pattern / sizeof pattern[0];\n    for (size_t at = 0; at + length <= size; at++) {{\n        size_t i = 0;\n        while (i < length && (data[at + i] & pattern[i][1]) == pattern[i][0])\n            i++;\n        if (i == length)\n            return (long)at;\n    }}\n    return -1;\n}}\n",
        pattern.bytes().len(),
        pair_rows(pattern, ("{", "}"))
    )
}
