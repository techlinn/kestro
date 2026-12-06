mod against;
mod anchors;
mod batch;
mod classes;
mod corpus;
mod diff;
mod exports;
mod index;
mod maker;
mod multipart;
mod profiles;
mod report;
mod scan;
mod score;
mod stability;
mod twins;
mod yara;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

pub(crate) use anchors::reference_text;
pub(crate) use batch::{batch_text, scan_list_text};
pub(crate) use classes::classes_text;
pub(crate) use corpus::corpus_text;
pub(crate) use diff::diff_text;
pub(crate) use exports::{Snippet, parse_snippet, snippet};
pub(crate) use maker::make_text;
pub(crate) use profiles::{Profile, parse_profile};
pub(crate) use report::pattern_json;
pub(crate) use scan::scan_text;

const FULL: u8 = 0xff;
const HIGH: u8 = 0xf0;
const LOW: u8 = 0x0f;
const MOST_BYTES: usize = 4096;

pub(crate) struct Request<'a> {
    pub(crate) own: &'a Path,
    pub(crate) against: &'a [PathBuf],
    pub(crate) corpus: Option<&'a Path>,
    pub(crate) form: Option<Snippet>,
    pub(crate) json: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Pattern {
    bytes: Vec<(u8, u8)>,
}

impl Pattern {
    pub(crate) fn bytes(&self) -> &[(u8, u8)] {
        &self.bytes
    }

    fn whole_bytes(&self) -> bool {
        self.bytes
            .iter()
            .all(|&(_, mask)| mask == FULL || mask == 0)
    }
}

pub(crate) fn parse(text: &str, mask: Option<&str>) -> Result<Pattern, String> {
    let text = text.trim();
    let bytes = if text.contains("\\x") {
        with_mask(escaped_bytes(text)?, mask)?
    } else if text.contains("0x") {
        with_mask(array_bytes(text)?, mask)?
    } else if mask.is_some() {
        return Err("a mask only goes with a C string or a byte array".to_string());
    } else {
        token_bytes(text.trim_start_matches('{').trim_end_matches('}'))?
    };
    if bytes.is_empty() || bytes.len() > MOST_BYTES {
        return Err(format!("a pattern holds 1 to {MOST_BYTES} bytes"));
    }
    if bytes.iter().all(|&(_, mask)| mask == 0) {
        return Err("a pattern needs at least one fixed bit".to_string());
    }
    Ok(Pattern { bytes })
}

pub(crate) fn exact_bytes(text: &str) -> Result<Vec<u8>, String> {
    let pattern = parse(text, None).map_err(|error| format!("--hex: {error}"))?;
    pattern
        .bytes
        .iter()
        .map(|&(value, mask)| (mask == FULL).then_some(value))
        .collect::<Option<Vec<u8>>>()
        .ok_or_else(|| "--hex takes whole bytes, without wildcards".to_string())
}

fn with_mask(values: Vec<u8>, mask: Option<&str>) -> Result<Vec<(u8, u8)>, String> {
    let Some(mask) = mask else {
        return Ok(values.into_iter().map(|value| (value, FULL)).collect());
    };
    let mask = mask.trim().trim_matches('"');
    if mask.len() != values.len() {
        return Err(format!(
            "the mask has {} characters for {} bytes",
            mask.len(),
            values.len()
        ));
    }
    values
        .into_iter()
        .zip(mask.bytes())
        .map(|(value, kind)| match kind {
            b'x' | b'X' => Ok((value, FULL)),
            b'?' | b'.' => Ok((0, 0)),
            other => Err(format!(
                "mask character {:?} is not x or ?",
                char::from(other)
            )),
        })
        .collect()
}

fn escaped_bytes(text: &str) -> Result<Vec<u8>, String> {
    let body = text.trim_matches('"');
    let mut values = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let Some(after) = rest.strip_prefix("\\x") else {
            return Err(format!("expected \\x at {rest:?}"));
        };
        let digits = after.get(..2).ok_or("a \\x escape needs two hex digits")?;
        values.push(hex_byte(digits)?);
        rest = after.get(2..).unwrap_or_default();
    }
    Ok(values)
}

fn array_bytes(text: &str) -> Result<Vec<u8>, String> {
    let body = text.trim().trim_start_matches('{').trim_end_matches('}');
    body.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| {
            let digits = item
                .strip_prefix("0x")
                .or_else(|| item.strip_prefix("0X"))
                .ok_or(format!("array item {item:?} is not 0x followed by hex"))?;
            if digits.len() > 2 {
                return Err(format!("array item {item:?} is wider than a byte"));
            }
            hex_byte(digits)
        })
        .collect()
}

fn token_bytes(text: &str) -> Result<Vec<(u8, u8)>, String> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() == 1 && tokens[0].len() > 2 && !tokens[0].contains('&') {
        return compact_bytes(tokens[0]);
    }
    tokens.into_iter().map(token_byte).collect()
}

fn compact_bytes(text: &str) -> Result<Vec<(u8, u8)>, String> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return Err(format!(
            "{text:?} is ambiguous: an unspaced pattern needs two characters per byte"
        ));
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| token_byte(std::str::from_utf8(pair).unwrap_or("")))
        .collect()
}

fn token_byte(token: &str) -> Result<(u8, u8), String> {
    if let Some((value, mask)) = token.split_once('&') {
        let mask = hex_byte(mask)?;
        return Ok((hex_byte(value)? & mask, mask));
    }
    let digits: Vec<char> = token.chars().collect();
    match digits.as_slice() {
        ['?'] | ['?', '?'] => Ok((0, 0)),
        ['?', low] => Ok((nibble(*low)?, LOW)),
        [high, '?'] => Ok((nibble(*high)? << 4, HIGH)),
        [_, _] => Ok((hex_byte(token)?, FULL)),
        _ => Err(format!(
            "{token:?} is ambiguous: write one byte per token, as in E8 ?? 4?"
        )),
    }
}

fn nibble(digit: char) -> Result<u8, String> {
    digit
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
        .ok_or(format!("{digit:?} is not a hex digit"))
}

fn hex_byte(digits: &str) -> Result<u8, String> {
    if digits.is_empty() || digits.len() > 2 {
        return Err(format!("{digits:?} is not one byte of hex"));
    }
    u8::from_str_radix(digits, 16).map_err(|_| format!("{digits:?} is not hex"))
}

fn spaced(pattern: &Pattern, wildcard: &str) -> Option<String> {
    let tokens: Option<Vec<String>> = pattern
        .bytes
        .iter()
        .map(|&(value, mask)| match mask {
            FULL => Some(format!("{value:02X}")),
            0 => Some(wildcard.to_string()),
            HIGH => Some(format!("{:X}?", value >> 4)),
            LOW => Some(format!("?{:X}", value & LOW)),
            _ => None,
        })
        .collect();
    tokens.map(|tokens| tokens.join(" "))
}

pub(crate) fn ida(pattern: &Pattern) -> Option<String> {
    spaced(pattern, "?")
}

pub(crate) fn x64dbg(pattern: &Pattern) -> Option<String> {
    spaced(pattern, "??")
}

pub(crate) fn native(pattern: &Pattern) -> String {
    let tokens: Vec<String> = pattern
        .bytes
        .iter()
        .map(|&(value, mask)| {
            spaced(
                &Pattern {
                    bytes: vec![(value, mask)],
                },
                "??",
            )
            .unwrap_or_else(|| format!("{value:02X}&{mask:02X}"))
        })
        .collect();
    tokens.join(" ")
}

fn mask_text(pattern: &Pattern) -> String {
    pattern
        .bytes
        .iter()
        .map(|&(_, mask)| if mask == FULL { 'x' } else { '?' })
        .collect()
}

pub(crate) fn c_string(pattern: &Pattern) -> Option<String> {
    if !pattern.whole_bytes() {
        return None;
    }
    let body = pattern
        .bytes
        .iter()
        .fold(String::new(), |mut text, &(value, _)| {
            let _ = write!(text, "\\x{value:02X}");
            text
        });
    Some(format!("\"{body}\" \"{}\"", mask_text(pattern)))
}

pub(crate) fn byte_array(pattern: &Pattern) -> Option<String> {
    if !pattern.whole_bytes() {
        return None;
    }
    let items: Vec<String> = pattern
        .bytes
        .iter()
        .map(|&(value, _)| format!("0x{value:02X}"))
        .collect();
    Some(format!(
        "{{ {} }} \"{}\"",
        items.join(", "),
        mask_text(pattern)
    ))
}

pub(crate) fn describe(pattern: &Pattern) -> String {
    let fixed: u32 = pattern
        .bytes
        .iter()
        .map(|&(_, mask)| mask.count_ones())
        .sum();
    let mut text = format!(
        "bytes    {}\nfixed    {fixed} of {} bits\n",
        pattern.bytes.len(),
        pattern.bytes.len() * 8
    );
    let forms: [(&str, Option<String>); 6] = [
        ("kestro", Some(native(pattern))),
        ("ida", ida(pattern)),
        ("x64dbg", x64dbg(pattern)),
        ("c", c_string(pattern)),
        ("array", byte_array(pattern)),
        ("yara", yara::yara_exact(pattern)),
    ];
    for (name, form) in forms {
        let shown = match form {
            Some(form) if round_trips(&form, pattern) => form,
            Some(form) => format!("{form} (does not parse back to the same pattern)"),
            None => "not expressible: a mask this form cannot write".to_string(),
        };
        let _ = writeln!(text, "{name:<8} {shown}");
    }
    text.push_str(&yara::atom_text(&[pattern.bytes()]));
    let _ = writeln!(text, "clamav   {}", exports::clamav(pattern, "pattern", 0));
    text
}

fn round_trips(form: &str, pattern: &Pattern) -> bool {
    let parsed = match form.rsplit_once(" \"") {
        Some((body, mask)) if form.ends_with('"') => parse(body, Some(mask)),
        _ => parse(form, None),
    };
    parsed.as_ref() == Ok(pattern)
}
