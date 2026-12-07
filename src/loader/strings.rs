use crate::loader::image::Image;

const SHORTEST: usize = 2;
const SHORTEST_IN_DATA: usize = 4;
const LONGEST_SHOWN: usize = 48;
const SCANNED: usize = 512;

pub(crate) fn string_at(image: &Image, address: u64) -> Option<String> {
    if image.is_code(address) {
        return None;
    }
    let bytes = image.bytes_from(address)?;
    let window = &bytes[..bytes.len().min(SCANNED)];
    narrow_string(window)
        .or_else(|| wide_string(window))
        .or_else(|| header_string(image, address))
}

pub(crate) fn header_string(image: &Image, address: u64) -> Option<String> {
    let word = image.pointer_width.pointer_bytes();
    let text_at = image.load(address, word)?;
    let len = usize::try_from(image.load(address + word as u64, word)?).ok()?;
    if image.is_code(address)
        || image.is_code(text_at)
        || !(SHORTEST_IN_DATA..=SCANNED).contains(&len)
    {
        return None;
    }
    let window = image.bytes_from(text_at)?;
    let text = window.get(..len)?;
    let readable = text.iter().all(|&byte| is_text(u16::from(byte)));
    let exact = window.get(len) == Some(&0);
    let packed = !window[..window.len().min(SCANNED)].contains(&0);
    (readable && (exact || packed)).then(|| quoted(text.iter().map(|&byte| u16::from(byte))))
}

pub(crate) fn narrow_text(image: &Image, address: u64) -> Option<&[u8]> {
    if image.is_code(address) {
        return None;
    }
    let bytes = image.bytes_from(address)?;
    let window = &bytes[..bytes.len().min(SCANNED)];
    let end = window.iter().position(|&byte| byte == 0)?;
    let text = &window[..end];
    let readable = text.len() >= SHORTEST && text.iter().all(|&byte| is_text(u16::from(byte)));
    readable.then_some(text)
}

pub(crate) fn whole_string(bytes: &[u8]) -> Option<String> {
    let (&last, text) = bytes.split_last()?;
    let readable = last == 0
        && text.len() >= SHORTEST_IN_DATA
        && text.iter().all(|&byte| is_text(u16::from(byte)));
    readable.then(|| quoted(text.iter().map(|&byte| u16::from(byte))))
}

fn narrow_string(window: &[u8]) -> Option<String> {
    let end = window.iter().position(|&byte| byte == 0)?;
    let text = &window[..end];
    let readable = text.len() >= SHORTEST && text.iter().all(|&byte| is_text(u16::from(byte)));
    readable.then(|| quoted(text.iter().map(|&byte| u16::from(byte))))
}

fn wide_string(window: &[u8]) -> Option<String> {
    let units = || {
        window
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
    };
    let end = units().position(|unit| unit == 0)?;
    let readable = end >= SHORTEST && units().take(end).all(is_text);
    readable.then(|| format!("L{}", quoted(units().take(end))))
}

fn is_text(unit: u16) -> bool {
    matches!(unit, 0x20..=0x7E | 0x09 | 0x0A | 0x0D)
}

fn quoted(units: impl Iterator<Item = u16>) -> String {
    let mut text = String::from("\"");
    for (shown, unit) in units.enumerate() {
        if shown == LONGEST_SHOWN {
            text.push_str("...");
            break;
        }
        match unit {
            0x09 => text.push_str("\\t"),
            0x0A => text.push_str("\\n"),
            0x0D => text.push_str("\\r"),
            0x22 => text.push_str("\\\""),
            0x5C => text.push_str("\\\\"),
            other => text.push(char::from_u32(u32::from(other)).unwrap_or('?')),
        }
    }

    text.push('"');
    text
}
