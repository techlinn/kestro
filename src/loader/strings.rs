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

fn header_string(image: &Image, address: u64) -> Option<String> {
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
    (readable && (exact || packed)).then(|| quoted(text.iter().map(|&byte| char::from(byte))))
}

pub(super) fn narrow_text(image: &Image, address: u64) -> Option<&[u8]> {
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
    readable.then(|| quoted(text.iter().map(|&byte| char::from(byte))))
}

fn narrow_string(window: &[u8]) -> Option<String> {
    let end = window.iter().position(|&byte| byte == 0)?;
    let text = &window[..end];
    let readable = text.len() >= SHORTEST && text.iter().all(|&byte| is_text(u16::from(byte)));
    if readable {
        return Some(quoted(text.iter().map(|&byte| char::from(byte))));
    }
    utf8_string(text)
}

fn utf8_string(text: &[u8]) -> Option<String> {
    let decoded = std::str::from_utf8(text).ok()?;
    let fits = |shown: char| match u32::from(shown) {
        0..0x80 => is_text(u16::try_from(u32::from(shown)).unwrap_or(0)),
        0x300..0x370 | 0xE000..0xF900 | 0xFFF0.. => false,
        _ => !shown.is_control(),
    };
    let readable =
        text.len() >= SHORTEST_IN_DATA && !decoded.is_ascii() && decoded.chars().all(fits);
    readable.then(|| quoted(decoded.chars()))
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
    let shown = units()
        .take(end)
        .map(|unit| char::from_u32(u32::from(unit)).unwrap_or('?'));
    readable.then(|| format!("L{}", quoted(shown)))
}

fn is_text(unit: u16) -> bool {
    matches!(unit, 0x20..=0x7E | 0x09 | 0x0A | 0x0D)
}

fn quoted(units: impl Iterator<Item = char>) -> String {
    let mut text = String::from("\"");
    for (shown, unit) in units.enumerate() {
        if shown == LONGEST_SHOWN {
            text.push_str("...");
            break;
        }
        match unit {
            '\t' => text.push_str("\\t"),
            '\n' => text.push_str("\\n"),
            '\r' => text.push_str("\\r"),
            '"' => text.push_str("\\\""),
            '\\' => text.push_str("\\\\"),
            other => text.push(other),
        }
    }

    text.push('"');
    text
}
