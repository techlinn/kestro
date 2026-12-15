use std::ops::Range;

pub(super) fn field_range(offset: usize, len: usize, limit: usize) -> Option<Range<usize>> {
    let end = offset.checked_add(len)?;
    (end <= limit).then_some(offset..end)
}

pub(super) fn bytes_at(bytes: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    bytes.get(field_range(offset, len, bytes.len())?)
}

pub(super) fn u8_at(bytes: &[u8], offset: usize) -> Option<u8> {
    bytes.get(offset).copied()
}

pub(super) fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let field = bytes_at(bytes, offset, 2)?;
    Some(u16::from_le_bytes(field.try_into().ok()?))
}

pub(super) fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let field = bytes_at(bytes, offset, 4)?;
    Some(u32::from_le_bytes(field.try_into().ok()?))
}

pub(super) fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let field = bytes_at(bytes, offset, 8)?;
    Some(u64::from_le_bytes(field.try_into().ok()?))
}

pub(super) fn usize_at(bytes: &[u8], offset: usize) -> Option<usize> {
    usize::try_from(u32_at(bytes, offset)?).ok()
}

pub(super) fn c_string_at(bytes: &[u8], offset: usize, longest: usize) -> Option<&[u8]> {
    let tail = bytes.get(offset..)?;
    let window = &tail[..tail.len().min(longest)];
    let end = window
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(window.len());
    Some(&window[..end])
}

pub(super) fn printable_name(raw: &[u8]) -> String {
    raw.iter().map(|&byte| printable_char(byte)).collect()
}

pub(super) fn printable_char(byte: u8) -> char {
    if byte.is_ascii_graphic() {
        char::from(byte)
    } else {
        '?'
    }
}
