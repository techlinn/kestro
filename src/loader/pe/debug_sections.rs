use crate::loader::fields::{bytes_at, c_string_at};
use crate::loader::pe::headers::{SectionHeader, parse_headers};

const SYMBOL_LEN: usize = 18;
const LONGEST_NAME: usize = 256;

fn long_name(file: &[u8], strings: usize, short: &str) -> Option<String> {
    let offset: usize = short.strip_prefix('/')?.parse().ok()?;
    let name = c_string_at(file, strings.checked_add(offset)?, LONGEST_NAME)?;
    Some(String::from_utf8_lossy(name).into_owned())
}

fn name_of(file: &[u8], strings: Option<usize>, section: &SectionHeader) -> String {
    let short = section
        .name
        .split(|&byte| byte == 0)
        .next()
        .unwrap_or_default();
    let short = String::from_utf8_lossy(short).into_owned();
    strings
        .and_then(|strings| long_name(file, strings, &short))
        .unwrap_or(short)
}

pub(in crate::loader) fn pe_debug(file: &[u8]) -> Vec<(String, &[u8])> {
    let Ok(headers) = parse_headers(file) else {
        return Vec::new();
    };
    let strings = headers
        .symbol_count
        .checked_mul(SYMBOL_LEN)
        .and_then(|len| headers.symbol_table.checked_add(len))
        .filter(|_| headers.symbol_table != 0);
    headers
        .sections
        .iter()
        .filter_map(|section| {
            let name = name_of(file, strings, section);
            let at = usize::try_from(section.raw_pointer).ok()?;
            let size = match section.virtual_size {
                0 => section.raw_size,
                virtual_size => virtual_size.min(section.raw_size),
            };
            let len = usize::try_from(size).ok()?;
            let data = bytes_at(file, at, len)?;
            (name.starts_with(".debug_") || name.starts_with(".zdebug_")).then_some((name, data))
        })
        .collect()
}
