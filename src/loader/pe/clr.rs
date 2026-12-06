use crate::loader::Image;
use crate::loader::pe::headers::{DIR_CLR, PeHeaders};
use crate::loader::program::{Program, RANK_TABLE, RootKind};

const METADATA_SIGNATURE: u64 = 0x424a_5342;
const NATIVE_ENTRY: u64 = 0x10;
const TABLE_STREAMS: [&[u8]; 2] = [b"#~", b"#-"];
const STRING_STREAM: &[u8] = b"#Strings";
const MOST_STREAMS: u64 = 16;
const MOST_ROWS: u64 = 1_000_000;
const MOST_FIXUPS: u64 = 65_536;
const METHOD_TABLE: usize = 6;
const TOKEN_METHOD: u64 = 0x06;
const EXTRA_DATA: u64 = 0x40;
const CODE_TYPE: u64 = 3;
const CODE_NATIVE: u64 = 1;
const SLOT_64: u64 = 2;
const LONGEST_NAME: usize = 256;

struct Tables {
    rows: [u64; 64],
    start: u64,
    strings: u64,
    wide_strings: bool,
    wide_guids: bool,
    wide_blobs: bool,
}

struct Method {
    rva: u64,
    native: bool,
    name: String,
}

pub(super) fn read_clr(program: &mut Program, headers: &PeHeaders) {
    let directory = headers.directories[DIR_CLR];
    if directory.rva == 0 {
        return;
    }
    let image = &program.image;
    let header = headers.va(u64::from(directory.rva));
    let methods = metadata_tables(image, headers, header)
        .map(|tables| read_methods(image, &tables))
        .unwrap_or_default();
    let fixups = fixup_slots(image, headers, header);
    let native_entry = image
        .load(header + 16, 4)
        .filter(|flags| flags & NATIVE_ENTRY != 0)
        .and_then(|_| image.load(header + 20, 4));

    for method in methods
        .iter()
        .filter(|method| method.native && method.rva != 0)
    {
        let address = headers.va(method.rva);
        program.add_root(address, RootKind::Symbol);
        program.add_ranked_symbol(address, &method.name, (true, None), RANK_TABLE);
    }
    for (slot, token) in fixups {
        let Some(method) = method_of(&methods, token) else {
            continue;
        };
        let name = format!("managed!{}", method.name);
        program.add_ranked_symbol(slot, &name, (false, None), RANK_TABLE);
    }
    if let Some(rva) = native_entry {
        program.add_root(headers.va(rva), RootKind::Entry);
    }
}

fn method_of(methods: &[Method], token: u64) -> Option<&Method> {
    if token >> 24 != TOKEN_METHOD {
        return None;
    }
    let row = usize::try_from(token & 0x00ff_ffff).ok()?;
    methods.get(row.checked_sub(1)?)
}

fn fixup_slots(image: &Image, headers: &PeHeaders, header: u64) -> Vec<(u64, u64)> {
    let (Some(rva), Some(size)) = (image.load(header + 48, 4), image.load(header + 52, 4)) else {
        return Vec::new();
    };
    if rva == 0 {
        return Vec::new();
    }
    let table = headers.va(rva);
    let mut slots = Vec::new();
    for entry in image.table(table, 8, (size / 8).min(MOST_FIXUPS)) {
        let (Some(start), Some(count), Some(kind)) = (
            image.load(entry, 4),
            image.load(entry + 4, 2),
            image.load(entry + 6, 2),
        ) else {
            break;
        };
        let width = if kind & SLOT_64 == 0 { 4 } else { 8 };
        let first = headers.va(start);
        slots.extend(
            image
                .table(first, width, count)
                .filter_map(|slot| Some((slot, image.load(slot, 4)?))),
        );
    }
    slots
}

fn metadata_tables(image: &Image, headers: &PeHeaders, header: u64) -> Option<Tables> {
    let root = headers.va(image.load(header + 8, 4)?);
    if image.load(root, 4)? != METADATA_SIGNATURE {
        return None;
    }
    let version_len = image.load(root + 12, 4)?;
    let streams = root + 16 + version_len;
    let count = image.load(streams + 2, 2)?.min(MOST_STREAMS);
    let mut at = streams + 4;
    let (mut tables, mut strings) = (None, None);
    for _ in 0..count {
        let offset = image.load(at, 4)?;
        let name = c_text(image, at + 8).unwrap_or_default();
        if TABLE_STREAMS.contains(&name) {
            tables = Some(root + offset);
        } else if name == STRING_STREAM {
            strings = Some(root + offset);
        }
        let padded = u64::try_from(name.len() + 1).ok()?.next_multiple_of(4);
        at += 8 + padded;
    }
    table_layout(image, tables?, strings?)
}

fn table_layout(image: &Image, stream: u64, strings: u64) -> Option<Tables> {
    let heaps = image.load(stream + 6, 1)?;
    let valid = image.load(stream + 8, 8)?;
    let mut rows = [0u64; 64];
    let mut at = stream + 24;
    for (index, count) in rows.iter_mut().enumerate() {
        if valid >> index & 1 != 0 {
            *count = image.load(at, 4)?.min(MOST_ROWS);
            at += 4;
        }
    }
    if heaps & EXTRA_DATA != 0 {
        at += 4;
    }
    Some(Tables {
        rows,
        start: at,
        strings,
        wide_strings: heaps & 1 != 0,
        wide_guids: heaps & 2 != 0,
        wide_blobs: heaps & 4 != 0,
    })
}

fn read_methods(image: &Image, tables: &Tables) -> Vec<Method> {
    let sizes = row_sizes(tables);
    let before: u64 = (0..METHOD_TABLE)
        .map(|table| tables.rows[table] * sizes[table])
        .sum();
    let first = tables.start + before;
    let string_index = if tables.wide_strings { 4 } else { 2 };
    image
        .table(first, sizes[METHOD_TABLE], tables.rows[METHOD_TABLE])
        .map_while(|row| {
            let rva = image.load(row, 4)?;
            let flags = image.load(row + 4, 2)?;
            let name_index = image.load(row + 8, string_index)?;
            Some(Method {
                rva,
                native: flags & CODE_TYPE == CODE_NATIVE,
                name: heap_string(image, tables.strings + name_index),
            })
        })
        .collect()
}

fn row_sizes(tables: &Tables) -> [u64; 7] {
    let width = |wide: bool| if wide { 4 } else { 2 };
    let (text, guid, blob) = (
        width(tables.wide_strings),
        width(tables.wide_guids),
        width(tables.wide_blobs),
    );
    let index = |table: usize| width(tables.rows[table] >= 0x1_0000);
    let coded = |list: &[usize], bits: u32| {
        let most = list
            .iter()
            .map(|&table| tables.rows[table])
            .max()
            .unwrap_or(0);
        width(most >= 1 << (16 - bits))
    };
    [
        2 + text + 3 * guid,
        coded(&[0, 0x1a, 0x23, 1], 2) + 2 * text,
        4 + 2 * text + coded(&[2, 1, 0x1b], 2) + index(4) + index(6),
        index(4),
        2 + text + blob,
        index(6),
        8 + text + blob + index(8),
    ]
}

fn heap_string(image: &Image, at: u64) -> String {
    let text = c_text(image, at).unwrap_or_default();
    String::from_utf8_lossy(text)
        .chars()
        .map(|letter| if letter.is_control() { '?' } else { letter })
        .collect()
}

fn c_text(image: &Image, at: u64) -> Option<&[u8]> {
    let bytes = image.bytes_from(at)?;
    let window = &bytes[..bytes.len().min(LONGEST_NAME)];
    let end = window.iter().position(|&byte| byte == 0)?;
    Some(&window[..end])
}
