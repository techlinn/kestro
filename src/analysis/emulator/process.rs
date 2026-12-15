use crate::loader::Bitness;

const HEADERS: usize = 0x200;
const NEW_HEADER: usize = 0x40;
const OPTIONAL: usize = 0x58;
const EXPORT_DIRECTORY: usize = 40;
const PROCESS_ID: u64 = 0x1000;
const THREAD_ID: u64 = 0x1004;
const PROCESS_HEAP: u64 = 0x0050_0000;

#[derive(Clone)]
pub(super) struct Module {
    pub(super) name: String,
    pub(super) base: u64,
    pub(super) size: u64,
}

fn put(bytes: &mut Vec<u8>, at: usize, value: u64, len: usize) {
    if bytes.len() < at + len {
        bytes.resize(at + len, 0);
    }
    bytes[at..at + len].copy_from_slice(&value.to_le_bytes()[..len]);
}

fn put_text(bytes: &mut Vec<u8>, at: usize, text: &str) {
    let end = at + text.len() + 1;
    if bytes.len() < end {
        bytes.resize(end, 0);
    }
    bytes[at..at + text.len()].copy_from_slice(text.as_bytes());
}

fn rva(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn headers(mode: Bitness, base: u64, export: (usize, usize), size: usize) -> Vec<u8> {
    let wide = mode == Bitness::Bits64;
    let mut bytes = vec![0u8; HEADERS];
    put(&mut bytes, 0, 0x5a4d, 2);
    put(&mut bytes, 0x3c, rva(NEW_HEADER), 4);
    put(&mut bytes, NEW_HEADER, 0x4550, 4);
    put(
        &mut bytes,
        NEW_HEADER + 4,
        if wide { 0x8664 } else { 0x14c },
        2,
    );
    put(
        &mut bytes,
        NEW_HEADER + 20,
        if wide { 0xf0 } else { 0xe0 },
        2,
    );
    put(&mut bytes, NEW_HEADER + 22, 0x2022, 2);
    put(&mut bytes, OPTIONAL, if wide { 0x20b } else { 0x10b }, 2);
    if wide {
        put(&mut bytes, OPTIONAL + 24, base, 8);
    } else {
        put(&mut bytes, OPTIONAL + 28, base, 4);
    }
    put(&mut bytes, OPTIONAL + 56, rva(size), 4);
    put(&mut bytes, OPTIONAL + 60, rva(HEADERS), 4);
    let directories = OPTIONAL + if wide { 112 } else { 96 };
    put(&mut bytes, directories - 4, 16, 4);
    put(&mut bytes, directories, rva(export.0), 4);
    put(&mut bytes, directories + 4, rva(export.1), 4);
    bytes
}

pub(super) fn module_image(
    mode: Bitness,
    module: &Module,
    names: &[&str],
    targets: &[u64],
) -> Vec<u8> {
    let count = names.len();
    let functions = HEADERS + EXPORT_DIRECTORY;
    let name_table = functions + 4 * count;
    let ordinals = name_table + 4 * count;
    let dll_name = ordinals + 2 * count;
    let mut strings = dll_name + module.name.len() + 1;
    let mut body = Vec::new();
    for (index, (name, &target)) in names.iter().zip(targets).enumerate() {
        put(
            &mut body,
            functions + 4 * index,
            target.wrapping_sub(module.base),
            4,
        );
        put(&mut body, name_table + 4 * index, rva(strings), 4);
        put(&mut body, ordinals + 2 * index, rva(index), 2);
        put_text(&mut body, strings, name);
        strings += name.len() + 1;
    }
    put_text(&mut body, dll_name, &module.name);
    let directory = [
        (0x0c, rva(dll_name)),
        (0x10, 1),
        (0x14, rva(count)),
        (0x18, rva(count)),
        (0x1c, rva(functions)),
        (0x20, rva(name_table)),
        (0x24, rva(ordinals)),
    ];
    for (offset, value) in directory {
        put(&mut body, HEADERS + offset, value, 4);
    }
    let total = body.len().max(HEADERS + EXPORT_DIRECTORY);
    let mut image = headers(mode, module.base, (HEADERS, total - HEADERS), total);
    image.resize(total, 0);
    image[HEADERS..].copy_from_slice(&body[HEADERS..total]);
    image
}

pub(super) const fn process_heap() -> u64 {
    PROCESS_HEAP
}

pub(super) const fn ids() -> (u64, u64) {
    (PROCESS_ID, THREAD_ID)
}
