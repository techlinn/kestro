use crate::loader::fields::{
    bytes_at, c_string_at, printable_name, u8_at, u16_at, u32_at, usize_at,
};
use crate::loader::pe::headers::PeHeaders;
use crate::loader::program::{Program, RootKind};

const SYMBOL_LEN: usize = 18;
const TYPE_FUNCTION: u16 = 0x20;
const CLASS_EXTERNAL: u8 = 2;
const CLASS_STATIC: u8 = 3;
const LONGEST_NAME: usize = 1024;

pub(super) fn read_coff_symbols(program: &mut Program, headers: &PeHeaders) {
    let table = headers.symbol_table;
    if table == 0 || headers.symbol_count == 0 {
        return;
    }
    let count = headers
        .symbol_count
        .min(program.image.file().len() / SYMBOL_LEN);
    let strings = table + count * SYMBOL_LEN;

    let mut index = 0;
    while index < count {
        let record = table + index * SYMBOL_LEN;
        let aux = usize::from(u8_at(program.image.file(), record + 17).unwrap_or(0));
        index += 1 + aux;

        let Some((address, name, is_function)) =
            coff_symbol(program.image.file(), headers, record, strings)
        else {
            continue;
        };
        if is_function {
            program.add_root(address, RootKind::Symbol);
        }
        program.add_symbol(address, name, is_function);
    }
}

fn coff_symbol(
    file: &[u8],
    headers: &PeHeaders,
    record: usize,
    strings: usize,
) -> Option<(u64, String, bool)> {
    let value = u32_at(file, record + 8)?;
    let section_number = usize::from(u16_at(file, record + 12)?);
    let kind = u16_at(file, record + 14)?;
    let class = u8_at(file, record + 16)?;
    if class != CLASS_EXTERNAL && class != CLASS_STATIC {
        return None;
    }

    let section = headers.sections.get(section_number.checked_sub(1)?)?;
    let name = symbol_name(file, record, strings)?;
    if name.starts_with('.') {
        return None;
    }

    let rva = u64::from(section.virtual_address) + u64::from(value);
    Some((headers.image_base + rva, name, kind == TYPE_FUNCTION))
}

fn symbol_name(file: &[u8], record: usize, strings: usize) -> Option<String> {
    let inline = bytes_at(file, record, 8)?;
    if u32_at(file, record)? != 0 {
        let end = inline.iter().position(|&byte| byte == 0).unwrap_or(8);
        return Some(printable_name(&inline[..end]));
    }

    let offset = usize_at(file, record + 4)?;
    let raw = c_string_at(file, strings.checked_add(offset)?, LONGEST_NAME)?;
    Some(printable_name(raw))
}
