use crate::loader::Image;
use crate::loader::demangle::{itanium_class, msvc_class};
use crate::loader::program::{FileFormat, Program, RANK_GENERATED, RANK_RECOVERED};
use crate::loader::strings::narrow_text;

const MOST_SLOTS: u64 = 1024;
const MOST_TABLES: usize = 100_000;
const FARTHEST_OFFSET: u64 = 0x1_0000;
const MSVC_X64_SIGNATURE: u64 = 1;

struct Table {
    address: u64,
    name: String,
    class: String,
    slots: Vec<u64>,
}

pub(super) fn read(program: &mut Program) {
    let msvc = program.format == FileFormat::Pe;
    let word = program.image.pointer_width.pointer_bytes() as u64;
    let tables = find_tables(&program.image, msvc);
    for table in tables {
        program.add_ranked_symbol(table.address, &table.name, (false, None), RANK_RECOVERED);
        for (index, &slot) in table.slots.iter().enumerate() {
            let cell = table.address + word * index as u64;
            program.pointer_slots.push(cell);
            let name = format!("{}::vfunc_{index}", table.class);
            program.add_ranked_symbol(slot, &name, (true, None), RANK_GENERATED);
        }
    }
}

fn find_tables(image: &Image, msvc: bool) -> Vec<Table> {
    let word = image.pointer_width.pointer_bytes() as u64;
    let mut tables = Vec::new();
    let mut cells_left = (image.file_len() as u64 / word).saturating_add(1);
    for range in backed_data(image) {
        region_tables(image, range, (msvc, word), (&mut tables, &mut cells_left));
    }
    tables
}

fn backed_data(image: &Image) -> Vec<(u64, u64)> {
    let spans = image.spans();
    image
        .regions()
        .iter()
        .filter(|region| !region.code)
        .flat_map(|region| {
            let first = spans.partition_point(|span| span.backed_end() <= region.start);
            spans[first..]
                .iter()
                .take_while(move |span| span.start < region.end)
                .map(move |span| {
                    (
                        region.start.max(span.start),
                        region.end.min(span.backed_end()),
                    )
                })
        })
        .filter(|(start, end)| start < end)
        .collect()
}

fn region_tables(
    image: &Image,
    (start, end): (u64, u64),
    (msvc, word): (bool, u64),
    (tables, cells_left): (&mut Vec<Table>, &mut u64),
) {
    let mut at = start.next_multiple_of(word);
    while at.saturating_add(word) <= end && tables.len() < MOST_TABLES && *cells_left > 0 {
        *cells_left -= 1;
        let found = if msvc {
            msvc_table(image, at, word)
        } else {
            itanium_table(image, at, word)
        };
        match found {
            Some(table) => {
                at = table.address + word * (table.slots.len() as u64 + 1);
                tables.push(table);
            }
            None => at += word,
        }
    }
}

fn slots(image: &Image, start: u64, word: u64) -> Vec<u64> {
    (0..MOST_SLOTS)
        .map_while(|index| {
            let slot = image.load_pointer(start + index * word)?;
            image.is_code(slot).then_some(slot)
        })
        .collect()
}

fn msvc_table(image: &Image, at: u64, word: u64) -> Option<Table> {
    let locator = image.load_pointer(at)?;
    if image.is_code(locator) || !image.is_backed(locator) {
        return None;
    }
    let signature = image.load(locator, 4)?;
    let descriptor = if word == 8 {
        let own = image.load(locator + 20, 4)?;
        let valid = signature == MSVC_X64_SIGNATURE && image.base.checked_add(own) == Some(locator);
        image
            .base
            .checked_add(image.load(locator + 12, 4)?)
            .filter(|_| valid)?
    } else {
        (signature == 0).then_some(image.load(locator + 12, 4)?)?
    };
    let text = narrow_text(image, descriptor + 2 * word)?;
    let text = std::str::from_utf8(text).ok()?;
    let body = text
        .strip_prefix(".?AV")
        .or_else(|| text.strip_prefix(".?AU"))?;
    let class = msvc_class(body)?;
    let table = at + word;
    let slots = slots(image, table, word);
    (!slots.is_empty()).then(|| Table {
        address: table,
        name: format!("const {class}::`vftable'"),
        class,
        slots,
    })
}

fn itanium_table(image: &Image, at: u64, word: u64) -> Option<Table> {
    let offset = image.load_pointer(at)?;
    let width = if word == 4 {
        u64::from(u32::MAX)
    } else {
        u64::MAX
    };
    if offset != 0 && offset.wrapping_neg() & width > FARTHEST_OFFSET {
        return None;
    }
    let info = image.load_pointer(at + word)?;
    if info == 0 || image.is_code(info) || !image.is_backed(info) {
        return None;
    }
    let name = image.load_pointer(info + word)?;
    let text = std::str::from_utf8(narrow_text(image, name)?).ok()?;
    let class = itanium_class(text)?;
    let slots = slots(image, at + 2 * word, word);
    (!slots.is_empty()).then(|| Table {
        address: at,
        name: format!("vtable for {class}"),
        class,
        slots,
    })
}
