use std::collections::HashMap;

use crate::loader::image::{Bitness, Image, Region, Span};

pub(super) const FIRST_ADDRESS: u64 = 0x1000;
const STUB_LEN: u64 = 8;
const MOST_EXTERNS: usize = 65_536;
const IMPORT_PREFIX: &str = "__imp_";

#[derive(Clone, Copy)]
pub(super) enum Fixup {
    Absolute(usize),
    Relative(usize, u64),
    ThroughSlot,
}

#[derive(Clone, Copy)]
pub(super) struct Relocation {
    pub(super) place: u64,
    pub(super) file_at: usize,
    pub(super) fixup: Fixup,
    pub(super) symbol: u64,
    pub(super) addend: Option<i64>,
}

pub(super) struct ObjectSymbol {
    pub(super) value: Option<u64>,
    pub(super) name: String,
}

pub(super) struct PlacedSection {
    pub(super) address: u64,
    pub(super) offset: u64,
    pub(super) len: u64,
    pub(super) backed: bool,
    pub(super) name: String,
    pub(super) code: bool,
    pub(super) writable: bool,
}

pub(super) struct ObjectParts {
    pub(super) mode: Bitness,
    pub(super) pointer_width: Bitness,
    pub(super) sections: Vec<PlacedSection>,
    pub(super) relocations: Vec<Relocation>,
    pub(super) symbols: HashMap<u64, ObjectSymbol>,
}

pub(super) struct Object {
    pub(super) image: Image,
    pub(super) imports: Vec<(u64, String)>,
}

struct Externs {
    start: u64,
    count: u64,
    word: u64,
    offset: usize,
}

impl Externs {
    fn stub(&self, index: u64) -> u64 {
        self.start + index * STUB_LEN
    }

    fn slot(&self, index: u64) -> u64 {
        self.start + self.count * STUB_LEN + index * self.word
    }

    fn len(&self) -> u64 {
        self.count * (STUB_LEN + self.word)
    }
}

pub(super) fn place(next: &mut u64, len: u64, align: u64) -> u64 {
    let address = next.next_multiple_of(align.clamp(1, 0x1000));
    *next = address.saturating_add(len);
    address
}

pub(super) fn build_object(mut file: Vec<u8>, parts: &ObjectParts) -> Object {
    let end = parts
        .sections
        .iter()
        .map(|section| section.address + section.len)
        .max()
        .unwrap_or(FIRST_ADDRESS);
    let externs = extern_symbols(parts);
    let imported: Vec<bool> = externs
        .iter()
        .map(|symbol| {
            parts
                .symbols
                .get(symbol)
                .is_some_and(|symbol| symbol.name.starts_with(IMPORT_PREFIX))
        })
        .collect();
    let area = Externs {
        start: end.next_multiple_of(16),
        count: externs.len() as u64,
        word: parts.pointer_width.pointer_bytes() as u64,
        offset: file.len().next_multiple_of(16),
    };
    write_externs(&mut file, &area, &imported, parts.mode == Bitness::Bits64);
    for relocation in &parts.relocations {
        let index = externs.binary_search(&relocation.symbol).ok();
        let slot = index.map(|index| area.slot(index as u64));
        let value = match index {
            Some(index) if imported[index] => slot,
            Some(index) => Some(area.stub(index as u64)),
            None => parts
                .symbols
                .get(&relocation.symbol)
                .and_then(|symbol| symbol.value),
        };
        apply(&mut file, *relocation, (value, slot));
    }
    let imports = (0u64..)
        .zip(&externs)
        .filter_map(|(index, symbol)| {
            let name = &parts.symbols.get(symbol)?.name;
            let bare = name.strip_prefix(IMPORT_PREFIX).unwrap_or(name);
            Some((area.slot(index), bare.to_string()))
        })
        .collect();
    Object {
        image: object_image(file, parts, &area),
        imports,
    }
}

fn write_externs(file: &mut Vec<u8>, area: &Externs, imported: &[bool], wide: bool) {
    file.resize(area.offset, 0);
    for (index, &slot_only) in (0..area.count).zip(imported) {
        let bytes = if slot_only {
            [0xcc; 8]
        } else {
            stub_bytes(area.stub(index), area.slot(index), wide)
        };
        file.extend(bytes);
    }
    file.resize(area.offset + usize::try_from(area.len()).unwrap_or(0), 0);
}

fn extern_symbols(parts: &ObjectParts) -> Vec<u64> {
    let mut externs: Vec<u64> = parts
        .relocations
        .iter()
        .map(|relocation| relocation.symbol)
        .filter(|symbol| {
            parts
                .symbols
                .get(symbol)
                .is_some_and(|symbol| symbol.value.is_none())
        })
        .collect();
    externs.sort_unstable();
    externs.dedup();
    externs.truncate(MOST_EXTERNS);
    externs
}

fn stub_bytes(stub: u64, slot: u64, wide: bool) -> [u8; 8] {
    let target = if wide {
        slot.wrapping_sub(stub + 6)
    } else {
        slot
    };
    let [a, b, c, d] = u32::try_from(target & 0xffff_ffff)
        .unwrap_or(0)
        .to_le_bytes();
    [0xff, 0x25, a, b, c, d, 0xcc, 0xcc]
}

fn object_image(file: Vec<u8>, parts: &ObjectParts, area: &Externs) -> Image {
    let mut image = Image::new(parts.mode, FIRST_ADDRESS, file);
    image.pointer_width = parts.pointer_width;
    image.no_execute = true;
    for section in &parts.sections {
        map_section(&mut image, section);
    }
    if area.count > 0 {
        let backed = usize::try_from(area.len()).unwrap_or(0);
        image.map_span(Span {
            start: area.start,
            file_range: area.offset..area.offset + backed,
            virtual_len: area.len(),
        });
        let stubs_end = area.slot(0);
        image.add_region(region(area.start, stubs_end, ".extern", true));
        image.add_region(region(stubs_end, area.start + area.len(), ".got", false));
    }
    image.sort_regions();
    image
}

fn map_section(image: &mut Image, section: &PlacedSection) {
    let file_len = image.file().len();
    let first = usize::try_from(section.offset)
        .unwrap_or(usize::MAX)
        .min(file_len);
    let len = usize::try_from(section.len).unwrap_or(0);
    let backed = if section.backed {
        len.min(file_len - first)
    } else {
        0
    };
    image.map_span(Span {
        start: section.address,
        file_range: first..first + backed,
        virtual_len: section.len,
    });
    let end = section.address + section.len;
    let mut placed = region(section.address, end, &section.name, section.code);
    placed.writable = section.writable;
    image.add_region(placed);
}

fn region(start: u64, end: u64, name: &str, code: bool) -> Region {
    Region {
        start,
        end,
        name: name.to_string(),
        executable: code,
        code,
        writable: false,
    }
}

fn apply(file: &mut [u8], relocation: Relocation, (value, slot): (Option<u64>, Option<u64>)) {
    let Some(symbol) = value else {
        return;
    };
    let width = match relocation.fixup {
        Fixup::Absolute(width) | Fixup::Relative(width, _) => width,
        Fixup::ThroughSlot => 4,
    };
    let Some(bytes) = file.get_mut(relocation.file_at..relocation.file_at + width) else {
        return;
    };
    let implicit = bytes
        .iter()
        .rev()
        .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
    let addend = relocation
        .addend
        .unwrap_or_else(|| sign_extend(implicit, width));
    let result = match relocation.fixup {
        Fixup::Absolute(_) => symbol.wrapping_add_signed(addend),
        Fixup::Relative(_, extra) => symbol
            .wrapping_add_signed(addend)
            .wrapping_sub(relocation.place + extra),
        Fixup::ThroughSlot => slot
            .unwrap_or(symbol)
            .wrapping_add_signed(addend)
            .wrapping_sub(relocation.place),
    };
    bytes.copy_from_slice(&result.to_le_bytes()[..width]);
}

fn sign_extend(value: u64, width: usize) -> i64 {
    let shift = 64 - 8 * u32::try_from(width.min(8)).unwrap_or(8);
    i64::from_ne_bytes((value << shift).to_ne_bytes()) >> shift
}
