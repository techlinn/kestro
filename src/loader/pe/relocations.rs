use crate::loader::image::Image;
use crate::loader::pe::headers::{DIR_BASE_RELOC, PeHeaders};

const BLOCK_HEADER_LEN: u64 = 8;
const TYPE_HIGHLOW: u64 = 3;
const TYPE_DIR64: u64 = 10;

pub(super) fn read_relocated_slots(image: &Image, headers: &PeHeaders) -> Vec<u64> {
    let directory = headers.directories[DIR_BASE_RELOC];
    let mut slots = Vec::new();
    if directory.rva == 0 {
        return slots;
    }

    let start = headers.va(u64::from(directory.rva));
    let end = start + u64::from(directory.size);
    let mut block = start;
    while block + BLOCK_HEADER_LEN <= end {
        let (Some(page), Some(block_len)) = (image.load(block, 4), image.load(block + 4, 4)) else {
            break;
        };
        if block_len < BLOCK_HEADER_LEN {
            break;
        }

        read_block(
            image,
            headers.va(page),
            block + BLOCK_HEADER_LEN,
            block + block_len,
            &mut slots,
        );
        block += block_len;
    }

    slots
}

fn read_block(image: &Image, page: u64, entries: u64, end: u64, slots: &mut Vec<u64>) {
    let count = end.saturating_sub(entries) / 2;
    for at in image.table(entries, 2, count) {
        let Some(entry) = image.load(at, 2) else {
            return;
        };
        let kind = entry >> 12;
        if kind == TYPE_HIGHLOW || kind == TYPE_DIR64 {
            slots.push(page + (entry & 0xFFF));
        }
    }
}
