use crate::loader::fields::{u16_at, u32_at};
use crate::loader::macho::MachHeaders;
use crate::loader::program::{Program, RootKind};

const UNWIND_INFO: &str = "__unwind_info";
const REGULAR_PAGE: u32 = 2;
const COMPRESSED_PAGE: u32 = 3;
const INDEX_ENTRY_LEN: usize = 12;
const MOST_INDEX_ENTRIES: u32 = 65_536;
const MOST_STARTS: usize = 4_000_000;

pub(super) fn read_unwind_starts(program: &mut Program, headers: &MachHeaders) {
    let file = program.image.file();
    let Some(text) = headers
        .segments
        .iter()
        .find(|segment| segment.offset == 0 && segment.file_len > 0)
    else {
        return;
    };
    let Some(section) = text
        .sections
        .iter()
        .find(|section| section.name == UNWIND_INFO)
    else {
        return;
    };
    let Some(at) = section
        .address
        .checked_sub(text.address)
        .and_then(|offset| usize::try_from(offset).ok())
    else {
        return;
    };
    let Some(data) = file.get(at..at.saturating_add(usize::try_from(section.len).unwrap_or(0)))
    else {
        return;
    };
    let starts = function_offsets(data);
    for offset in starts {
        program.add_root(text.address + u64::from(offset), RootKind::UnwindStart);
    }
}

fn function_offsets(data: &[u8]) -> Vec<u32> {
    let (Some(index_at), Some(count)) = (u32_at(data, 20), u32_at(data, 24)) else {
        return Vec::new();
    };
    let index_at = usize::try_from(index_at).unwrap_or(usize::MAX);
    let count = count.min(MOST_INDEX_ENTRIES);
    let mut offsets = Vec::new();
    for entry in 0..usize::try_from(count.saturating_sub(1)).unwrap_or(0) {
        let at = index_at.saturating_add(entry * INDEX_ENTRY_LEN);
        let (Some(first), Some(page)) = (u32_at(data, at), u32_at(data, at + 4)) else {
            break;
        };
        let page = usize::try_from(page).unwrap_or(usize::MAX);
        page_offsets(data, page, first, &mut offsets);
        if offsets.len() >= MOST_STARTS {
            break;
        }
    }
    offsets
}

fn page_offsets(data: &[u8], page: usize, first: u32, offsets: &mut Vec<u32>) {
    let (Some(kind), Some(entries_at), Some(count)) = (
        u32_at(data, page),
        u16_at(data, page + 4),
        u16_at(data, page + 6),
    ) else {
        return;
    };
    let entries_at = page + usize::from(entries_at);
    let count = usize::from(count);
    if kind == REGULAR_PAGE {
        offsets.extend((0..count).map_while(|index| u32_at(data, entries_at + index * 8)));
    } else if kind == COMPRESSED_PAGE {
        offsets.extend(
            (0..count)
                .map_while(|index| u32_at(data, entries_at + index * 4))
                .map(|entry| first.wrapping_add(entry & 0x00ff_ffff)),
        );
    }
}
