use crate::loader::elf::headers::{
    ElfHeaders, SECTION_ALLOC, SECTION_EXECINSTR, SEGMENT_EXECUTE, SEGMENT_GNU_STACK, SEGMENT_LOAD,
    SEGMENT_WRITE, Section, Segment,
};
use crate::loader::fields::{c_string_at, printable_name};
use crate::loader::image::{Bitness, Image, Region, Span};

const SECTION_NOBITS: u32 = 8;
const PAGE: u64 = 0x1000;
const LONGEST_NAME: usize = 64;

pub(super) fn map_like_kernel(file: Vec<u8>, headers: &ElfHeaders) -> Image {
    let in_order: Vec<&Segment> = headers
        .segments
        .iter()
        .filter(|segment| segment.kind == SEGMENT_LOAD)
        .collect();
    let mut loads = in_order.clone();
    loads.sort_by_key(|segment| segment.address);

    let base = loads.first().map_or(0, |segment| segment.address);
    let mut image = Image::new(headers.mode, base, file);
    image.pointer_width = headers.layout;
    let stack = headers
        .segments
        .iter()
        .find(|segment| segment.kind == SEGMENT_GNU_STACK);
    image.no_execute = headers.layout == Bitness::Bits64 || stack.is_some();
    image.executable_stack = stack.is_none_or(|segment| segment.flags & SEGMENT_EXECUTE != 0);
    let mut spans = Vec::new();
    for segment in &in_order {
        let paged = in_order
            .iter()
            .any(|other| !std::ptr::eq(*other, *segment) && pages_overlap(other, segment));
        place(&mut spans, segment_span(image.file().len(), segment, paged));
    }
    spans.sort_by_key(|span| span.start);
    for span in spans {
        image.map_span(span);
    }

    for segment in &in_order {
        let index = loads
            .iter()
            .position(|other| std::ptr::eq(*other, *segment))
            .unwrap_or(0);
        let paged = in_order
            .iter()
            .any(|other| !std::ptr::eq(*other, *segment) && pages_overlap(other, segment));
        if paged {
            let (start, end) = page_range(segment);
            image.cut_regions(start, end);
        }
        add_segment_regions(&mut image, headers, segment, index);
    }
    image.sort_regions();
    image
}

fn page_range(segment: &Segment) -> (u64, u64) {
    let start = segment.address - segment.address % PAGE;
    let end = segment
        .address
        .saturating_add(segment.memory_len)
        .saturating_add(PAGE - 1);
    (start, end - end % PAGE)
}

fn pages_overlap(left: &Segment, right: &Segment) -> bool {
    let (left_start, left_end) = page_range(left);
    let (right_start, right_end) = page_range(right);
    left_start < right_end && right_start < left_end
}

fn segment_span(file_len: usize, segment: &Segment, paged: bool) -> Span {
    let slack = segment.address % PAGE;
    let congruent = paged && segment.offset % PAGE == slack;
    let lead = if congruent { slack } else { 0 };
    let first = usize::try_from(segment.offset - lead).unwrap_or(usize::MAX);
    let mut backed = segment.file_len.min(segment.memory_len) + lead;
    if congruent && segment.memory_len <= segment.file_len {
        backed = backed.next_multiple_of(PAGE);
    }
    let room = file_len.saturating_sub(first);
    let kept = usize::try_from(backed).map_or(room, |len| len.min(room));
    let first = first.min(file_len);
    let mut virtual_len = segment.memory_len.saturating_add(lead);
    if congruent {
        virtual_len = virtual_len.next_multiple_of(PAGE);
    }
    Span {
        start: segment.address - lead,
        file_range: first..first + kept,
        virtual_len,
    }
}

fn place(spans: &mut Vec<Span>, new: Span) {
    let (start, end) = (new.start, new.virtual_end());
    let mut kept = Vec::with_capacity(spans.len() + 2);
    for old in spans.drain(..) {
        let (old_start, old_end) = (old.start, old.virtual_end());
        if old_end <= start || old_start >= end {
            kept.push(old);
            continue;
        }
        if old_start < start {
            kept.push(piece(&old, old_start, start));
        }
        if old_end > end {
            kept.push(piece(&old, end, old_end));
        }
    }
    kept.push(new);
    *spans = kept;
}

fn piece(old: &Span, from: u64, to: u64) -> Span {
    let backed = old.backed_len();
    let skip = (from - old.start).min(backed);
    let take = (to - from).min(backed - skip);
    let first = old.file_range.start + usize::try_from(skip).unwrap_or(0);
    let last = first + usize::try_from(take).unwrap_or(0);
    Span {
        start: from,
        file_range: first..last,
        virtual_len: to - from,
    }
}

fn add_segment_regions(image: &mut Image, headers: &ElfHeaders, segment: &Segment, index: usize) {
    let start = segment.address;
    let end = start.saturating_add(segment.file_len.min(segment.memory_len));
    let executable = segment.flags & SEGMENT_EXECUTE != 0;
    let names_at = headers
        .sections
        .get(headers.section_names)
        .map_or(u64::MAX, |section| section.offset);
    let mut parts: Vec<(u64, u64, String, bool)> = headers
        .sections
        .iter()
        .filter(|section| section.flags & SECTION_ALLOC != 0 && section.kind != SECTION_NOBITS)
        .filter_map(|section| {
            let from = section.address.max(start);
            let to = section.address.checked_add(section.len)?.min(end);
            let name = section_name(image.file(), names_at, section);
            (from < to).then_some((from, to, name, section.flags & SECTION_EXECINSTR != 0))
        })
        .collect();
    parts.sort_by_key(|part| part.0);

    let mut region = |from: u64, to: u64, name: String, code: bool| {
        image.add_region(Region {
            start: from,
            end: to,
            name,
            executable,
            code: executable && code,
            writable: segment.flags & SEGMENT_WRITE != 0,
        });
    };
    let mut cursor = start;
    for (from, to, name, code) in parts {
        let from = from.max(cursor);
        if cursor < from {
            region(
                cursor,
                from,
                format!("load{index}"),
                headers.sections.is_empty(),
            );
        }
        if from < to {
            region(from, to, name, code);
        }
        cursor = cursor.max(to);
    }
    if cursor < end {
        region(
            cursor,
            end,
            format!("load{index}"),
            headers.sections.is_empty(),
        );
    }
}

pub(super) fn section_name(file: &[u8], names_at: u64, section: &Section) -> String {
    let at = names_at
        .checked_add(u64::from(section.name_offset))
        .and_then(|at| usize::try_from(at).ok());
    let raw = at
        .and_then(|at| c_string_at(file, at, LONGEST_NAME))
        .unwrap_or(&[]);
    printable_name(raw)
}
