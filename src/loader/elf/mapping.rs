use crate::loader::elf::headers::{
    ElfHeaders, SECTION_ALLOC, SECTION_EXECINSTR, SECTION_WRITE, SEGMENT_EXECUTE, SEGMENT_LOAD,
    SEGMENT_WRITE, Section, Segment,
};
use crate::loader::fields::{c_string_at, printable_name};
use crate::loader::image::{Image, Region, Span};

const SECTION_NOBITS: u32 = 8;
const LONGEST_NAME: usize = 64;

pub(super) fn map_like_kernel(file: Vec<u8>, headers: &ElfHeaders) -> Image {
    let mut loads: Vec<&Segment> = headers
        .segments
        .iter()
        .filter(|segment| segment.kind == SEGMENT_LOAD)
        .collect();
    loads.sort_by_key(|segment| segment.address);

    let base = loads.first().map_or(0, |segment| segment.address);
    let mut image = Image::new(headers.bitness, base, file);
    for segment in &loads {
        map_segment(&mut image, segment);
    }

    let named = add_section_regions(&mut image, headers);
    if !named {
        add_segment_regions(&mut image, &loads);
    }
    image.sort_regions();
    image
}

fn map_segment(image: &mut Image, segment: &Segment) {
    let Ok(start) = usize::try_from(segment.offset) else {
        return;
    };
    let room = image.file().len().saturating_sub(start);
    let kept =
        usize::try_from(segment.file_len.min(segment.memory_len)).map_or(room, |len| len.min(room));

    image.map_span(Span {
        start: segment.address,
        file_range: start..start + kept,
        virtual_len: segment.memory_len,
    });
}

fn add_section_regions(image: &mut Image, headers: &ElfHeaders) -> bool {
    let names_at = headers
        .sections
        .get(headers.section_names)
        .map_or(u64::MAX, |section| section.offset);
    let mut named = false;

    for section in &headers.sections {
        let allocated = section.flags & SECTION_ALLOC != 0 && section.kind != SECTION_NOBITS;
        let Some(end) = section.address.checked_add(section.len) else {
            continue;
        };
        if !allocated || !image.is_backed(section.address) {
            continue;
        }

        image.add_region(Region {
            start: section.address,
            end,
            name: section_name(image.file(), names_at, section),
            executable: section.flags & SECTION_EXECINSTR != 0,
            writable: section.flags & SECTION_WRITE != 0,
        });
        named = true;
    }

    named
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

fn add_segment_regions(image: &mut Image, loads: &[&Segment]) {
    for (index, segment) in loads.iter().enumerate() {
        let kept = segment.file_len.min(segment.memory_len);
        image.add_region(Region {
            start: segment.address,
            end: segment.address.saturating_add(kept),
            name: format!("load{index}"),
            executable: segment.flags & SEGMENT_EXECUTE != 0,
            writable: segment.flags & SEGMENT_WRITE != 0,
        });
    }
}
