use crate::loader::fields::printable_name;
use crate::loader::image::{Image, Region, Span};
use crate::loader::pe::headers::{
    PeHeaders, SECTION_CODE, SECTION_EXECUTE, SECTION_WRITE, SectionHeader,
};

const PAGE: u32 = 0x1000;
const SECTOR_MASK: u32 = !0x1FF; // loader rounds raw pointers down to 512 bytes

pub(super) fn map_like_loader(file: Vec<u8>, headers: &PeHeaders) -> Image {
    let mut image = Image::new(headers.bitness, headers.image_base, file);
    if headers.section_alignment < PAGE {
        map_flat(&mut image, headers);
        return image;
    }

    map_headers(&mut image, headers);
    let mut budget = image.file().len();
    for section in &headers.sections {
        budget -= map_section(&mut image, headers, section, budget);
    }

    image.sort_regions();
    image
}

fn map_flat(image: &mut Image, headers: &PeHeaders) {
    let kept = image.file().len().min(headers.size_of_image as usize);
    let end = headers.image_base.saturating_add(kept as u64);
    image.map_span(Span {
        start: headers.image_base,
        file_range: 0..kept,
        virtual_len: u64::from(headers.size_of_image),
    });
    image.add_region(Region {
        start: headers.image_base,
        end,
        name: "image".to_string(),
        executable: true,
        writable: true,
    });
}

fn map_headers(image: &mut Image, headers: &PeHeaders) {
    let kept = image
        .file()
        .len()
        .min(headers.size_of_headers as usize)
        .min(headers.size_of_image as usize);
    let end = headers.image_base.saturating_add(kept as u64);
    image.map_span(Span {
        start: headers.image_base,
        file_range: 0..kept,
        virtual_len: kept as u64,
    });
    image.add_region(Region {
        start: headers.image_base,
        end,
        name: "headers".to_string(),
        executable: false,
        writable: false,
    });
}

fn map_section(
    image: &mut Image,
    headers: &PeHeaders,
    section: &SectionHeader,
    budget: usize,
) -> usize {
    let Some(virtual_span) = virtual_span(headers, section) else {
        return 0;
    };
    let raw_start = (section.raw_pointer & SECTOR_MASK) as usize;
    let raw_room = image.file().len().saturating_sub(raw_start);
    let kept = (section.raw_size as usize)
        .min(virtual_span as usize)
        .min(raw_room);
    if kept > budget {
        return 0;
    }

    let start = headers
        .image_base
        .saturating_add(u64::from(section.virtual_address));
    let span = Span {
        start,
        file_range: raw_start..raw_start + kept,
        virtual_len: u64::from(virtual_span),
    };
    if !image.map_span(span) {
        return 0;
    }

    let flags = section.characteristics;
    image.add_region(Region {
        start,
        end: start + kept as u64,
        name: printable_name(section.name.split(|&byte| byte == 0).next().unwrap_or(&[])),
        executable: flags & (SECTION_EXECUTE | SECTION_CODE) != 0,
        writable: flags & SECTION_WRITE != 0,
    });
    kept
}

fn virtual_span(headers: &PeHeaders, section: &SectionHeader) -> Option<u32> {
    let declared = if section.virtual_size == 0 {
        section.raw_size
    } else {
        section.virtual_size
    };
    let rounded = declared.checked_next_multiple_of(headers.section_alignment)?;
    let end = section.virtual_address.checked_add(rounded)?;
    (end <= headers
        .size_of_image
        .checked_next_multiple_of(headers.section_alignment)?)
    .then_some(rounded)
}
