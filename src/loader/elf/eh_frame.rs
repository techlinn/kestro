use crate::loader::elf::headers::{ElfHeaders, SEGMENT_EH_FRAME_HDR};
use crate::loader::image::Image;
use crate::loader::program::{Program, RootKind};

const ENCODING_OMITTED: u64 = 0xFF;
const APPLY_PC_RELATIVE: u64 = 0x10;
const APPLY_DATA_RELATIVE: u64 = 0x30;

struct Encoded {
    value: u64,
    len: u64,
}

pub(super) fn read_frame_starts(program: &mut Program, headers: &ElfHeaders) {
    let Some(segment) = headers
        .segments
        .iter()
        .find(|segment| segment.kind == SEGMENT_EH_FRAME_HDR)
    else {
        return;
    };
    let header = segment.address;
    let image = &program.image;
    let (Some(version), Some(frame_encoding), Some(count_encoding), Some(table_encoding)) = (
        image.load(header, 1),
        image.load(header + 1, 1),
        image.load(header + 2, 1),
        image.load(header + 3, 1),
    ) else {
        return;
    };
    if version != 1 || table_encoding == ENCODING_OMITTED {
        return;
    }

    let Some(frame_pointer) = read_encoded(image, header, header + 4, frame_encoding) else {
        return;
    };
    let count_at = header + 4 + frame_pointer.len;
    let Some(count) = read_encoded(image, header, count_at, count_encoding) else {
        return;
    };

    let starts = frame_starts(
        image,
        header,
        count_at + count.len,
        count.value,
        table_encoding,
    );
    for start in starts {
        program.add_root(start, RootKind::UnwindStart);
    }
}

fn frame_starts(image: &Image, header: u64, table: u64, count: u64, encoding: u64) -> Vec<u64> {
    let mut starts = Vec::new();
    let mut at = table;

    for _ in 0..count.min(image.file().len() as u64 / 8) {
        let Some(start) = read_encoded(image, header, at, encoding) else {
            break;
        };
        let Some(frame) = read_encoded(image, header, at + start.len, encoding) else {
            break;
        };
        starts.push(image.bitness.wrap(start.value));
        at += start.len + frame.len;
    }

    starts
}

fn read_encoded(image: &Image, header: u64, at: u64, encoding: u64) -> Option<Encoded> {
    let (raw, len) = match encoding & 0x0F {
        0x03 => (image.load(at, 4)?, 4),
        0x0B => (
            i64::from(u32::try_from(image.load(at, 4)?).ok()?.cast_signed()).cast_unsigned(),
            4,
        ),
        0x04 | 0x0C => (image.load(at, 8)?, 8),
        0x00 => (
            image.load_pointer(at)?,
            image.bitness.pointer_bytes() as u64,
        ),
        _ => return None,
    };

    let origin = match encoding & 0x70 {
        0 => 0,
        APPLY_PC_RELATIVE => at,
        APPLY_DATA_RELATIVE => header,
        _ => return None,
    };
    Some(Encoded {
        value: origin.wrapping_add(raw),
        len,
    })
}
