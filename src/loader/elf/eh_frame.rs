use std::collections::{HashMap, HashSet};

use crate::loader::elf::dwarf_expression::describe;
use crate::loader::elf::headers::{ElfHeaders, SEGMENT_EH_FRAME_HDR};
use crate::loader::elf::mapping::section_name;
use crate::loader::image::Image;
use crate::loader::program::{Program, RootKind};

const ENCODING_OMITTED: u64 = 0xFF;
const ENCODING_INDIRECT: u64 = 0x80;
const APPLY_PC_RELATIVE: u64 = 0x10;
const APPLY_DATA_RELATIVE: u64 = 0x30;
const EXTENDED_LENGTH: u64 = 0xFFFF_FFFF;
const LONGEST_AUGMENTATION: usize = 16;

struct Frame {
    start: u64,
    end: u64,
    lsda: Option<u64>,
    inside: bool,
    expressions: Vec<(&'static str, u64, u64)>,
}

enum Cfa {
    Next,
    Advance,
    Expression,
}

struct CfaScan {
    offset: Option<u64>,
    later: Option<u64>,
    advanced: bool,
    cfa_expression: bool,
    expressions: Vec<(&'static str, u64, u64)>,
}

pub(super) struct UnwindExpression {
    pub(super) function: u64,
    pub(super) rule: &'static str,
    pub(super) bytes: Vec<u8>,
}

#[derive(Clone, Copy)]
struct Cie {
    fde_encoding: u64,
    lsda_encoding: u64,
    augmented: bool,
    data_align: u64,
    initial: (u64, u64),
}

struct Record {
    id_at: u64,
    id: u64,
    body: u64,
    end: u64,
}

struct Reader<'i> {
    image: &'i Image,
    at: u64,
    end: u64,
}

impl Reader<'_> {
    fn fixed(&mut self, len: u64) -> Option<u64> {
        if self.at.checked_add(len)? > self.end {
            return None;
        }
        let value = self.image.load(self.at, usize::try_from(len).ok()?)?;
        self.at += len;
        Some(value)
    }

    fn byte(&mut self) -> Option<u64> {
        self.fixed(1)
    }

    fn leb(&mut self) -> Option<(u64, u32)> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            let byte = self.byte()?;
            value |= (byte & 0x7F).checked_shl(shift).unwrap_or(0);
            if byte & 0x80 == 0 {
                return Some((value, shift + 7));
            }
        }
        None
    }

    fn uleb(&mut self) -> Option<u64> {
        self.leb().map(|(value, _)| value)
    }

    fn sleb(&mut self) -> Option<u64> {
        let (value, bits) = self.leb()?;
        if bits >= 64 || value >> (bits - 1) & 1 == 0 {
            return Some(value);
        }
        Some(value | (u64::MAX << bits))
    }

    fn string(&mut self) -> Option<Vec<u8>> {
        let mut text = Vec::new();
        while text.len() <= LONGEST_AUGMENTATION {
            let byte = u8::try_from(self.byte()?).ok()?;
            if byte == 0 {
                return Some(text);
            }
            text.push(byte);
        }
        None
    }

    fn raw(&mut self, encoding: u64) -> Option<u64> {
        let pointer = self.image.pointer_width.pointer_bytes() as u64;
        match encoding & 0x0F {
            0x00 => self.fixed(pointer),
            0x01 => self.uleb(),
            0x02 => self.fixed(2),
            0x03 => self.fixed(4),
            0x04 | 0x0C => self.fixed(8),
            0x09 => self.sleb(),
            0x0A => self.fixed(2).map(|value| sign_extend(value, 16)),
            0x0B => self.fixed(4).map(|value| sign_extend(value, 32)),
            _ => None,
        }
    }

    fn encoded(&mut self, encoding: u64, data_base: u64) -> Option<u64> {
        if encoding == ENCODING_OMITTED {
            return None;
        }
        let field = self.at;
        let raw = self.raw(encoding)?;
        let origin = match encoding & 0x70 {
            0 => 0,
            APPLY_PC_RELATIVE => field,
            APPLY_DATA_RELATIVE => data_base,
            _ => return None,
        };
        let value = self.image.pointer_width.wrap(origin.wrapping_add(raw));
        if encoding & ENCODING_INDIRECT != 0 {
            return self.image.load_pointer(value);
        }
        Some(value)
    }
}

fn sign_extend(value: u64, bits: u32) -> u64 {
    let shift = 64 - bits;
    ((value << shift).cast_signed() >> shift).cast_unsigned()
}

pub(super) fn read_frames(program: &mut Program, headers: &ElfHeaders) -> Vec<UnwindExpression> {
    let header = headers
        .segments
        .iter()
        .find(|segment| segment.kind == SEGMENT_EH_FRAME_HDR)
        .map(|segment| segment.address);
    let mut known = HashSet::new();
    let mut expressions = Vec::new();
    if let Some((start, end)) = frame_section(program, headers, header) {
        let frames = parse_frames(&program.image, start, end, header.unwrap_or(0));
        add_frames(program, &frames, &mut known);
        expressions = unusual_expressions(&program.image, &frames);
    }
    if let Some(header) = header {
        let starts = indexed_starts(&program.image, header).unwrap_or_default();
        for start in starts.into_iter().filter(|start| known.insert(*start)) {
            program.add_root(start, RootKind::UnwindStart);
        }
    }
    expressions
}

fn unusual_expressions(image: &Image, frames: &[Frame]) -> Vec<UnwindExpression> {
    let pointer = image.pointer_width.pointer_bytes();
    let expressions = frames.iter().flat_map(|frame| {
        frame
            .expressions
            .iter()
            .map(|&(rule, at, len)| UnwindExpression {
                function: frame.start,
                rule,
                bytes: usize::try_from(len)
                    .ok()
                    .and_then(|len| image.bytes_at(at, len))
                    .unwrap_or_default()
                    .to_vec(),
            })
    });
    expressions
        .filter(|expression| !is_idiom(&describe(&expression.bytes, pointer)))
        .collect()
}

// realigned frames load a saved address; the PLT grows its CFA per entry
fn is_idiom(text: &str) -> bool {
    let ops: Vec<&str> = text.split("; ").collect();
    let plain = ops.len() <= 3
        && ops
            .iter()
            .all(|op| op.starts_with("breg") || *op == "deref" || op.starts_with("plus_uconst"));
    let plt = ops.len() == 9
        && ops[0].starts_with("breg")
        && ops[1].starts_with("breg")
        && ops[2..4] == ["lit15", "and"]
        && ops[4].starts_with("lit")
        && ops[5] == "ge"
        && ["lit2", "lit3"].contains(&ops[6])
        && ops[7..] == ["shl", "plus"];
    plain || plt
}

fn add_frames(program: &mut Program, frames: &[Frame], known: &mut HashSet<u64>) {
    let mut budget = program.image.file().len() as u64;
    let mut parsed = HashSet::new();
    for frame in frames {
        known.insert(frame.start);
        let kind = if frame.inside {
            RootKind::UnwindPart
        } else {
            RootKind::UnwindStart
        };
        program.add_root_spanning(frame.start, kind, Some(frame.end));
        let Some(lsda) = frame
            .lsda
            .filter(|&lsda| parsed.insert((lsda, frame.start)))
        else {
            continue;
        };
        let pads = landing_pads(&program.image, lsda, frame.start, &mut budget);
        for pad in pads.unwrap_or_default() {
            program.add_root(pad, RootKind::LandingPad);
            program.attached.push((pad, frame.start));
        }
    }
}

fn frame_section(
    program: &Program,
    headers: &ElfHeaders,
    header: Option<u64>,
) -> Option<(u64, u64)> {
    let file = program.image.file();
    let names_at = headers
        .sections
        .get(headers.section_names)
        .map(|names| names.offset);
    let named = names_at.and_then(|names_at| {
        headers.sections.iter().find(|section| {
            section.address != 0 && section_name(file, names_at, section) == ".eh_frame"
        })
    });
    if let Some(section) = named {
        return Some((section.address, section.address.saturating_add(section.len)));
    }

    let header = header?;
    let mut reader = Reader {
        image: &program.image,
        at: header + 4,
        end: u64::MAX,
    };
    let frame_encoding = program.image.load(header + 1, 1)?;
    let start = reader.encoded(frame_encoding, header)?;
    let end = program.image.region_at(start)?.end;
    Some((start, end))
}

fn parse_frames(image: &Image, start: u64, end: u64, data_base: u64) -> Vec<Frame> {
    let mut frames = Vec::new();
    let mut cies: HashMap<u64, Option<Cie>> = HashMap::new();
    let mut at = start;
    while let Some(record) = next_record(image, at, end) {
        at = record.end;
        if record.id == 0 {
            continue;
        }
        let Some(cie_at) = record.id_at.checked_sub(record.id) else {
            continue;
        };
        let cie = *cies
            .entry(cie_at)
            .or_insert_with(|| cie_record(image, cie_at, end));
        frames.extend(cie.and_then(|cie| parse_fde(image, &record, cie, data_base)));
    }
    frames
}

fn next_record(image: &Image, at: u64, end: u64) -> Option<Record> {
    let mut reader = Reader { image, at, end };
    let mut len = reader.fixed(4)?;
    let mut id_len = 4;
    if len == EXTENDED_LENGTH {
        len = reader.fixed(8)?;
        id_len = 8;
    }
    if len == 0 {
        return None;
    }
    let id_at = reader.at;
    let record_end = id_at.checked_add(len)?;
    if record_end > end {
        return None;
    }
    reader.end = record_end;
    let id = reader.fixed(id_len)?;
    Some(Record {
        id_at,
        id,
        body: reader.at,
        end: record_end,
    })
}

fn cie_record(image: &Image, at: u64, end: u64) -> Option<Cie> {
    let record = next_record(image, at, end)?;
    if record.id != 0 {
        return None;
    }
    let mut reader = Reader {
        image,
        at: record.body,
        end: record.end,
    };
    let version = reader.byte()?;
    let augmentation = reader.string()?;
    if augmentation.starts_with(b"eh") {
        reader.raw(0)?;
    }
    if version >= 4 {
        reader.fixed(2)?;
    }
    reader.uleb()?;
    let data_align = reader.sleb()?;
    if version == 1 {
        reader.byte()?;
    } else {
        reader.uleb()?;
    }
    let mut cie = cie_augmentation(&mut reader, &augmentation)?;
    cie.data_align = data_align;
    cie.initial = (reader.at, record.end);
    Some(cie)
}

fn cie_augmentation(reader: &mut Reader<'_>, augmentation: &[u8]) -> Option<Cie> {
    let mut cie = Cie {
        fde_encoding: 0,
        lsda_encoding: ENCODING_OMITTED,
        augmented: augmentation.first() == Some(&b'z'),
        data_align: 0,
        initial: (0, 0),
    };
    if !cie.augmented {
        return Some(cie);
    }
    let data_len = reader.uleb()?;
    let data_end = reader.at.checked_add(data_len)?;
    for &letter in &augmentation[1..] {
        match letter {
            b'R' => cie.fde_encoding = reader.byte()?,
            b'L' => cie.lsda_encoding = reader.byte()?,
            b'P' => {
                let encoding = reader.byte()?;
                reader.raw(encoding)?;
            }
            b'S' | b'B' | b'G' => {}
            _ => return None,
        }
    }
    reader.at = data_end;
    Some(cie)
}

fn parse_fde(image: &Image, record: &Record, cie: Cie, data_base: u64) -> Option<Frame> {
    let mut reader = Reader {
        image,
        at: record.body,
        end: record.end,
    };
    let start = reader.encoded(cie.fde_encoding & !ENCODING_INDIRECT, data_base)?;
    let range = reader.raw(cie.fde_encoding)?;
    let mut lsda = None;
    if cie.augmented {
        let data_len = reader.uleb()?;
        let data_end = reader.at.checked_add(data_len)?;
        lsda = reader
            .encoded(cie.lsda_encoding, data_base)
            .filter(|&lsda| lsda != 0);
        reader.at = data_end;
    }
    let scan = scan_frame(image, &cie, (reader.at, record.end));
    Some(Frame {
        start,
        end: image.pointer_width.wrap(start.wrapping_add(range)),
        lsda,
        inside: starts_inside(image, &scan),
        expressions: scan.expressions,
    })
}

// a split part starts inside its parent's frame, so its CFA is larger
fn scan_frame(image: &Image, cie: &Cie, body: (u64, u64)) -> CfaScan {
    let mut scan = CfaScan {
        offset: None,
        later: None,
        advanced: false,
        cfa_expression: false,
        expressions: Vec::new(),
    };
    for (at, end) in [cie.initial, body] {
        let mut reader = Reader { image, at, end };
        if scan_cfa(&mut reader, cie.data_align, &mut scan).is_none() {
            scan.cfa_expression = true;
            break;
        }
    }
    scan
}

fn starts_inside(image: &Image, scan: &CfaScan) -> bool {
    let pointer = image.pointer_width.pointer_bytes() as u64;
    !scan.cfa_expression && scan.offset.is_some_and(|offset| offset != pointer)
}

fn scan_cfa(reader: &mut Reader<'_>, data_align: u64, scan: &mut CfaScan) -> Option<()> {
    while reader.at < reader.end {
        match cfa_step(reader, data_align, scan)? {
            Cfa::Next => {}
            Cfa::Advance => scan.advanced = true,
            Cfa::Expression => scan.cfa_expression = true,
        }
    }
    Some(())
}

fn expression_block(reader: &mut Reader<'_>, scan: &mut CfaScan, rule: &'static str) -> Option<()> {
    let len = reader.uleb()?;
    let start = reader.at;
    reader.at = start.checked_add(len).filter(|&at| at <= reader.end)?;
    scan.expressions.push((rule, start, len));
    Some(())
}

fn cfa_step(reader: &mut Reader<'_>, data_align: u64, scan: &mut CfaScan) -> Option<Cfa> {
    let op = reader.byte()?;
    let offset = if scan.advanced {
        &mut scan.later
    } else {
        &mut scan.offset
    };
    match op {
        0x40..=0x7F => Some(Cfa::Advance),
        0x01 => reader.raw(0).map(|_| Cfa::Advance),
        0x02 => reader.fixed(1).map(|_| Cfa::Advance),
        0x03 => reader.fixed(2).map(|_| Cfa::Advance),
        0x04 => reader.fixed(4).map(|_| Cfa::Advance),
        0x0F => {
            expression_block(reader, scan, "CFA")?;
            Some(Cfa::Expression)
        }
        0x00 | 0x0A | 0x0B | 0xC0..=0xFF => Some(Cfa::Next),
        0x06..=0x08 | 0x0D | 0x2E | 0x80..=0xBF => reader.uleb().map(|_| Cfa::Next),
        0x05 | 0x09 | 0x14 => {
            reader.uleb()?;
            reader.uleb().map(|_| Cfa::Next)
        }
        0x11 | 0x15 | 0x2F => {
            reader.uleb()?;
            reader.sleb().map(|_| Cfa::Next)
        }
        0x0C => {
            reader.uleb()?;
            *offset = Some(reader.uleb()?);
            Some(Cfa::Next)
        }
        0x0E => {
            *offset = Some(reader.uleb()?);
            Some(Cfa::Next)
        }
        0x12 => {
            reader.uleb()?;
            *offset = Some(reader.sleb()?.wrapping_mul(data_align));
            Some(Cfa::Next)
        }
        0x13 => {
            *offset = Some(reader.sleb()?.wrapping_mul(data_align));
            Some(Cfa::Next)
        }
        0x10 | 0x16 => {
            reader.uleb()?;
            expression_block(reader, scan, "a register")?;
            Some(Cfa::Next)
        }
        _ => None,
    }
}

fn landing_pads(image: &Image, lsda: u64, function: u64, budget: &mut u64) -> Option<Vec<u64>> {
    let mut reader = Reader {
        image,
        at: lsda,
        end: u64::MAX,
    };
    let start_encoding = reader.byte()?;
    let base = if start_encoding == ENCODING_OMITTED {
        function
    } else {
        reader.encoded(start_encoding, 0)?
    };
    if reader.byte()? != ENCODING_OMITTED {
        reader.uleb()?;
    }
    let site_encoding = reader.byte()?;
    let table_len = reader.uleb()?;
    reader.end = reader.at.checked_add(table_len)?;

    let mut pads = Vec::new();
    while reader.at < reader.end && *budget > 0 {
        let before = reader.at;
        reader.raw(site_encoding)?;
        reader.raw(site_encoding)?;
        let pad = reader.raw(site_encoding)?;
        reader.uleb()?;
        *budget = budget.saturating_sub(reader.at - before);
        let pad = image.pointer_width.wrap(base.wrapping_add(pad));
        if pad != base && image.is_executable(pad) {
            pads.push(pad);
        }
    }
    Some(pads)
}

fn indexed_starts(image: &Image, header: u64) -> Option<Vec<u64>> {
    let mut reader = Reader {
        image,
        at: header,
        end: u64::MAX,
    };
    let version = reader.byte()?;
    let frame_encoding = reader.byte()?;
    let count_encoding = reader.byte()?;
    let table_encoding = reader.byte()?;
    if version != 1 || table_encoding == ENCODING_OMITTED {
        return None;
    }
    reader.encoded(frame_encoding, header)?;
    let count = reader.encoded(count_encoding, header)?;

    let mut starts = Vec::new();
    for _ in 0..count.min(image.file().len() as u64 / 8) {
        let Some(start) = reader.encoded(table_encoding, header) else {
            break;
        };
        if reader.encoded(table_encoding, header).is_none() {
            break;
        }
        starts.push(start);
    }
    Some(starts)
}
