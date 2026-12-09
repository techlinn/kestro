use std::collections::HashMap;

use crate::loader::debug::forms::{
    IMPLICIT_CONST, RNGLISTX, Shape, Strings, Value, indexed_text, value,
};
use crate::loader::debug::lines::{Unit, read_program};
use crate::loader::debug::reader::Reader;
use crate::loader::debug::{Files, Row};

const MOST_ABBREVIATIONS: usize = 1 << 16;
const MOST_ATTRIBUTES: usize = 256;
const MOST_RANGES: usize = 1 << 12;
const MOST_HOPS: usize = 8;
const NULL_ENTRY: u64 = 0;
const COMPILE_UNIT: u64 = 0x11;
const PARTIAL_UNIT: u64 = 0x3c;
const SKELETON_UNIT: u64 = 0x4a;
const SUBPROGRAM: u64 = 0x2e;
const INLINED: u64 = 0x1d;
const AT_NAME: u64 = 0x03;
const AT_STATEMENTS: u64 = 0x10;
const AT_LOW: u64 = 0x11;
const AT_HIGH: u64 = 0x12;
const AT_DIRECTORY: u64 = 0x1b;
const AT_ORIGIN: u64 = 0x31;
const AT_SPECIFICATION: u64 = 0x47;
const AT_RANGES: u64 = 0x55;
const AT_CALL_FILE: u64 = 0x58;
const AT_CALL_LINE: u64 = 0x59;
const AT_TEXT_BASE: u64 = 0x72;
const AT_ADDRESS_BASE: u64 = 0x73;
const AT_RANGES_BASE: u64 = 0x74;

pub(super) struct Sections<'s> {
    pub(super) info: &'s [u8],
    pub(super) abbreviations: &'s [u8],
    pub(super) lines: &'s [u8],
    pub(super) ranges: &'s [u8],
    pub(super) range_lists: &'s [u8],
    pub(super) addresses: &'s [u8],
    pub(super) strings: Strings<'s>,
}

struct Abbreviation {
    tag: u64,
    children: bool,
    attributes: Vec<(u64, u64, i64)>,
}

#[derive(Default)]
struct Attributes<'b> {
    name: Option<Value<'b>>,
    low: Option<Value<'b>>,
    high: Option<Value<'b>>,
    ranges: Option<(u64, Value<'b>)>,
    origin: Option<u64>,
    directory: Option<Value<'b>>,
    statements: Option<u64>,
    call_file: Option<u64>,
    call_line: Option<u64>,
    text_base: Option<u64>,
    address_base: Option<u64>,
    ranges_base: Option<u64>,
}

#[derive(Default)]
struct Context {
    shape: Option<Shape>,
    text_base: u64,
    address_base: u64,
    ranges_base: u64,
    low: u64,
    files: Vec<u32>,
}

pub(super) struct Pending {
    pub(super) ranges: Vec<(u64, u64)>,
    pub(super) depth: usize,
    pub(super) origin: u64,
    pub(super) call_file: u32,
    pub(super) call_line: u32,
}

#[derive(Default)]
pub(super) struct Found {
    pub(super) units: usize,
    pub(super) version: u16,
    pub(super) inlined: Vec<Pending>,
    names: HashMap<u64, Result<String, u64>>,
}

fn specifications(reader: &mut Reader<'_>) -> Option<Vec<(u64, u64, i64)>> {
    let mut attributes = Vec::new();
    while attributes.len() < MOST_ATTRIBUTES {
        let (name, form) = (reader.uleb()?, reader.uleb()?);
        if name == 0 && form == 0 {
            break;
        }
        let implicit = if form == IMPLICIT_CONST {
            reader.sleb()?
        } else {
            0
        };
        attributes.push((name, form, implicit));
    }
    Some(attributes)
}

fn abbreviations(section: &[u8], offset: usize) -> Option<HashMap<u64, Abbreviation>> {
    let mut reader = Reader::new(section, offset);
    let mut table = HashMap::new();
    while table.len() < MOST_ABBREVIATIONS {
        let code = reader.uleb()?;
        if code == 0 {
            break;
        }
        let tag = reader.uleb()?;
        let children = reader.u8()? != 0;
        let attributes = specifications(&mut reader)?;
        table.insert(
            code,
            Abbreviation {
                tag,
                children,
                attributes,
            },
        );
    }
    Some(table)
}

struct UnitHeader {
    end: usize,
    abbreviations: usize,
    shape: Shape,
}

fn unit_header(reader: &mut Reader<'_>) -> Option<UnitHeader> {
    let unit = u64::try_from(reader.at).ok()?;
    let (length, wide) = reader.length()?;
    let end = reader.at.checked_add(length)?.min(reader.bytes.len());
    let version = reader.u16()?;
    if !(2..=5).contains(&version) {
        return None;
    }
    let (kind, address_size, abbreviations) = if version >= 5 {
        let kind = reader.u8()?;
        let size = reader.u8()?;
        (kind, size, reader.offset(wide)?)
    } else {
        let offset = reader.offset(wide)?;
        (1, reader.u8()?, offset)
    };
    match kind {
        2 | 6 => {
            reader.u64()?;
            reader.offset(wide)?;
        }
        4 | 5 => _ = reader.u64()?,
        _ => {}
    }
    let shape = Shape {
        wide,
        address_size: usize::from(address_size),
        version,
        unit,
    };
    Some(UnitHeader {
        end,
        abbreviations: usize::try_from(abbreviations).ok()?,
        shape,
    })
}

fn store<'b>(attributes: &mut Attributes<'b>, (name, form): (u64, u64), found: Value<'b>) {
    let number = match found {
        Value::Number(number) | Value::Reference(number) => Some(number),
        _ => None,
    };
    match name {
        AT_NAME => attributes.name = Some(found),
        AT_LOW => attributes.low = Some(found),
        AT_HIGH => attributes.high = Some(found),
        AT_RANGES => attributes.ranges = Some((form, found)),
        AT_ORIGIN | AT_SPECIFICATION => attributes.origin = number,
        AT_DIRECTORY => attributes.directory = Some(found),
        AT_STATEMENTS => attributes.statements = number,
        AT_CALL_FILE => attributes.call_file = number,
        AT_CALL_LINE => attributes.call_line = number,
        AT_TEXT_BASE => attributes.text_base = number,
        AT_ADDRESS_BASE => attributes.address_base = number,
        AT_RANGES_BASE => attributes.ranges_base = number,
        _ => {}
    }
}

fn read_attributes<'b>(
    reader: &mut Reader<'b>,
    abbreviation: &Abbreviation,
    shape: Shape,
    strings: Strings<'b>,
) -> Option<Attributes<'b>> {
    let mut attributes = Attributes::default();
    for &(name, form, implicit) in &abbreviation.attributes {
        let found = if form == IMPLICIT_CONST {
            Value::Number(u64::from_ne_bytes(implicit.to_ne_bytes()))
        } else {
            value(reader, form, shape, strings)?
        };
        store(&mut attributes, (name, form), found);
    }
    Some(attributes)
}

fn text<'b>(found: Option<Value<'b>>, context: &Context, strings: Strings<'b>) -> Option<&'b [u8]> {
    let wide = context.shape.is_some_and(|shape| shape.wide);
    match found? {
        Value::Text(text) => Some(text),
        Value::TextIndex(index) => indexed_text(strings, context.text_base, index, wide),
        _ => None,
    }
}

fn address(found: Value<'_>, context: &Context, sections: &Sections<'_>) -> Option<u64> {
    match found {
        Value::Address(address) => Some(address),
        Value::AddressIndex(index) => {
            let size = context.shape?.address_size;
            let at = context
                .address_base
                .checked_add(index.checked_mul(u64::try_from(size).ok()?)?)?;
            Reader::new(sections.addresses, usize::try_from(at).ok()?).fixed(size)
        }
        _ => None,
    }
}

fn classic_ranges(
    sections: &Sections<'_>,
    offset: u64,
    context: &Context,
) -> Option<Vec<(u64, u64)>> {
    let size = context.shape?.address_size;
    let mut reader = Reader::new(sections.ranges, usize::try_from(offset).ok()?);
    let (mut base, mut found) = (context.low, Vec::new());
    let selection = if size == 4 {
        u64::from(u32::MAX)
    } else {
        u64::MAX
    };
    while found.len() < MOST_RANGES {
        let (start, end) = (reader.fixed(size)?, reader.fixed(size)?);
        match (start, end) {
            (0, 0) => break,
            (start, end) if start == selection => base = end,
            (start, end) => found.push((base.wrapping_add(start), base.wrapping_add(end))),
        }
    }
    Some(found)
}

fn list_entry(
    reader: &mut Reader<'_>,
    kind: u8,
    base: &mut u64,
    (context, sections): (&Context, &Sections<'_>),
) -> Option<(u64, u64)> {
    let size = context.shape?.address_size;
    let indexed = |index: u64| address(Value::AddressIndex(index), context, sections);
    Some(match kind {
        1 => {
            *base = indexed(reader.uleb()?)?;
            (0, 0)
        }
        2 => (indexed(reader.uleb()?)?, indexed(reader.uleb()?)?),
        3 => {
            let start = indexed(reader.uleb()?)?;
            (start, start.wrapping_add(reader.uleb()?))
        }
        4 => (
            base.wrapping_add(reader.uleb()?),
            base.wrapping_add(reader.uleb()?),
        ),
        5 => {
            *base = reader.fixed(size)?;
            (0, 0)
        }
        6 => (reader.fixed(size)?, reader.fixed(size)?),
        7 => {
            let start = reader.fixed(size)?;
            (start, start.wrapping_add(reader.uleb()?))
        }
        _ => return None,
    })
}

fn modern_ranges(
    sections: &Sections<'_>,
    (form, offset): (u64, u64),
    context: &Context,
) -> Option<Vec<(u64, u64)>> {
    let wide = context.shape?.wide;
    let at = if form == RNGLISTX {
        let size = if wide { 8 } else { 4 };
        let slot = context.ranges_base.checked_add(offset.checked_mul(size)?)?;
        let relative =
            Reader::new(sections.range_lists, usize::try_from(slot).ok()?).offset(wide)?;
        context.ranges_base.checked_add(relative)?
    } else {
        offset
    };
    let mut reader = Reader::new(sections.range_lists, usize::try_from(at).ok()?);
    let (mut base, mut found) = (context.low, Vec::new());
    while found.len() < MOST_RANGES {
        let kind = reader.u8()?;
        if kind == 0 {
            break;
        }
        let (start, end) = list_entry(&mut reader, kind, &mut base, (context, sections))?;
        if start < end {
            found.push((start, end));
        }
    }
    Some(found)
}

fn ranges_of(
    attributes: &Attributes<'_>,
    context: &Context,
    sections: &Sections<'_>,
) -> Vec<(u64, u64)> {
    if let Some((form, Value::Number(offset))) = attributes.ranges {
        let version = context.shape.map_or(4, |shape| shape.version);
        let found = if version >= 5 {
            modern_ranges(sections, (form, offset), context)
        } else {
            classic_ranges(sections, offset, context)
        };
        return found.unwrap_or_default();
    }
    let Some(low) = attributes
        .low
        .and_then(|found| address(found, context, sections))
    else {
        return Vec::new();
    };
    let high = match attributes.high {
        Some(Value::Number(length)) => low.wrapping_add(length),
        Some(found) => address(found, context, sections).unwrap_or(low),
        None => low,
    };
    vec![(low, high)]
}

fn open_unit<'b>(
    attributes: &Attributes<'b>,
    context: &mut Context,
    (sections, files, rows): (&Sections<'b>, &mut Files, &mut Vec<Row>),
) {
    context.text_base = attributes.text_base.unwrap_or(8);
    context.address_base = attributes.address_base.unwrap_or(8);
    context.ranges_base = attributes.ranges_base.unwrap_or(12);
    context.low = attributes
        .low
        .and_then(|found| address(found, context, sections))
        .unwrap_or(0);
    let directory = text(attributes.directory, context, sections.strings).unwrap_or_default();
    let unit = Unit { directory };
    context.files = attributes
        .statements
        .and_then(|offset| usize::try_from(offset).ok())
        .and_then(|offset| {
            read_program(
                sections.lines,
                offset,
                (&unit, sections.strings),
                files,
                rows,
            )
        })
        .unwrap_or_default();
}

impl Found {
    fn remember(
        &mut self,
        offset: u64,
        attributes: &Attributes<'_>,
        context: &Context,
        strings: Strings<'_>,
    ) {
        if let Some(name) = text(attributes.name, context, strings) {
            self.names
                .insert(offset, Ok(String::from_utf8_lossy(name).into_owned()));
        } else if let Some(origin) = attributes.origin {
            self.names.insert(offset, Err(origin));
        }
    }

    pub(super) fn name(&self, offset: u64) -> String {
        let mut at = offset;
        for _ in 0..MOST_HOPS {
            match self.names.get(&at) {
                Some(Ok(name)) => return name.clone(),
                Some(Err(origin)) => at = *origin,
                None => break,
            }
        }
        "?".to_string()
    }
}

struct Entry<'b> {
    offset: u64,
    tag: u64,
    children: bool,
    attributes: Attributes<'b>,
}

fn entry<'b>(
    reader: &mut Reader<'b>,
    table: &HashMap<u64, Abbreviation>,
    shape: Shape,
    strings: Strings<'b>,
) -> Option<Entry<'b>> {
    let offset = u64::try_from(reader.at).ok()?;
    let code = reader.uleb()?;
    if code == 0 {
        return Some(Entry {
            offset,
            tag: NULL_ENTRY,
            children: false,
            attributes: Attributes::default(),
        });
    }
    let abbreviation = table.get(&code)?;
    let attributes = read_attributes(reader, abbreviation, shape, strings)?;
    Some(Entry {
        offset,
        tag: abbreviation.tag,
        children: abbreviation.children,
        attributes,
    })
}

fn inline_of(
    entry: &Entry<'_>,
    depth: usize,
    context: &Context,
    sections: &Sections<'_>,
) -> Pending {
    let local = |index: Option<u64>| index.and_then(|at| usize::try_from(at).ok());
    let call_file = local(entry.attributes.call_file)
        .and_then(|at| context.files.get(at))
        .copied()
        .unwrap_or(u32::MAX);
    Pending {
        ranges: ranges_of(&entry.attributes, context, sections),
        depth,
        origin: entry.attributes.origin.unwrap_or(0),
        call_file,
        call_line: entry
            .attributes
            .call_line
            .and_then(|line| u32::try_from(line).ok())
            .unwrap_or(0),
    }
}

fn walk_unit<'b>(
    reader: &mut Reader<'b>,
    header: &UnitHeader,
    (sections, files, rows): (&Sections<'b>, &mut Files, &mut Vec<Row>),
    found: &mut Found,
) -> Option<()> {
    let table = abbreviations(sections.abbreviations, header.abbreviations)?;
    let mut context = Context {
        shape: Some(header.shape),
        ..Context::default()
    };
    let (mut depth, mut open): (usize, Vec<usize>) = (0, Vec::new());
    while reader.at < header.end {
        let entry = entry(reader, &table, header.shape, sections.strings)?;
        if entry.tag == NULL_ENTRY {
            depth = depth.saturating_sub(1);
            continue;
        }
        open.retain(|&level| level < depth);
        match entry.tag {
            COMPILE_UNIT | PARTIAL_UNIT | SKELETON_UNIT => {
                open_unit(&entry.attributes, &mut context, (sections, files, rows));
            }
            INLINED => found
                .inlined
                .push(inline_of(&entry, open.len() + 1, &context, sections)),
            _ => {}
        }
        if matches!(entry.tag, SUBPROGRAM | INLINED) || entry.attributes.name.is_some() {
            found.remember(entry.offset, &entry.attributes, &context, sections.strings);
        }
        if entry.children && entry.tag == INLINED {
            open.push(depth);
        }
        depth += usize::from(entry.children);
    }
    Some(())
}

pub(super) fn read_units(sections: &Sections<'_>, files: &mut Files, rows: &mut Vec<Row>) -> Found {
    let mut found = Found::default();
    let mut reader = Reader::new(sections.info, 0);
    while !reader.done() {
        let Some(header) = unit_header(&mut reader) else {
            break;
        };
        found.units += 1;
        found.version = found.version.max(header.shape.version);
        _ = walk_unit(&mut reader, &header, (sections, files, rows), &mut found);
        reader.at = header.end;
    }
    found
}
