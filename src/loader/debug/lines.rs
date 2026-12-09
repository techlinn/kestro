use crate::loader::debug::forms::{Shape, Strings, Value, value};
use crate::loader::debug::reader::Reader;
use crate::loader::debug::{END, Files, Row, STATEMENT};

const MOST_ENTRIES: usize = 1 << 16;
const PATH: u64 = 1;
const DIRECTORY: u64 = 2;

pub(super) struct Unit<'b> {
    pub(super) directory: &'b [u8],
}

struct Header {
    version: u16,
    shape: Shape,
    minimum: u64,
    statement: bool,
    line_base: i64,
    line_range: u64,
    opcode_base: u8,
    lengths: Vec<u8>,
    program: usize,
    end: usize,
}

#[derive(Clone, Copy)]
struct State {
    address: u64,
    file: u64,
    line: u64,
    discriminator: u64,
    statement: bool,
}

fn is_absolute(path: &[u8]) -> bool {
    path.first() == Some(&b'/') || path.first() == Some(&b'\\') || path.get(1) == Some(&b':')
}

pub(super) fn joined(directory: &[u8], name: &[u8]) -> String {
    let name_text = String::from_utf8_lossy(name);
    if is_absolute(name) || directory.is_empty() {
        return name_text.into_owned();
    }
    format!(
        "{}/{name_text}",
        String::from_utf8_lossy(directory).trim_end_matches('/')
    )
}

fn header(reader: &mut Reader<'_>) -> Option<Header> {
    let (length, wide) = reader.length()?;
    let end = reader.at.checked_add(length)?.min(reader.bytes.len());
    let version = reader.u16()?;
    if !(2..=5).contains(&version) {
        return None;
    }
    let address_size = if version >= 5 {
        usize::from(reader.u8()?)
    } else {
        8
    };
    if version >= 5 {
        reader.u8()?;
    }
    let header_length = usize::try_from(reader.offset(wide)?).ok()?;
    let program = reader.at.checked_add(header_length)?;
    let minimum = u64::from(reader.u8()?);
    if version >= 4 {
        reader.u8()?;
    }
    let statement = reader.u8()? != 0;
    let line_base = i64::from(i8::from_ne_bytes([reader.u8()?]));
    let line_range = u64::from(reader.u8()?);
    let opcode_base = reader.u8()?;
    let lengths = reader
        .take(usize::from(opcode_base.checked_sub(1)?))?
        .to_vec();
    let shape = Shape {
        wide,
        address_size,
        version,
        unit: 0,
    };
    Some(Header {
        version,
        shape,
        minimum,
        statement,
        line_base,
        line_range,
        opcode_base,
        lengths,
        program,
        end,
    })
}

fn entry_text(found: Value<'_>) -> Option<&[u8]> {
    match found {
        Value::Text(text) => Some(text),
        _ => None,
    }
}

fn formatted_entries<'b>(
    reader: &mut Reader<'b>,
    header: &Header,
    strings: Strings<'b>,
) -> Option<Vec<(&'b [u8], u64)>> {
    let format_count = usize::from(reader.u8()?);
    let mut formats = Vec::with_capacity(format_count);
    for _ in 0..format_count {
        formats.push((reader.uleb()?, reader.uleb()?));
    }
    let count = reader.usize()?.min(MOST_ENTRIES);
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        entries.push(formatted_entry(reader, &formats, header, strings)?);
    }
    Some(entries)
}

fn formatted_entry<'b>(
    reader: &mut Reader<'b>,
    formats: &[(u64, u64)],
    header: &Header,
    strings: Strings<'b>,
) -> Option<(&'b [u8], u64)> {
    let mut entry: (&[u8], u64) = (&[], 0);
    for &(content, form) in formats {
        let found = value(reader, form, header.shape, strings)?;
        match (content, found) {
            (PATH, found) => entry.0 = entry_text(found).unwrap_or_default(),
            (DIRECTORY, Value::Number(index)) => entry.1 = index,
            _ => {}
        }
    }
    Some(entry)
}

fn modern_files<'b>(
    reader: &mut Reader<'b>,
    header: &Header,
    (unit, strings): (&Unit<'_>, Strings<'b>),
    files: &mut Files,
) -> Option<Vec<u32>> {
    let directories = formatted_entries(reader, header, strings)?;
    let names = formatted_entries(reader, header, strings)?;
    let directory_of = |index: u64| -> String {
        let directory = usize::try_from(index)
            .ok()
            .and_then(|at| directories.get(at))
            .map_or(&b""[..], |entry| entry.0);
        joined(unit.directory, directory)
    };
    let mapped = names
        .iter()
        .map(|&(name, directory)| files.add(joined(directory_of(directory).as_bytes(), name)))
        .collect();
    Some(mapped)
}

fn classic_files(reader: &mut Reader<'_>, unit: &Unit<'_>, files: &mut Files) -> Option<Vec<u32>> {
    let mut directories = vec![String::from_utf8_lossy(unit.directory).into_owned()];
    while directories.len() < MOST_ENTRIES {
        let directory = reader.string()?;
        if directory.is_empty() {
            break;
        }
        directories.push(joined(unit.directory, directory));
    }
    let mut mapped = vec![u32::MAX];
    while mapped.len() < MOST_ENTRIES {
        let name = reader.string()?;
        if name.is_empty() {
            break;
        }
        let directory = usize::try_from(reader.uleb()?)
            .ok()
            .and_then(|at| directories.get(at));
        reader.uleb()?;
        reader.uleb()?;
        let base = directory.map_or(&b""[..], |text| text.as_bytes());
        mapped.push(files.add(joined(base, name)));
    }
    Some(mapped)
}

pub(super) fn read_program(
    section: &[u8],
    offset: usize,
    (unit, strings): (&Unit<'_>, Strings<'_>),
    files: &mut Files,
    rows: &mut Vec<Row>,
) -> Option<Vec<u32>> {
    let mut reader = Reader::new(section, offset);
    let header = header(&mut reader)?;
    let mut mapped = if header.version >= 5 {
        modern_files(&mut reader, &header, (unit, strings), files)?
    } else {
        classic_files(&mut reader, unit, files)?
    };
    let mut program = Reader::new(section.get(..header.end)?, header.program);
    run(&mut program, &header, &mut mapped, rows);
    Some(mapped)
}

fn emit(rows: &mut Vec<Row>, state: State, mapped: &[u32], end: bool) {
    let file = usize::try_from(state.file)
        .ok()
        .and_then(|at| mapped.get(at))
        .copied()
        .unwrap_or(u32::MAX);
    let mut flags = if state.statement { STATEMENT } else { 0 };
    if end {
        flags |= END;
    }
    let line = u32::try_from(state.line).unwrap_or(u32::MAX);
    rows.push(Row {
        address: state.address,
        file,
        line,
        discriminator: u32::try_from(state.discriminator).unwrap_or(0),
        flags,
    });
}

fn fresh(header: &Header) -> State {
    State {
        address: 0,
        file: 1,
        line: 1,
        discriminator: 0,
        statement: header.statement,
    }
}

fn run(program: &mut Reader<'_>, header: &Header, mapped: &mut Vec<u32>, rows: &mut Vec<Row>) {
    let mut state = fresh(header);
    while !program.done() {
        let Some(opcode) = program.u8() else {
            return;
        };
        let advanced = if opcode >= header.opcode_base {
            special(opcode, header, &mut state);
            emit(rows, state, mapped, false);
            state.discriminator = 0;
            Some(())
        } else if opcode == 0 {
            extended(program, header, &mut state, (mapped, rows))
        } else {
            standard(program, opcode, header, &mut state, (mapped, rows))
        };
        if advanced.is_none() {
            return;
        }
    }
}

fn special(opcode: u8, header: &Header, state: &mut State) {
    let adjusted = u64::from(opcode - header.opcode_base);
    let range = header.line_range.max(1);
    state.address = state
        .address
        .wrapping_add(adjusted / range * header.minimum);
    let step = header.line_base + i64::try_from(adjusted % range).unwrap_or(0);
    state.line = state.line.wrapping_add_signed(step);
}

fn extended(
    program: &mut Reader<'_>,
    header: &Header,
    state: &mut State,
    (mapped, rows): (&mut Vec<u32>, &mut Vec<Row>),
) -> Option<()> {
    let length = program.usize()?;
    let body = program.take(length)?;
    let mut inner = Reader::new(body, 1);
    match body.first()? {
        1 => {
            emit(rows, *state, mapped, true);
            *state = fresh(header);
        }
        2 => state.address = inner.fixed(length.checked_sub(1)?.min(8))?,
        4 => state.discriminator = inner.uleb()?,
        3 if header.version < 5 => mapped.push(u32::MAX),
        _ => {}
    }
    Some(())
}

fn standard(
    program: &mut Reader<'_>,
    opcode: u8,
    header: &Header,
    state: &mut State,
    (mapped, rows): (&mut Vec<u32>, &mut Vec<Row>),
) -> Option<()> {
    match opcode {
        1 => {
            emit(rows, *state, mapped, false);
            state.discriminator = 0;
        }
        2 => {
            state.address = state
                .address
                .wrapping_add(program.uleb()?.wrapping_mul(header.minimum));
        }
        3 => state.line = state.line.wrapping_add_signed(program.sleb()?),
        4 => state.file = program.uleb()?,
        6 => state.statement = !state.statement,
        8 => {
            let adjusted = u64::from(255 - header.opcode_base);
            state.address = state
                .address
                .wrapping_add(adjusted / header.line_range.max(1) * header.minimum);
        }
        9 => state.address = state.address.wrapping_add(u64::from(program.u16()?)),
        _ => {
            let arguments = header
                .lengths
                .get(usize::from(opcode) - 1)
                .copied()
                .unwrap_or(0);
            for _ in 0..arguments {
                program.uleb()?;
            }
        }
    }
    Some(())
}
