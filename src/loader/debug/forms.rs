use crate::loader::debug::reader::{Reader, text_at};

pub(super) const ADDRESS: u64 = 0x01;
const BLOCK2: u64 = 0x03;
const BLOCK4: u64 = 0x04;
const DATA2: u64 = 0x05;
const DATA4: u64 = 0x06;
const DATA8: u64 = 0x07;
const STRING: u64 = 0x08;
const BLOCK: u64 = 0x09;
const BLOCK1: u64 = 0x0a;
const DATA1: u64 = 0x0b;
const FLAG: u64 = 0x0c;
const SDATA: u64 = 0x0d;
const STRP: u64 = 0x0e;
const UDATA: u64 = 0x0f;
const REF_ADDR: u64 = 0x10;
const REF1: u64 = 0x11;
const REF2: u64 = 0x12;
const REF4: u64 = 0x13;
const REF8: u64 = 0x14;
const REF_UDATA: u64 = 0x15;
const INDIRECT: u64 = 0x16;
const SEC_OFFSET: u64 = 0x17;
const EXPRLOC: u64 = 0x18;
const FLAG_PRESENT: u64 = 0x19;
const STRX: u64 = 0x1a;
const REF_SUP4: u64 = 0x1c;
const STRP_SUP: u64 = 0x1d;
const DATA16: u64 = 0x1e;
const LINE_STRP: u64 = 0x1f;
const REF_SIG8: u64 = 0x20;
pub(super) const IMPLICIT_CONST: u64 = 0x21;
const LOCLISTX: u64 = 0x22;
pub(super) const RNGLISTX: u64 = 0x23;
const REF_SUP8: u64 = 0x24;
const STRX1: u64 = 0x25;
const STRX2: u64 = 0x26;
const STRX3: u64 = 0x27;
const STRX4: u64 = 0x28;
const ADDRX: u64 = 0x1b;
const ADDRX1: u64 = 0x29;
const ADDRX2: u64 = 0x2a;
const ADDRX3: u64 = 0x2b;
const ADDRX4: u64 = 0x2c;
const GNU_STR_INDEX: u64 = 0x1f02;
const GNU_STRP_ALT: u64 = 0x1f21;
const GNU_REF_ALT: u64 = 0x1f20;

#[derive(Clone, Copy)]
pub(super) enum Value<'b> {
    Number(u64),
    Text(&'b [u8]),
    Reference(u64),
    Address(u64),
    AddressIndex(u64),
    TextIndex(u64),
    Ignored,
}

#[derive(Clone, Copy)]
pub(super) struct Strings<'s> {
    pub(super) plain: &'s [u8],
    pub(super) of_lines: &'s [u8],
    pub(super) offsets: &'s [u8],
}

#[derive(Clone, Copy)]
pub(super) struct Shape {
    pub(super) wide: bool,
    pub(super) address_size: usize,
    pub(super) version: u16,
    pub(super) unit: u64,
}

fn sized(form: u64) -> Option<usize> {
    Some(match form {
        DATA1 | REF1 | FLAG | STRX1 | ADDRX1 => 1,
        DATA2 | REF2 | STRX2 | ADDRX2 => 2,
        STRX3 | ADDRX3 => 3,
        DATA4 | REF4 | REF_SUP4 | STRX4 | ADDRX4 => 4,
        DATA8 | REF8 | REF_SIG8 | REF_SUP8 => 8,
        DATA16 => 16,
        _ => return None,
    })
}

fn block_length(reader: &mut Reader<'_>, form: u64) -> Option<usize> {
    match form {
        BLOCK1 => reader.u8().map(usize::from),
        BLOCK2 => reader.u16().map(usize::from),
        BLOCK4 => usize::try_from(reader.u32()?).ok(),
        _ => reader.usize(),
    }
}

fn fixed_value<'b>(reader: &mut Reader<'b>, form: u64, shape: Shape) -> Option<Value<'b>> {
    let len = sized(form)?;
    if len > 8 {
        reader.take(len)?;
        return Some(Value::Ignored);
    }
    let raw = reader.fixed(len)?;
    Some(match form {
        REF1 | REF2 | REF4 | REF8 => Value::Reference(shape.unit + raw),
        STRX1 | STRX2 | STRX3 | STRX4 => Value::TextIndex(raw),
        ADDRX1 | ADDRX2 | ADDRX3 | ADDRX4 => Value::AddressIndex(raw),
        REF_SIG8 | REF_SUP4 | REF_SUP8 => Value::Ignored,
        _ => Value::Number(raw),
    })
}

pub(super) fn value<'b>(
    reader: &mut Reader<'b>,
    form: u64,
    shape: Shape,
    strings: Strings<'b>,
) -> Option<Value<'b>> {
    let form = if form == INDIRECT {
        reader.uleb()?
    } else {
        form
    };
    if form == INDIRECT {
        return None;
    }
    direct(reader, form, shape, strings)
}

fn direct<'b>(
    reader: &mut Reader<'b>,
    form: u64,
    shape: Shape,
    strings: Strings<'b>,
) -> Option<Value<'b>> {
    let wide = shape.wide;
    Some(match form {
        ADDRESS => Value::Address(reader.fixed(shape.address_size)?),
        STRING => Value::Text(reader.string()?),
        STRP => Value::Text(text_at(strings.plain, reader.offset(wide)?)?),
        LINE_STRP => Value::Text(text_at(strings.of_lines, reader.offset(wide)?)?),
        STRP_SUP | GNU_STRP_ALT | GNU_REF_ALT => {
            reader.offset(wide)?;
            Value::Ignored
        }
        UDATA | LOCLISTX | RNGLISTX => Value::Number(reader.uleb()?),
        SDATA => Value::Number(u64::from_ne_bytes(reader.sleb()?.to_ne_bytes())),
        REF_UDATA => Value::Reference(shape.unit + reader.uleb()?),
        REF_ADDR if shape.version <= 2 => Value::Reference(reader.fixed(shape.address_size)?),
        REF_ADDR => Value::Reference(reader.offset(wide)?),
        SEC_OFFSET => Value::Number(reader.offset(wide)?),
        FLAG_PRESENT => Value::Number(1),
        EXPRLOC | BLOCK | BLOCK1 | BLOCK2 | BLOCK4 => {
            let len = block_length(reader, form)?;
            Value::Text(reader.take(len)?)
        }
        STRX | GNU_STR_INDEX => Value::TextIndex(reader.uleb()?),
        ADDRX => Value::AddressIndex(reader.uleb()?),
        _ => fixed_value(reader, form, shape)?,
    })
}

pub(super) fn indexed_text(
    strings: Strings<'_>,
    base: u64,
    index: u64,
    wide: bool,
) -> Option<&[u8]> {
    let size = if wide { 8 } else { 4 };
    let at = base.checked_add(index.checked_mul(size)?)?;
    let mut reader = Reader::new(strings.offsets, usize::try_from(at).ok()?);
    let offset = reader.offset(wide)?;
    text_at(strings.plain, offset)
}
