use crate::analysis::emulator::calls::argument;
use crate::analysis::emulator::machine::{Machine, mask};
use crate::loader::Bitness;

const LONGEST_TEXT: u64 = 0x8000;
const LONGEST_OUTPUT: usize = 0x1_0000;

struct Spec {
    left: bool,
    zero: bool,
    plus: bool,
    width: usize,
    precision: Option<usize>,
    size: Size,
    bits: u32,
}

#[derive(Clone, Copy, PartialEq)]
enum Size {
    Normal,
    Long,
    Narrow,
    Wide,
}

struct Cursor {
    next: u64,
}

fn read_units(machine: &Machine<'_>, address: u64, wide: bool) -> Option<Vec<u16>> {
    if address == 0 {
        return Some("(null)".encode_utf16().collect());
    }
    let width = if wide { 2 } else { 1 };
    let mut found = Vec::new();
    for index in 0..LONGEST_TEXT {
        let unit = machine
            .memory
            .read(address.wrapping_add(index * width), usize::from(wide) + 1)?;
        if unit == 0 {
            return Some(found);
        }
        found.push(u16::try_from(unit).ok()?);
    }
    None
}

fn next_argument(machine: &Machine<'_>, cursor: &mut Cursor) -> Option<u64> {
    let value = argument(machine, cursor.next)?;
    cursor.next += 1;
    Some(value)
}

fn take(machine: &Machine<'_>, cursor: &mut Cursor, long: bool) -> Option<u64> {
    let low = next_argument(machine, cursor)?;
    if !long {
        return Some(low & mask(32));
    }
    if machine.mode == Bitness::Bits64 {
        return Some(low);
    }
    let high = next_argument(machine, cursor)?;
    Some(low & mask(32) | high << 32)
}

fn number(digits: &[u16], at: &mut usize) -> usize {
    let mut value = 0usize;
    while let Some(&unit) = digits.get(*at) {
        let Some(digit) = char::from_u32(u32::from(unit)).and_then(|c| c.to_digit(10)) else {
            break;
        };
        value = value
            .saturating_mul(10)
            .saturating_add(usize::try_from(digit).unwrap_or(0));
        *at += 1;
    }
    value
}

fn spec(
    machine: &Machine<'_>,
    format: &[u16],
    at: &mut usize,
    cursor: &mut Cursor,
) -> Option<Spec> {
    let mut spec = Spec {
        left: false,
        zero: false,
        plus: false,
        width: 0,
        precision: None,
        size: Size::Normal,
        bits: 32,
    };
    while let Some(&unit) = format.get(*at) {
        match unit {
            0x2d => spec.left = true,
            0x30 => spec.zero = true,
            0x2b => spec.plus = true,
            0x20 | 0x23 => {}
            _ => break,
        }
        *at += 1;
    }
    if format.get(*at) == Some(&0x2a) {
        *at += 1;
        spec.width = usize::try_from(take(machine, cursor, false)?).ok()?;
    } else {
        spec.width = number(format, at);
    }
    if format.get(*at) == Some(&0x2e) {
        *at += 1;
        let star = format.get(*at) == Some(&0x2a);
        *at += usize::from(star);
        let value = if star {
            usize::try_from(take(machine, cursor, false)?).ok()?
        } else {
            number(format, at)
        };
        spec.precision = Some(value);
    }
    if spec.width.max(spec.precision.unwrap_or(0)) > LONGEST_OUTPUT {
        return None;
    }
    sizes(machine, &mut spec, format, at);
    Some(spec)
}

fn sizes(machine: &Machine<'_>, spec: &mut Spec, format: &[u16], at: &mut usize) {
    let word = if machine.mode == Bitness::Bits64 {
        64
    } else {
        32
    };
    let long = if machine.system_v { word } else { 32 };
    loop {
        let next = format.get(*at + 1).copied();
        let (size, bits, skip) = match format.get(*at) {
            Some(0x6c) if next == Some(0x6c) => (Size::Long, 64, 1),
            Some(0x6c) => (Size::Wide, long, 0),
            Some(0x77) => (Size::Wide, spec.bits, 0),
            Some(0x68) if next == Some(0x68) => (Size::Narrow, 8, 1),
            Some(0x68) => (Size::Narrow, 16, 0),
            Some(0x49) if format.get(*at + 1..*at + 3) == Some(&[0x36, 0x34]) => {
                (Size::Long, 64, 2)
            }
            Some(0x49) if format.get(*at + 1..*at + 3) == Some(&[0x33, 0x32]) => (spec.size, 32, 2),
            Some(0x6a) => (spec.size, 64, 0),
            Some(0x49 | 0x7a | 0x74) => (spec.size, word, 0),
            _ => return,
        };
        (spec.size, spec.bits) = (size, bits);
        *at += 1 + skip;
    }
}

fn pad(text: Vec<u16>, spec: &Spec, numeric: bool) -> Vec<u16> {
    let missing = spec.width.saturating_sub(text.len());
    if missing == 0 {
        return text;
    }
    if spec.left {
        let mut padded = text;
        padded.extend(std::iter::repeat_n(0x20, missing));
        return padded;
    }
    let fill = if spec.zero && numeric { 0x30 } else { 0x20 };
    let negative = numeric && fill == 0x30 && text.first() == Some(&0x2d);
    let mut padded = Vec::with_capacity(spec.width);
    if negative {
        padded.push(0x2d);
    }
    padded.extend(std::iter::repeat_n(fill, missing));
    padded.extend(text.into_iter().skip(usize::from(negative)));
    padded
}

fn integer(value: u64, conversion: u16, spec: &Spec) -> String {
    let bits = spec.bits;
    let value = value & mask(bits);
    let signed = i64::from_ne_bytes((value << (64 - bits)).to_ne_bytes()) >> (64 - bits);
    let digits = match conversion {
        0x64 | 0x69 => signed.unsigned_abs().to_string(),
        0x75 => value.to_string(),
        0x78 => format!("{value:x}"),
        0x58 => format!("{value:X}"),
        _ => format!("{value:o}"),
    };
    let digits = match spec.precision {
        Some(precision) if digits.len() < precision => format!("{digits:0>precision$}"),
        _ => digits,
    };
    let negative = matches!(conversion, 0x64 | 0x69) && signed < 0;
    match (negative, spec.plus && matches!(conversion, 0x64 | 0x69)) {
        (true, _) => format!("-{digits}"),
        (false, true) => format!("+{digits}"),
        _ => digits,
    }
}

fn convert(
    machine: &Machine<'_>,
    conversion: u16,
    spec: &Spec,
    (cursor, wide): (&mut Cursor, bool),
) -> Option<Vec<u16>> {
    let text: Vec<u16> = match conversion {
        0x25 => vec![0x25],
        0x63 | 0x43 => vec![u16::try_from(take(machine, cursor, false)? & 0xffff).ok()?],
        0x73 | 0x53 => {
            let swapped = conversion == 0x53;
            let as_wide = match spec.size {
                Size::Wide => true,
                Size::Narrow => false,
                Size::Normal | Size::Long => wide != swapped,
            };
            let mut found = read_units(machine, take(machine, cursor, false)?, as_wide)?;
            if let Some(precision) = spec.precision {
                found.truncate(precision);
            }
            found
        }
        0x70 => {
            let value = take(machine, cursor, machine.mode == Bitness::Bits64)?;
            let digits = machine.word() * 2;
            format!("{value:0digits$X}").encode_utf16().collect()
        }
        0x64 | 0x69 | 0x75 | 0x78 | 0x58 | 0x6f => {
            integer(take(machine, cursor, spec.bits == 64)?, conversion, spec)
                .encode_utf16()
                .collect()
        }
        _ => return None,
    };
    let numeric = !matches!(conversion, 0x73 | 0x53 | 0x63 | 0x43 | 0x25);
    Some(pad(text, spec, numeric))
}

fn expand(machine: &Machine<'_>, format: &[u16], first: u64, wide: bool) -> Option<Vec<u16>> {
    expand_with(machine, format, Cursor { next: first }, wide)
}

fn expand_with(
    machine: &Machine<'_>,
    format: &[u16],
    mut cursor: Cursor,
    wide: bool,
) -> Option<Vec<u16>> {
    let mut output = Vec::new();
    let mut at = 0;
    while let Some(&unit) = format.get(at) {
        at += 1;
        if unit != 0x25 {
            output.push(unit);
            continue;
        }
        let spec = spec(machine, format, &mut at, &mut cursor)?;
        let conversion = *format.get(at)?;
        at += 1;
        output.extend(convert(machine, conversion, &spec, (&mut cursor, wide))?);
        if output.len() > LONGEST_OUTPUT {
            return None;
        }
    }
    Some(output)
}

fn write_units(machine: &mut Machine<'_>, address: u64, text: &[u16], wide: bool) -> Option<()> {
    let ip = machine.ip;
    let width = if wide { 2 } else { 1 };
    for (index, &unit) in (0u64..).zip(text.iter().chain([&0])) {
        let value = if wide {
            u64::from(unit)
        } else {
            u64::from(unit & 0xff)
        };
        machine.memory.write(
            address.wrapping_add(index * width),
            usize::from(wide) + 1,
            value,
            ip,
        )?;
    }
    Some(())
}

pub(super) fn print(machine: &mut Machine<'_>, name: &str, wide: bool) -> Option<u64> {
    let wide = wide || name.starts_with("sw") || name.starts_with("_snw");
    let (format_at, first, limit) = match name {
        "wsprintf" | "sprintf" | "swprintf" => (1, 2, None),
        "snprintf" | "_snprintf" | "_snwprintf" | "wnsprintf" => {
            (2, 3, Some(argument(machine, 1)?))
        }
        _ => return None,
    };
    let buffer = argument(machine, 0)?;
    let format = read_units(machine, argument(machine, format_at)?, wide)?;
    let mut text = expand(machine, &format, first, wide)?;
    let length = u64::try_from(text.len()).ok()?;
    if let Some(limit) = limit {
        text.truncate(usize::try_from(limit.saturating_sub(1)).ok()?);
    }
    write_units(machine, buffer, &text, wide)?;
    Some(length)
}
