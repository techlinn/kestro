const LONGEST_SHOWN: usize = 24;

struct Cursor<'b> {
    bytes: &'b [u8],
    at: usize,
}

impl Cursor<'_> {
    fn take(&mut self, len: usize) -> Option<u64> {
        let bytes = self.bytes.get(self.at..self.at.checked_add(len)?)?;
        self.at += len;
        Some(
            bytes
                .iter()
                .rev()
                .fold(0, |value, &byte| value << 8 | u64::from(byte)),
        )
    }

    fn leb(&mut self, signed: bool) -> Option<i128> {
        let mut value = 0i128;
        for shift in (0..70).step_by(7) {
            let byte = i128::from(*self.bytes.get(self.at)?);
            self.at += 1;
            value |= (byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                return Some(sign_extended(value, shift + 7, signed && byte & 0x40 != 0));
            }
        }
        None
    }
}

fn sign_extended(value: i128, bits: i32, negative: bool) -> i128 {
    if negative { value - (1 << bits) } else { value }
}

pub(super) fn describe(bytes: &[u8], pointer: usize) -> String {
    let mut cursor = Cursor { bytes, at: 0 };
    let mut ops = Vec::new();
    while cursor.at < bytes.len() && ops.len() < LONGEST_SHOWN {
        let op = bytes[cursor.at];
        cursor.at += 1;
        let Some(text) = operation(op, &mut cursor, pointer) else {
            ops.push(format!("op {op:#04x}"));
            break;
        };
        ops.push(text);
    }
    if cursor.at < bytes.len() {
        ops.push("...".to_string());
    }
    ops.join("; ")
}

fn operation(op: u8, cursor: &mut Cursor<'_>, pointer: usize) -> Option<String> {
    if let Some(name) = plain_name(op) {
        return Some(name.to_string());
    }
    let text = match op {
        0x30..=0x4F => format!("lit{}", op - 0x30),
        0x50..=0x6F => format!("reg{}", op - 0x50),
        0x70..=0x8F => format!("breg{} {}", op - 0x70, cursor.leb(true)?),
        0x03 => format!("addr {:#x}", cursor.take(pointer)?),
        0x08 | 0x09 | 0x15 | 0x94 => format!("{} {}", sized_name(op), cursor.take(1)?),
        0x0A | 0x0B => format!("{} {}", sized_name(op), cursor.take(2)?),
        0x0C | 0x0D => format!("{} {}", sized_name(op), cursor.take(4)?),
        0x0E | 0x0F => format!("{} {}", sized_name(op), cursor.take(8)?),
        0x28 | 0x2F => {
            let offset = u16::try_from(cursor.take(2)?).ok()?.cast_signed();
            format!("{} {offset}", sized_name(op))
        }
        0x10 | 0x23 | 0x90 => format!("{} {}", sized_name(op), cursor.leb(false)?),
        0x11 | 0x91 => format!("{} {}", sized_name(op), cursor.leb(true)?),
        0x92 => format!("bregx {} {}", cursor.leb(false)?, cursor.leb(true)?),
        _ => return None,
    };
    Some(text)
}

fn sized_name(op: u8) -> &'static str {
    match op {
        0x08 => "const1u",
        0x09 => "const1s",
        0x0A => "const2u",
        0x0B => "const2s",
        0x0C => "const4u",
        0x0D => "const4s",
        0x0E => "const8u",
        0x0F => "const8s",
        0x10 => "constu",
        0x11 => "consts",
        0x15 => "pick",
        0x23 => "plus_uconst",
        0x28 => "bra",
        0x2F => "skip",
        0x90 => "regx",
        0x91 => "fbreg",
        _ => "deref_size",
    }
}

fn plain_name(op: u8) -> Option<&'static str> {
    const NAMES: [&str; 29] = [
        "deref", "", "", "", "", "", "", "", "", "", "", "", "dup", "drop", "over", "", "swap",
        "rot", "xderef", "abs", "and", "div", "minus", "mod", "mul", "neg", "not", "or", "plus",
    ];
    const COMPARES: [&str; 6] = ["eq", "ge", "gt", "le", "lt", "ne"];
    let name = match op {
        0x06..=0x22 => NAMES[usize::from(op - 0x06)],
        0x24 => "shl",
        0x25 => "shr",
        0x26 => "shra",
        0x27 => "xor",
        0x29..=0x2E => COMPARES[usize::from(op - 0x29)],
        0x96 => "nop",
        0x9C => "call_frame_cfa",
        _ => "",
    };
    (!name.is_empty()).then_some(name)
}
