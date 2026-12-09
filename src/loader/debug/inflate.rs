const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
// RFC 1951 3.2.7: the order code length code lengths arrive in
const LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct Bits<'b> {
    data: &'b [u8],
    at: usize,
    buffer: u64,
    count: u32,
}

impl Bits<'_> {
    fn take(&mut self, need: u32) -> Option<u32> {
        while self.count < need {
            let byte = *self.data.get(self.at)?;
            self.at += 1;
            self.buffer |= u64::from(byte) << self.count;
            self.count += 8;
        }
        let value = u32::try_from(self.buffer & ((1u64 << need) - 1)).ok()?;
        self.buffer >>= need;
        self.count -= need;
        Some(value)
    }

    fn align(&mut self) {
        let spare = self.count % 8;
        self.buffer >>= spare;
        self.count -= spare;
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

fn huffman(lengths: &[u8]) -> Option<Huffman> {
    let mut counts = [0u16; 16];
    for &length in lengths {
        *counts.get_mut(usize::from(length))? += 1;
    }
    let mut offsets = [0u16; 16];
    for length in 1..15 {
        offsets[length + 1] = offsets[length] + counts[length];
    }
    let mut symbols = vec![0u16; lengths.len()];
    for (symbol, &length) in (0u16..).zip(lengths) {
        if length != 0 {
            let slot = offsets.get_mut(usize::from(length))?;
            *symbols.get_mut(usize::from(*slot))? = symbol;
            *slot += 1;
        }
    }
    counts[0] = 0;
    Some(Huffman { counts, symbols })
}

fn decode(bits: &mut Bits<'_>, table: &Huffman) -> Option<u16> {
    let (mut code, mut first, mut index) = (0i64, 0i64, 0i64);
    for length in 1..16 {
        code |= i64::from(bits.take(1)?);
        let count = i64::from(table.counts[length]);
        if code - count < first {
            let at = usize::try_from(index + code - first).ok()?;
            return table.symbols.get(at).copied();
        }
        index += count;
        first = (first + count) << 1;
        code <<= 1;
    }
    None
}

fn stored(bits: &mut Bits<'_>, out: &mut Vec<u8>, limit: usize) -> Option<()> {
    bits.align();
    let length = usize::try_from(bits.take(16)?).ok()?;
    let check = usize::try_from(bits.take(16)?).ok()?;
    if length != !check & 0xffff || out.len() + length > limit {
        return None;
    }
    for _ in 0..length {
        out.push(u8::try_from(bits.take(8)?).ok()?);
    }
    Some(())
}

fn copy_back(out: &mut Vec<u8>, distance: usize, length: usize, limit: usize) -> Option<()> {
    if distance == 0 || distance > out.len() || out.len() + length > limit {
        return None;
    }
    for _ in 0..length {
        let byte = *out.get(out.len() - distance)?;
        out.push(byte);
    }
    Some(())
}

fn codes(
    bits: &mut Bits<'_>,
    out: &mut Vec<u8>,
    tables: (&Huffman, &Huffman),
    limit: usize,
) -> Option<()> {
    loop {
        let symbol = usize::from(decode(bits, tables.0)?);
        if symbol < 256 && out.len() >= limit {
            return None;
        }
        if symbol < 256 {
            out.push(u8::try_from(symbol).ok()?);
            continue;
        }
        if symbol == 256 {
            return Some(());
        }
        let at = symbol - 257;
        let length = usize::from(*LENGTH_BASE.get(at)?)
            + usize::try_from(bits.take(u32::from(*LENGTH_EXTRA.get(at)?))?).ok()?;
        let code = usize::from(decode(bits, tables.1)?);
        let distance = usize::from(*DISTANCE_BASE.get(code)?)
            + usize::try_from(bits.take(u32::from(*DISTANCE_EXTRA.get(code)?))?).ok()?;
        copy_back(out, distance, length, limit)?;
    }
}

fn fixed_tables() -> Option<(Huffman, Huffman)> {
    let mut lengths = [0u8; 288];
    for (index, length) in lengths.iter_mut().enumerate() {
        *length = match index {
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    Some((huffman(&lengths)?, huffman(&[5u8; 30])?))
}

fn code_lengths(bits: &mut Bits<'_>, table: &Huffman, total: usize) -> Option<Vec<u8>> {
    let mut lengths: Vec<u8> = Vec::with_capacity(total);
    while lengths.len() < total {
        let symbol = decode(bits, table)?;
        let (value, repeat) = match symbol {
            0..=15 => (u8::try_from(symbol).ok()?, 1),
            16 => (*lengths.last()?, 3 + bits.take(2)?),
            17 => (0, 3 + bits.take(3)?),
            _ => (0, 11 + bits.take(7)?),
        };
        for _ in 0..repeat {
            lengths.push(value);
        }
    }
    (lengths.len() == total).then_some(lengths)
}

fn dynamic_tables(bits: &mut Bits<'_>) -> Option<(Huffman, Huffman)> {
    let literals = usize::try_from(bits.take(5)?).ok()? + 257;
    let distances = usize::try_from(bits.take(5)?).ok()? + 1;
    let given = usize::try_from(bits.take(4)?).ok()? + 4;
    let mut order = [0u8; 19];
    for &slot in LENGTH_ORDER.get(..given)? {
        order[slot] = u8::try_from(bits.take(3)?).ok()?;
    }
    let lengths = code_lengths(bits, &huffman(&order)?, literals + distances)?;
    let (literal, distance) = lengths.split_at(literals);
    Some((huffman(literal)?, huffman(distance)?))
}

pub(super) fn inflate(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut bits = Bits {
        data,
        at: 0,
        buffer: 0,
        count: 0,
    };
    let mut out = Vec::new();
    loop {
        let last = bits.take(1)? == 1;
        match bits.take(2)? {
            0 => stored(&mut bits, &mut out, limit)?,
            1 => {
                let (literal, distance) = fixed_tables()?;
                codes(&mut bits, &mut out, (&literal, &distance), limit)?;
            }
            2 => {
                let (literal, distance) = dynamic_tables(&mut bits)?;
                codes(&mut bits, &mut out, (&literal, &distance), limit)?;
            }
            _ => return None,
        }
        if last {
            return Some(out);
        }
    }
}

pub(super) fn zlib(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let header = data.get(..2)?;
    let method_deflate = header[0] & 0x0f == 8;
    let checked = (u16::from(header[0]) << 8 | u16::from(header[1])) % 31 == 0;
    (method_deflate && checked).then(|| inflate(data.get(2..)?, limit))?
}
