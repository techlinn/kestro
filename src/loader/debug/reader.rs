#[derive(Clone)]
pub(super) struct Reader<'b> {
    pub(super) bytes: &'b [u8],
    pub(super) at: usize,
}

impl<'b> Reader<'b> {
    pub(super) fn new(bytes: &'b [u8], at: usize) -> Self {
        Reader { bytes, at }
    }

    pub(super) fn done(&self) -> bool {
        self.at >= self.bytes.len()
    }

    pub(super) fn take(&mut self, len: usize) -> Option<&'b [u8]> {
        let end = self.at.checked_add(len)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    pub(super) fn fixed(&mut self, len: usize) -> Option<u64> {
        let taken = self.take(len)?;
        let mut value = [0u8; 8];
        value.get_mut(..len)?.copy_from_slice(taken);
        Some(u64::from_le_bytes(value))
    }

    pub(super) fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    pub(super) fn u16(&mut self) -> Option<u16> {
        u16::try_from(self.fixed(2)?).ok()
    }

    pub(super) fn u32(&mut self) -> Option<u32> {
        u32::try_from(self.fixed(4)?).ok()
    }

    pub(super) fn u64(&mut self) -> Option<u64> {
        self.fixed(8)
    }

    pub(super) fn uleb(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            let byte = self.u8()?;
            if shift < 64 {
                value |= u64::from(byte & 0x7f) << shift;
            }
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }

    pub(super) fn sleb(&mut self) -> Option<i64> {
        let mut value = 0i64;
        for shift in (0..70).step_by(7) {
            let byte = self.u8()?;
            if shift < 64 {
                value |= i64::from(byte & 0x7f) << shift;
            }
            if byte & 0x80 == 0 {
                return Some(value | sign_extension(shift, byte));
            }
        }
        None
    }

    pub(super) fn string(&mut self) -> Option<&'b [u8]> {
        let rest = self.bytes.get(self.at..)?;
        let end = rest.iter().position(|&byte| byte == 0)?;
        self.at = self.at.checked_add(end + 1)?;
        rest.get(..end)
    }

    pub(super) fn length(&mut self) -> Option<(usize, bool)> {
        let first = self.u32()?;
        if first == u32::MAX {
            return Some((usize::try_from(self.u64()?).ok()?, true));
        }
        Some((usize::try_from(first).ok()?, false))
    }

    pub(super) fn offset(&mut self, wide: bool) -> Option<u64> {
        if wide {
            self.u64()
        } else {
            self.u32().map(u64::from)
        }
    }

    pub(super) fn usize(&mut self) -> Option<usize> {
        usize::try_from(self.uleb()?).ok()
    }
}

fn sign_extension(shift: i32, last: u8) -> i64 {
    if shift < 57 && last & 0x40 != 0 {
        -1i64 << (shift + 7)
    } else {
        0
    }
}

pub(super) fn text_at(section: &[u8], offset: u64) -> Option<&[u8]> {
    let mut reader = Reader::new(section, usize::try_from(offset).ok()?);
    reader.string()
}
