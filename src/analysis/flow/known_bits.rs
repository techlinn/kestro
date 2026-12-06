use crate::analysis::flow::machine_state::{Value, low_mask};
use crate::analysis::flow::value_sets::members;

#[derive(Clone, Copy)]
pub(super) struct Bits {
    pub(super) known: u64,
    pub(super) ones: u64,
}

// at most three unknown bits in one run give at most 8 members
fn few_unknown(unknown: u64, ones: u64, width: u32) -> Option<Value> {
    let low = unknown.trailing_zeros();
    let run = unknown.count_ones();
    if run > 3 || unknown >> low != low_mask(run) {
        return None;
    }
    Some(Value::Set {
        first: ones,
        step: 1 << low,
        count: u8::try_from(1u32 << run).ok()?,
        width: u8::try_from(width).ok()?,
    })
}

impl Bits {
    pub(super) fn of(value: Value, width: u32) -> Bits {
        let mask = low_mask(width);
        match value {
            Value::Const(constant) => Bits {
                known: mask,
                ones: constant & mask,
            },
            Value::Known { known, ones } => Bits {
                known: known & mask,
                ones: ones & known & mask,
            },
            Value::Set { .. } => Bits::common(value, mask),
            _ => Bits { known: 0, ones: 0 },
        }
    }

    fn common(value: Value, mask: u64) -> Bits {
        let Some(mut set) = members(value) else {
            return Bits { known: 0, ones: 0 };
        };
        let width = low_mask(set.width);
        let list = set.values();
        let first = list.first().copied().unwrap_or(0);
        let differ = list
            .iter()
            .fold(0, |differ, member| differ | (member ^ first));
        let known = mask & width & !differ;
        Bits {
            known,
            ones: first & known,
        }
    }

    pub(super) fn value(self, width: u32) -> Value {
        let mask = low_mask(width);
        let known = self.known & mask;
        let ones = self.ones & known;
        if known == mask {
            Value::Const(ones)
        } else if known == 0 {
            Value::Unknown
        } else {
            few_unknown(mask & !known, ones, width).unwrap_or(Value::Known { known, ones })
        }
    }

    pub(super) fn and(self, other: Bits) -> Bits {
        let zeros = (self.known & !self.ones) | (other.known & !other.ones);
        Bits {
            known: (self.known & other.known) | zeros,
            ones: self.ones & other.ones,
        }
    }

    pub(super) fn or(self, other: Bits) -> Bits {
        Bits {
            known: (self.known & other.known) | self.ones | other.ones,
            ones: self.ones | other.ones,
        }
    }

    pub(super) fn xor(self, other: Bits) -> Bits {
        let known = self.known & other.known;
        Bits {
            known,
            ones: (self.ones ^ other.ones) & known,
        }
    }

    pub(super) fn shift_left(self, count: u32) -> Bits {
        Bits {
            known: self.known.checked_shl(count).unwrap_or(0) | low_mask(count),
            ones: self.ones.checked_shl(count).unwrap_or(0),
        }
    }

    pub(super) fn shift_right(self, count: u32, width: u32) -> Bits {
        let vacated = low_mask(width) & !low_mask(width.saturating_sub(count));
        Bits {
            known: self.known.checked_shr(count).unwrap_or(0) | vacated,
            ones: self.ones.checked_shr(count).unwrap_or(0),
        }
    }

    pub(super) fn add(self, other: Bits) -> Bits {
        let low = (self.known & other.known).trailing_ones();
        let known = low_mask(low);
        Bits {
            known,
            ones: self.ones.wrapping_add(other.ones) & known,
        }
    }

    pub(super) fn multiply(self, other: Bits) -> Bits {
        let low = (self.known & other.known).trailing_ones();
        let zeros =
            (self.known & !self.ones).trailing_ones() + (other.known & !other.ones).trailing_ones();
        let known = low_mask(low) | low_mask(zeros.min(64));
        Bits {
            known,
            ones: self.ones.wrapping_mul(other.ones) & known,
        }
    }
}
