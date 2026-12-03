use iced_x86::{ConditionCode, Register};

use crate::loader::Bitness;

const SLOT_COUNT: usize = 16;
const ENTRY_SLOT: usize = 12;
const LOAD_LOG: usize = 4;

const CARRY: u8 = 1;
const PARITY: u8 = 2;
const ZERO: u8 = 4;
const SIGN: u8 = 8;
const OVERFLOW: u8 = 16;
const ALL_FLAGS: u8 = CARRY | PARITY | ZERO | SIGN | OVERFLOW;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Value {
    Unknown,
    Const(u64),
    ReturnAddress(i64),
    StackAddress(i64),
    NegatedStackAddress(i64),
}

#[derive(Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field per x86 status flag"
)]
pub(super) struct Flags {
    pub(super) carry: bool,
    pub(super) zero: bool,
    pub(super) sign: bool,
    pub(super) overflow: bool,
    pub(super) parity: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Cell {
    pub(super) base: Register,
    pub(super) index: Register,
    pub(super) scale: u32,
    pub(super) displacement: u64,
    pub(super) segment: Register,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Index {
    Register(usize),
    Cell(Cell),
}

#[derive(Clone, Copy)]
pub(super) struct IndexBound {
    pub(super) index: Index,
    pub(super) largest: u64,
    pub(super) trail_len: usize,
}

#[derive(Clone)]
pub(super) struct MachineState {
    pub(super) mode: Bitness,
    registers: [Value; 16],
    slots: [Value; SLOT_COUNT],
    depth: Option<i64>,
    flags_known: u8,
    flags_set: u8,
    refuted: Option<ConditionCode>,
    pub(super) compared: Option<(Index, u64)>,
    pub(super) bound: Option<IndexBound>,
    pub(super) began_at_function_entry: bool,
    return_consumed: bool,
    loaded: [(u64, u8); LOAD_LOG],
    loaded_count: usize,
}

impl MachineState {
    pub(super) fn at_entry(mode: Bitness) -> Self {
        let mut state = Self::at_join(mode);
        state.slots[ENTRY_SLOT] = Value::ReturnAddress(0);
        state
    }

    pub(super) fn at_join(mode: Bitness) -> Self {
        MachineState {
            mode,
            registers: [Value::Unknown; 16],
            slots: [Value::Unknown; SLOT_COUNT],
            depth: Some(0),
            flags_known: 0,
            flags_set: 0,
            refuted: None,
            compared: None,
            bound: None,
            began_at_function_entry: false,
            return_consumed: false,
            loaded: [(0, 0); LOAD_LOG],
            loaded_count: 0,
        }
    }

    pub(super) fn log_load(&mut self, address: u64, len: usize) {
        if self.loaded_count < LOAD_LOG {
            self.loaded[self.loaded_count] = (address, u8::try_from(len).unwrap_or(u8::MAX));
            self.loaded_count += 1;
        }
    }

    pub(super) fn logged_loads(&self) -> &[(u64, u8)] {
        &self.loaded[..self.loaded_count]
    }

    pub(super) fn clear_load_log(&mut self) {
        self.loaded_count = 0;
    }

    pub(super) fn word(&self) -> i64 {
        match self.mode {
            Bitness::Bits32 => 4,
            Bitness::Bits64 => 8,
        }
    }

    pub(super) fn full_register(&self, index: usize) -> Value {
        self.registers[index]
    }

    pub(super) fn set_full_register(&mut self, index: usize, value: Value) {
        self.registers[index] = value;
    }

    pub(super) fn register(&self, register: Register) -> Value {
        let Some(part) = RegisterPart::of(register) else {
            return Value::Unknown;
        };
        let full = self.registers[part.index];
        match (full, part.bytes) {
            (_, 8) => full,
            (Value::Const(bits), bytes) => Value::Const((bits >> part.shift) & byte_mask(bytes)),
            (_, 4) if self.mode == Bitness::Bits32 => full,
            _ => Value::Unknown,
        }
    }

    pub(super) fn set_register(&mut self, register: Register, value: Value) {
        let Some(part) = RegisterPart::of(register) else {
            return;
        };
        let stored = match (part.bytes, value, self.registers[part.index]) {
            (8, _, _) => value,
            (4, Value::Const(bits), _) => Value::Const(bits & 0xFFFF_FFFF),
            (4, _, _) if self.mode == Bitness::Bits32 => value,
            (bytes @ (1 | 2), Value::Const(bits), Value::Const(old)) => {
                let mask = byte_mask(bytes) << part.shift;
                Value::Const((old & !mask) | ((bits << part.shift) & mask))
            }
            _ => Value::Unknown,
        };
        self.set_full_register(part.index, stored);
    }

    pub(super) fn stack_pointer(&self) -> Value {
        self.depth.map_or(Value::Unknown, Value::StackAddress)
    }

    pub(super) fn set_stack_pointer(&mut self, value: Value) {
        self.depth = match value {
            Value::StackAddress(depth) => Some(depth),
            _ => None,
        };
    }

    pub(super) fn move_stack_pointer(&mut self, bytes: i64) {
        self.depth = self.depth.and_then(|depth| depth.checked_add(bytes));
    }

    pub(super) fn consumed_return_address(&self) -> bool {
        self.return_consumed
            || self.began_at_function_entry && self.depth.is_some_and(|depth| depth > 0)
    }

    pub(super) fn forget_return_address(&mut self) {
        self.slots[ENTRY_SLOT] = Value::Unknown;
        self.return_consumed = true;
    }

    pub(super) fn push(&mut self, value: Value) {
        self.move_stack_pointer(-self.word());
        self.store_stack(self.stack_pointer(), value);
    }

    pub(super) fn pop(&mut self) -> Value {
        let value = self.stack_word(0);
        self.move_stack_pointer(self.word());
        value
    }

    pub(super) fn stack_word(&self, words_above_top: i64) -> Value {
        let Some(depth) = self.depth else {
            return Value::Unknown;
        };
        self.load_stack(Value::StackAddress(depth + words_above_top * self.word()))
    }

    pub(super) fn load_stack(&self, address: Value) -> Value {
        self.slot_index(address)
            .map_or(Value::Unknown, |slot| self.slots[slot])
    }

    pub(super) fn store_stack(&mut self, address: Value, value: Value) {
        if let Some(slot) = self.slot_index(address) {
            self.slots[slot] = value;
        }
    }

    pub(super) fn store_stack_bytes(&mut self, offset: i64, len: usize, value: Value) {
        let word = self.word();
        let within = offset.rem_euclid(word);
        let len = i64::try_from(len).unwrap_or(i64::MAX);
        let slot = self.slot_index(Value::StackAddress(offset - within));
        let fits = len > 0 && within.saturating_add(len) <= word;
        match slot.filter(|_| fits) {
            Some(slot) => self.slots[slot] = merged(self.slots[slot], value, within, len, word),
            None if len == 0 => self.clobber_stack(offset, i64::MAX),
            None => self.clobber_stack(offset, offset.saturating_add(len)),
        }
    }

    pub(super) fn clobber_stack(&mut self, from: i64, to: i64) {
        let word = self.word();
        for (slot, value) in self.slots.iter_mut().enumerate() {
            let start = slot_start(slot, word);
            if from < start.saturating_add(word) && start < to {
                *value = Value::Unknown;
            }
        }
    }

    pub(super) fn forget_stack(&mut self) {
        self.depth = None;
        self.slots = [Value::Unknown; SLOT_COUNT];
    }

    fn slot_index(&self, address: Value) -> Option<usize> {
        let Value::StackAddress(offset) = address else {
            return None;
        };
        if offset % self.word() != 0 {
            return None;
        }
        let words = isize::try_from(offset / self.word()).ok()?;
        let slot = ENTRY_SLOT.checked_add_signed(words)?;
        (slot < SLOT_COUNT).then_some(slot)
    }

    pub(super) fn set_flags(&mut self, flags: Flags) {
        let pairs = [
            (CARRY, flags.carry),
            (PARITY, flags.parity),
            (ZERO, flags.zero),
            (SIGN, flags.sign),
            (OVERFLOW, flags.overflow),
        ];
        self.forget_flags();
        self.flags_known = ALL_FLAGS;
        self.flags_set = pairs.iter().filter(|pair| pair.1).map(|pair| pair.0).sum();
    }

    pub(super) fn forget_flags(&mut self) {
        self.flags_known = 0;
        self.flags_set = 0;
        self.refuted = None;
        self.compared = None;
    }

    pub(super) fn set_carry(&mut self, carry: Option<bool>) {
        self.set_flag(CARRY, carry);
    }

    pub(super) fn set_overflow(&mut self, overflow: Option<bool>) {
        self.set_flag(OVERFLOW, overflow);
    }

    fn set_flag(&mut self, bit: u8, value: Option<bool>) {
        self.refuted = None;
        self.compared = None;
        self.flags_known &= !bit;
        self.flags_set &= !bit;
        if let Some(value) = value {
            self.flags_known |= bit;
            self.flags_set |= if value { bit } else { 0 };
        }
    }

    pub(super) fn carry(&self) -> Option<bool> {
        self.flag(CARRY)
    }

    fn flag(&self, bit: u8) -> Option<bool> {
        (self.flags_known & bit != 0).then_some(self.flags_set & bit != 0)
    }

    pub(super) fn condition(&self, condition: ConditionCode) -> Option<bool> {
        if self.refuted == Some(condition) {
            return Some(false);
        }
        if self.refuted == Some(negated(condition)) {
            return Some(true);
        }
        self.condition_from_flags(condition)
    }

    fn condition_from_flags(&self, condition: ConditionCode) -> Option<bool> {
        let (carry, zero, sign, overflow) = (
            self.flag(CARRY),
            self.flag(ZERO),
            self.flag(SIGN),
            self.flag(OVERFLOW),
        );
        let less = sign.zip(overflow).map(|(sign, overflow)| sign != overflow);
        match condition {
            ConditionCode::o => overflow,
            ConditionCode::no => overflow.map(|set| !set),
            ConditionCode::b => carry,
            ConditionCode::ae => carry.map(|set| !set),
            ConditionCode::e => zero,
            ConditionCode::ne => zero.map(|set| !set),
            ConditionCode::be => carry.zip(zero).map(|(carry, zero)| carry || zero),
            ConditionCode::a => carry.zip(zero).map(|(carry, zero)| !carry && !zero),
            ConditionCode::s => sign,
            ConditionCode::ns => sign.map(|set| !set),
            ConditionCode::p => self.flag(PARITY),
            ConditionCode::np => self.flag(PARITY).map(|set| !set),
            ConditionCode::l => less,
            ConditionCode::ge => less.map(|less| !less),
            ConditionCode::le => less.zip(zero).map(|(less, zero)| less || zero),
            ConditionCode::g => less.zip(zero).map(|(less, zero)| !less && !zero),
            ConditionCode::None => None,
        }
    }

    pub(super) fn refute(&mut self, condition: ConditionCode, trail_len: usize) {
        self.refuted = Some(condition);
        let Some((index, operand)) = self.compared else {
            return;
        };
        let largest = match condition {
            ConditionCode::a => Some(operand),
            ConditionCode::ae => operand.checked_sub(1),
            _ => None,
        };
        self.bound = largest.map(|largest| IndexBound {
            index,
            largest,
            trail_len,
        });
    }
}

struct RegisterPart {
    index: usize,
    shift: u32,
    bytes: usize,
}

impl RegisterPart {
    fn of(register: Register) -> Option<Self> {
        if !register.is_gpr() {
            return None;
        }
        let high_byte = matches!(
            register,
            Register::AH | Register::CH | Register::DH | Register::BH
        );
        Some(RegisterPart {
            index: register.full_register().number(),
            shift: if high_byte { 8 } else { 0 },
            bytes: register.size(),
        })
    }
}

pub(super) fn register_index(register: Register) -> Option<usize> {
    RegisterPart::of(register)
        .filter(|part| part.shift == 0)
        .map(|part| part.index)
}

fn slot_start(slot: usize, word: i64) -> i64 {
    let slot = i64::try_from(slot).unwrap_or(i64::MAX);
    let entry = i64::try_from(ENTRY_SLOT).unwrap_or(0);
    slot.saturating_sub(entry).saturating_mul(word)
}

fn merged(old: Value, value: Value, within: i64, len: i64, word: i64) -> Value {
    if within == 0 && len == word {
        return value;
    }
    let (Value::Const(old), Value::Const(bits)) = (old, value) else {
        return Value::Unknown;
    };
    let shift = u32::try_from(within * 8).unwrap_or(u32::MAX);
    let width = u32::try_from(len * 8).unwrap_or(u32::MAX);
    let mask = low_mask(width).checked_shl(shift).unwrap_or(0);
    Value::Const((old & !mask) | (bits.checked_shl(shift).unwrap_or(0) & mask))
}

fn byte_mask(bytes: usize) -> u64 {
    low_mask(u32::try_from(bytes * 8).unwrap_or(u32::MAX))
}

pub(super) fn low_mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

pub(super) fn negated(condition: ConditionCode) -> ConditionCode {
    match condition {
        ConditionCode::o => ConditionCode::no,
        ConditionCode::no => ConditionCode::o,
        ConditionCode::b => ConditionCode::ae,
        ConditionCode::ae => ConditionCode::b,
        ConditionCode::e => ConditionCode::ne,
        ConditionCode::ne => ConditionCode::e,
        ConditionCode::be => ConditionCode::a,
        ConditionCode::a => ConditionCode::be,
        ConditionCode::s => ConditionCode::ns,
        ConditionCode::ns => ConditionCode::s,
        ConditionCode::p => ConditionCode::np,
        ConditionCode::np => ConditionCode::p,
        ConditionCode::l => ConditionCode::ge,
        ConditionCode::ge => ConditionCode::l,
        ConditionCode::le => ConditionCode::g,
        ConditionCode::g => ConditionCode::le,
        ConditionCode::None => ConditionCode::None,
    }
}
