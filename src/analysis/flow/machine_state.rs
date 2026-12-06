use iced_x86::{ConditionCode, Register};

use crate::analysis::flow::known_bits::Bits;
use crate::analysis::flow::value_sets::{from_members, joined_value, members};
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
    Known {
        known: u64,
        ones: u64,
    },
    Set {
        first: u64,
        step: u64,
        count: u8,
        width: u8,
    },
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

pub(super) struct Carried {
    pub(super) saved: u16,
    pub(super) pops: Option<u16>,
    pub(super) gives: Option<(usize, i64)>,
}

pub(crate) use crate::analysis::emulator::HandlerKind;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Trap {
    Clear,
    Armed,
}

#[derive(Clone, Copy)]
pub(super) struct IndexBound {
    pub(super) index: Index,
    pub(super) smallest: u64,
    pub(super) largest: u64,
    pub(super) trail_len: usize,
}

#[derive(Clone)]
pub(super) struct MachineState {
    pub(super) mode: Bitness,
    registers: [Value; 16],
    sets: u16,
    slots: [Value; SLOT_COUNT],
    depth: Option<i64>,
    flags_known: u8,
    flags_set: u8,
    refuted: Option<ConditionCode>,
    pub(super) compared: Option<(Index, u64)>,
    pub(super) bound: Option<IndexBound>,
    pub(super) handler: Option<(u64, HandlerKind)>,
    pub(super) trap: Trap,
    pub(super) x87_ip: Option<u64>,
    lower: Option<(Index, u64)>,
    pub(super) began_at_function_entry: bool,
    framed: bool,
    return_consumed: bool,
    loaded: [(u64, u8); LOAD_LOG],
    loaded_count: usize,
}

impl MachineState {
    pub(super) fn at_entry(mode: Bitness) -> Self {
        let mut state = Self::at_join(mode);
        state.slots[ENTRY_SLOT] = Value::ReturnAddress(0);
        state.framed = true;
        state
    }

    pub(super) fn at_join(mode: Bitness) -> Self {
        MachineState {
            mode,
            registers: [Value::Unknown; 16],
            sets: 0,
            slots: [Value::Unknown; SLOT_COUNT],
            depth: Some(0),
            flags_known: 0,
            flags_set: 0,
            refuted: None,
            compared: None,
            bound: None,
            handler: None,
            trap: Trap::Clear,
            x87_ip: None,
            lower: None,
            began_at_function_entry: false,
            framed: false,
            return_consumed: false,
            loaded: [(0, 0); LOAD_LOG],
            loaded_count: 0,
        }
    }

    pub(super) fn after_call(&self, carried: &Carried, next: u64) -> Self {
        let mut state = Self::at_join(self.mode);
        state.handler = self.handler;
        let frame = carried.pops.is_some();
        for (index, &value) in self.registers.iter().enumerate() {
            let saved = carried.saved & (1 << index) != 0;
            let relative = matches!(
                value,
                Value::StackAddress(_) | Value::NegatedStackAddress(_)
            );
            if saved && (frame || !relative) {
                state.set_full_register(index, value);
            }
        }
        if let Some(pops) = carried.pops {
            state.carry_frame(self, pops);
        }
        if let Some((index, shift)) = carried.gives
            && index < state.registers.len()
        {
            let address = self.mode.wrap(next.wrapping_add_signed(shift));
            state.set_full_register(index, Value::Const(address));
        }
        state
    }

    pub(super) fn knows_registers(&self, saved: u16) -> bool {
        self.registers
            .iter()
            .enumerate()
            .any(|(index, value)| saved & (1 << index) != 0 && *value != Value::Unknown)
    }

    pub(super) fn has_return_slot(&self) -> bool {
        self.slots
            .iter()
            .any(|value| matches!(value, Value::ReturnAddress(_)))
    }

    fn carry_frame(&mut self, caller: &Self, pops: u16) {
        self.depth = caller
            .depth
            .and_then(|depth| depth.checked_add(i64::from(pops)));
        self.framed = caller.framed;
        self.began_at_function_entry = caller.began_at_function_entry;
        self.return_consumed = caller.return_consumed;
        for (slot, &value) in caller.slots.iter().enumerate() {
            if matches!(value, Value::ReturnAddress(_)) {
                self.slots[slot] = value;
            }
        }
    }

    pub(super) fn return_address_register(&self) -> Option<(usize, i64)> {
        self.registers
            .iter()
            .enumerate()
            .find_map(|(index, value)| match value {
                Value::ReturnAddress(shift) => Some((index, *shift)),
                _ => None,
            })
    }

    pub(super) fn depth(&self) -> Option<i64> {
        self.depth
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

    #[inline]
    pub(super) fn holds_sets(&self) -> bool {
        self.sets != 0
    }

    pub(super) fn set_mask(&self) -> u16 {
        self.sets
    }

    pub(super) fn join(&mut self, other: &MachineState) {
        for index in 0..16 + SLOT_COUNT {
            *self.cell_mut(index) = joined_value(self.cell(index), other.cell(index));
        }
        self.sets = (0..16)
            .filter(|&index| matches!(self.registers[index], Value::Set { .. }))
            .map(|index| 1 << index)
            .sum();
        let disagree = (self.flags_known ^ other.flags_known) | (self.flags_set ^ other.flags_set);
        self.flags_known &= !disagree;
        self.flags_set &= self.flags_known;
        if self.refuted != other.refuted {
            self.refuted = None;
        }
        if self.compared != other.compared {
            self.compared = None;
        }
        if self.lower != other.lower {
            self.lower = None;
        }
        if self.handler != other.handler {
            self.handler = None;
        }
        if self.trap != other.trap {
            self.trap = Trap::Clear;
        }
        if self.x87_ip != other.x87_ip {
            self.x87_ip = None;
        }
        for &(address, len) in other.logged_loads() {
            self.log_load(address, usize::from(len));
        }
        if self.depth != other.depth {
            self.forget_stack();
        }
    }

    fn cell(&self, index: usize) -> Value {
        match index.checked_sub(16) {
            None => self.registers[index],
            Some(slot) => self.slots[slot],
        }
    }

    fn cell_mut(&mut self, index: usize) -> &mut Value {
        match index.checked_sub(16) {
            None => &mut self.registers[index],
            Some(slot) => &mut self.slots[slot],
        }
    }

    pub(super) fn full_register(&self, index: usize) -> Value {
        self.registers[index]
    }

    #[inline]
    pub(super) fn set_full_register(&mut self, index: usize, value: Value) {
        self.registers[index] = value;
        let bit = 1 << index;
        if matches!(value, Value::Set { .. }) {
            self.sets |= bit;
        } else {
            self.sets &= !bit;
        }
        if self
            .lower
            .is_some_and(|(lower, _)| lower == Index::Register(index))
        {
            self.lower = None;
        }
    }

    #[inline]
    pub(super) fn register(&self, register: Register) -> Value {
        let Some(part) = RegisterPart::of(register) else {
            return Value::Unknown;
        };
        let full = self.registers[part.index];
        match (full, part.bytes) {
            (_, 8) => full,
            (Value::Const(bits), bytes) => Value::Const((bits >> part.shift) & byte_mask(bytes)),
            (_, 4) if self.mode == Bitness::Bits32 => full,
            (Value::Unknown, _) => Value::Unknown,
            _ => partly_known_part(full, part.bytes, part.shift),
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
            (4, Value::Known { known, ones }, _) => Bits {
                known: known | !0xFFFF_FFFF,
                ones: ones & 0xFFFF_FFFF,
            }
            .value(64),
            (4, Value::Set { .. }, _) => part_of_set(value, 4, 0),
            (bytes @ (1 | 2), Value::Set { .. }, Value::Const(old)) => {
                set_into_const(old, value, bytes, part.shift)
            }
            (bytes @ (1 | 2), Value::Set { .. }, _) if part.shift == 0 => narrowed(value, bytes),
            (bytes @ (1 | 2), _, old) => merged_part(old, value, bytes, part.shift),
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

    pub(super) fn set_partial_flags(
        &mut self,
        zero: Option<bool>,
        sign: Option<bool>,
        parity: Option<bool>,
    ) {
        self.forget_flags();
        self.set_flag(ZERO, zero);
        self.set_flag(SIGN, sign);
        self.set_flag(PARITY, parity);
        self.set_flag(CARRY, Some(false));
        self.set_flag(OVERFLOW, Some(false));
    }

    pub(super) fn set_zero(&mut self, zero: Option<bool>) {
        self.set_flag(ZERO, zero);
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

    pub(super) fn assume(&mut self, condition: ConditionCode) {
        self.refuted = Some(negated(condition));
    }

    pub(super) fn refute(&mut self, condition: ConditionCode, trail_len: usize) {
        self.refuted = Some(condition);
        let Some((index, operand)) = self.compared else {
            return;
        };
        let smallest = match condition {
            ConditionCode::b => Some(operand),
            ConditionCode::be => operand.checked_add(1),
            _ => None,
        };
        if let (Some(smallest), Index::Register(_)) = (smallest, index) {
            self.lower = Some((index, smallest));
        }
        let largest = match condition {
            ConditionCode::a => Some(operand),
            ConditionCode::ae => operand.checked_sub(1),
            _ => None,
        };
        if let Some(largest) = largest {
            self.bound = Some(self.bounded(index, largest, trail_len));
        }
    }

    pub(super) fn bounded(&self, index: Index, largest: u64, trail_len: usize) -> IndexBound {
        let smallest = self
            .lower
            .filter(|&(lower, smallest)| lower == index && smallest <= largest)
            .map_or(0, |(_, smallest)| smallest);
        IndexBound {
            index,
            smallest,
            largest,
            trail_len,
        }
    }

    pub(super) fn taken_bound(&self, condition: ConditionCode) -> Option<(Index, u64)> {
        let (index, operand) = self.compared?;
        let largest = match condition {
            ConditionCode::be => Some(operand),
            ConditionCode::b => operand.checked_sub(1),
            _ => None,
        }?;
        Some((index, largest))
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

fn merged_part(old: Value, value: Value, bytes: usize, shift: u32) -> Value {
    let mask = byte_mask(bytes) << shift;
    let old = Bits::of(old, 64);
    let new = Bits::of(value, 64);
    Bits {
        known: (old.known & !mask) | ((new.known << shift) & mask),
        ones: (old.ones & !mask) | ((new.ones << shift) & mask),
    }
    .value(64)
}

fn partly_known_part(full: Value, bytes: usize, shift: u32) -> Value {
    match full {
        Value::Known { known, ones } => Bits {
            known: known >> shift,
            ones: ones >> shift,
        }
        .value(u32::try_from(bytes * 8).unwrap_or(64)),
        Value::Set { .. } => part_of_set(full, bytes, shift),
        _ => Value::Unknown,
    }
}

#[cold]
fn part_of_set(set: Value, bytes: usize, shift: u32) -> Value {
    let Some(mut found) = members(set) else {
        return Value::Unknown;
    };
    let bits = u32::try_from(bytes * 8).unwrap_or(64);
    let width = found.width;
    if shift + bits <= width {
        for member in found.values() {
            *member = (*member >> shift) & low_mask(bits);
        }
        return from_members(found.values(), 64);
    }
    if shift == 0 {
        from_members(found.values(), width)
    } else {
        Value::Unknown
    }
}

#[cold]
fn narrowed(set: Value, bytes: usize) -> Value {
    let Some(mut found) = members(set) else {
        return Value::Unknown;
    };
    let bits = u32::try_from(bytes * 8).unwrap_or(64);
    let width = found.width.min(bits);
    from_members(found.values(), width)
}

#[cold]
fn set_into_const(old: u64, set: Value, bytes: usize, shift: u32) -> Value {
    let Some(mut found) = members(set) else {
        return Value::Unknown;
    };
    let bits = u32::try_from(bytes * 8).unwrap_or(64);
    if found.width < bits {
        return Value::Unknown;
    }
    let mask = low_mask(bits) << shift;
    for member in found.values() {
        *member = (old & !mask) | ((*member << shift) & mask);
    }
    from_members(found.values(), 64)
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
    let shift = u32::try_from(within * 8).unwrap_or(u32::MAX);
    let width = u32::try_from(len * 8).unwrap_or(u32::MAX);
    let mask = low_mask(width).checked_shl(shift).unwrap_or(0);
    let old = Bits::of(old, 64);
    let new = Bits::of(value, width);
    Bits {
        known: (old.known & !mask) | (new.known.checked_shl(shift).unwrap_or(0) & mask),
        ones: (old.ones & !mask) | (new.ones.checked_shl(shift).unwrap_or(0) & mask),
    }
    .value(64)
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
