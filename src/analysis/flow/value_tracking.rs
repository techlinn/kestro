use iced_x86::{
    ConditionCode, Instruction, InstructionInfoFactory, InstructionInfoOptions, Mnemonic, OpAccess,
    OpKind, Register,
};

use crate::analysis::flow::known_bits::Bits;
use crate::analysis::flow::machine_state::{
    Cell, Flags, Index, MachineState, Trap, Value, low_mask, register_index,
};
use crate::analysis::flow::value_sets::joined_value;
use crate::loader::{Bitness, Image};

// user mode stacks never sit in the lowest 64 KiB
const LOWEST_STACK: u64 = 0x1_0000;

const TRAP_FLAG: u64 = 0x100;

const BOTH_BITS: Value = Value::Set {
    first: 0,
    step: 1,
    count: 2,
    width: 64,
};

pub(super) struct CellStore {
    pub(super) value: Value,
    pub(super) replaces_return_address: bool,
}

pub(super) struct Memory<'a> {
    pub(super) image: &'a Image,
    pub(super) reads_tables: bool,
}

impl Memory<'_> {
    fn load(&self, state: &mut MachineState, address: u64, len: usize) -> Value {
        if !self.reads_tables || self.image.is_writable(address) {
            return Value::Unknown;
        }
        state.log_load(address, len);
        self.image
            .load(address, len)
            .map_or(Value::Unknown, Value::Const)
    }
}

pub(super) fn memory_address(state: &MachineState, instruction: &Instruction) -> Value {
    let segment = instruction.memory_segment();
    if segment == Register::FS || segment == Register::GS {
        return Value::Unknown;
    }
    let displacement = instruction.memory_displacement64();
    if instruction.is_ip_rel_memory_operand() {
        return Value::Const(displacement);
    }

    let base = match instruction.memory_base() {
        Register::None => Value::Const(0),
        register => register_value(state, register),
    };
    let index = match instruction.memory_index() {
        Register::None => Value::Const(0),
        register => scaled(
            register_value(state, register),
            u64::from(instruction.memory_index_scale()),
        ),
    };
    let width = [instruction.memory_base(), instruction.memory_index()]
        .into_iter()
        .find(|r| r.is_gpr())
        .and_then(|r| u32::try_from(r.size() * 8).ok())
        .unwrap_or(state.mode.bits());
    add(add(base, index, width), Value::Const(displacement), width)
}

fn scaled(value: Value, scale: u64) -> Value {
    match value {
        Value::Const(bits) => Value::Const(bits.wrapping_mul(scale)),
        Value::Known { .. } => Bits::of(value, 64)
            .shift_left(scale.trailing_zeros())
            .value(64),
        _ => Value::Unknown,
    }
}

fn register_value(state: &MachineState, register: Register) -> Value {
    if register.full_register() == Register::RSP {
        return if register.size() == state.mode.pointer_bytes() {
            state.stack_pointer()
        } else {
            Value::Unknown
        };
    }
    state.register(register)
}

pub(super) fn operand_value(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
    operand: u32,
) -> Value {
    match instruction.op_kind(operand) {
        OpKind::Register => register_value(state, instruction.op_register(operand)),
        OpKind::Memory => load(state, memory, instruction),
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Value::Const(instruction.immediate(operand)),
        _ => Value::Unknown,
    }
}

fn load(state: &mut MachineState, memory: &Memory<'_>, instruction: &Instruction) -> Value {
    let len = instruction.memory_size().size();
    match memory_address(state, instruction) {
        Value::Const(address) if (1..=8).contains(&len) => memory.load(state, address, len),
        address @ Value::StackAddress(_) if len == state.mode.pointer_bytes() => {
            state.load_stack(address)
        }
        Value::StackAddress(offset) if (1..8).contains(&len) => {
            narrow_stack_load(state, offset, len)
        }
        _ => Value::Unknown,
    }
}

fn narrow_stack_load(state: &MachineState, offset: i64, len: usize) -> Value {
    let word = state.word();
    let within = offset.rem_euclid(word);
    let Ok(bytes) = i64::try_from(len) else {
        return Value::Unknown;
    };
    if within + bytes > word {
        return Value::Unknown;
    }
    let slot = Bits::of(state.load_stack(Value::StackAddress(offset - within)), 64);
    let shift = u32::try_from(within * 8).unwrap_or(0);
    let width = u32::try_from(bytes * 8).unwrap_or(64);
    Bits {
        known: slot.known >> shift,
        ones: slot.ones >> shift,
    }
    .value(width)
}

fn operand_bits(instruction: &Instruction, operand: u32) -> u32 {
    let bytes = match instruction.op_kind(operand) {
        OpKind::Register => instruction.op_register(operand).size(),
        OpKind::Memory => instruction.memory_size().size(),
        _ => 8,
    };
    u32::try_from((bytes * 8).clamp(8, 64)).unwrap_or(64)
}

fn write_operand(
    state: &mut MachineState,
    instruction: &Instruction,
    value: Value,
) -> Option<CellStore> {
    match instruction.op0_kind() {
        OpKind::Register => write_register(state, instruction.op0_register(), value),
        OpKind::Memory => return store(state, instruction, value),
        _ => {}
    }
    None
}

fn write_register(state: &mut MachineState, register: Register, value: Value) {
    if register.full_register() != Register::RSP {
        state.set_register(register, value);
        return;
    }
    if register.size() == state.mode.pointer_bytes() {
        state.set_stack_pointer(value);
    } else {
        state.forget_stack();
    }
}

fn store(state: &mut MachineState, instruction: &Instruction, value: Value) -> Option<CellStore> {
    let len = instruction.memory_size().size();
    match memory_address(state, instruction) {
        address @ Value::StackAddress(offset) => {
            let replaced = state.load_stack(address);
            state.store_stack_bytes(offset, len, value);
            let value = state.load_stack(address);
            let overwritten =
                state.began_at_function_entry && matches!(replaced, Value::ReturnAddress(_));
            let replaces_return_address = overwritten && matches!(value, Value::Const(_));
            replaces_return_address.then_some(CellStore {
                value,
                replaces_return_address,
            })
        }
        Value::Const(_) => Some(CellStore {
            value: if len == state.mode.pointer_bytes() {
                value
            } else {
                Value::Unknown
            },
            replaces_return_address: false,
        }),
        _ if stack_relative(state, instruction) => {
            state.clobber_stack(i64::MIN, i64::MAX);
            None
        }
        _ => None,
    }
}

fn stack_relative(state: &MachineState, instruction: &Instruction) -> bool {
    [instruction.memory_base(), instruction.memory_index()]
        .into_iter()
        .filter(|&register| register != Register::None)
        .any(|register| {
            register.full_register() == Register::RSP
                || matches!(register_value(state, register), Value::StackAddress(_))
        })
}

fn clobber_string_destination(state: &mut MachineState, instruction: &Instruction) {
    let (pointer, counter) = match instruction.op0_kind() {
        OpKind::MemoryESRDI => (Register::RDI, Register::RCX),
        OpKind::MemoryESEDI => (Register::EDI, Register::ECX),
        OpKind::MemoryESDI => (Register::DI, Register::CX),
        _ => return,
    };
    let Value::StackAddress(offset) = register_value(state, pointer) else {
        return;
    };
    let repeated = instruction.has_rep_prefix() || instruction.has_repne_prefix();
    let count = if repeated {
        state.register(counter)
    } else {
        Value::Const(1)
    };
    let Value::Const(count) = count else {
        state.clobber_stack(i64::MIN, i64::MAX);
        return;
    };
    let element = i64::try_from(instruction.memory_size().size()).unwrap_or(i64::MAX);
    let bytes = i64::try_from(count)
        .unwrap_or(i64::MAX)
        .saturating_mul(element);
    let lowest = offset.saturating_sub(bytes).saturating_add(element);
    state.clobber_stack(lowest, offset.saturating_add(bytes));
}

pub(super) fn add(left: Value, right: Value, width: u32) -> Value {
    let mask = low_mask(width);
    match (left, right) {
        (Value::Const(a), Value::Const(b)) => Value::Const(a.wrapping_add(b) & mask),
        (Value::ReturnAddress(k), Value::Const(c)) | (Value::Const(c), Value::ReturnAddress(k)) => {
            Value::ReturnAddress(k.wrapping_add(sign_extended(c, width)))
        }
        (Value::StackAddress(o), Value::Const(c)) | (Value::Const(c), Value::StackAddress(o)) => {
            Value::StackAddress(o.wrapping_add(sign_extended(c, width)))
        }
        (Value::NegatedStackAddress(o), Value::Const(c))
        | (Value::Const(c), Value::NegatedStackAddress(o)) => {
            Value::NegatedStackAddress(o.wrapping_add(sign_extended(c, width)))
        }
        (Value::StackAddress(a), Value::NegatedStackAddress(b))
        | (Value::NegatedStackAddress(b), Value::StackAddress(a)) => {
            Value::Const(a.wrapping_add(b).cast_unsigned() & mask)
        }
        (Value::Known { .. }, Value::Const(_) | Value::Known { .. })
        | (Value::Const(_), Value::Known { .. }) => Bits::of(left, width)
            .add(Bits::of(right, width))
            .value(width),
        _ => Value::Unknown,
    }
}

fn negate(value: Value, width: u32) -> Value {
    match value {
        Value::Const(bits) => Value::Const(bits.wrapping_neg() & low_mask(width)),
        Value::StackAddress(offset) => Value::NegatedStackAddress(offset.wrapping_neg()),
        Value::NegatedStackAddress(offset) => Value::StackAddress(offset.wrapping_neg()),
        Value::Known { known, ones } => Bits {
            known,
            ones: !ones & known,
        }
        .add(Bits::of(Value::Const(1), width))
        .value(width),
        _ => Value::Unknown,
    }
}

fn subtract(left: Value, right: Value, width: u32) -> Value {
    add(left, negate(right, width), width)
}

fn sign_extended(bits: u64, width: u32) -> i64 {
    let shift = 64 - width;
    (bits << shift).cast_signed() >> shift
}

fn result_flags(result: u64, width: u32, carry: bool, overflow: bool) -> Flags {
    let masked = result & low_mask(width);
    Flags {
        carry,
        overflow,
        zero: masked == 0,
        sign: masked >> (width - 1) & 1 == 1,
        parity: (masked & 0xFF).count_ones().is_multiple_of(2),
    }
}

fn add_flags(a: u64, b: u64, width: u32) -> Flags {
    let mask = low_mask(width);
    let sum = a.wrapping_add(b) & mask;
    let sign = 1u64 << (width - 1);
    let overflow = (a ^ sum) & (b ^ sum) & sign != 0;
    result_flags(sum, width, sum < (a & mask), overflow)
}

fn subtract_flags(a: u64, b: u64, width: u32) -> Flags {
    let mask = low_mask(width);
    let (a, b) = (a & mask, b & mask);
    let difference = a.wrapping_sub(b) & mask;
    let sign = 1u64 << (width - 1);
    let overflow = (a ^ b) & (a ^ difference) & sign != 0;
    result_flags(difference, width, a < b, overflow)
}

pub(super) fn track(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
    info: &mut InstructionInfoFactory,
) -> Option<CellStore> {
    if is_x87(instruction) {
        return track_x87(state, instruction, info);
    }
    match instruction.mnemonic() {
        Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 => None,
        Mnemonic::Mov => track_mov(state, memory, instruction),
        Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
            track_extend(state, memory, instruction)
        }
        Mnemonic::Lea => {
            let address = memory_address(state, instruction);
            write_operand(state, instruction, address)
        }
        Mnemonic::Push => track_push(state, memory, instruction),
        Mnemonic::Pop => track_pop(state, instruction),
        Mnemonic::Pushf
        | Mnemonic::Pushfd
        | Mnemonic::Pushfq
        | Mnemonic::Popf
        | Mnemonic::Popfd
        | Mnemonic::Popfq => track_flag_word(state, instruction.mnemonic()),
        Mnemonic::Leave => track_leave(state),
        Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::Cmp
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Xor
        | Mnemonic::Test => track_binary(state, memory, instruction),
        Mnemonic::Inc | Mnemonic::Dec => track_step(state, memory, instruction),
        Mnemonic::Neg | Mnemonic::Not => track_unary(state, memory, instruction),
        Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar | Mnemonic::Rol | Mnemonic::Ror => {
            track_shift(state, memory, instruction)
        }
        Mnemonic::Imul if instruction.op_count() >= 2 => track_multiply(state, memory, instruction),
        Mnemonic::Xchg => track_exchange(state, memory, instruction),
        Mnemonic::Cbw
        | Mnemonic::Cwde
        | Mnemonic::Cdqe
        | Mnemonic::Cwd
        | Mnemonic::Cdq
        | Mnemonic::Cqo => track_widen(state, instruction.mnemonic()),
        Mnemonic::Stc => carry_only(state, Some(true)),
        Mnemonic::Clc => carry_only(state, Some(false)),
        Mnemonic::Cmc => carry_only(state, state.carry().map(|carry| !carry)),
        _ if instruction.condition_code() != ConditionCode::None
            && !instruction.is_jcc_short_or_near() =>
        {
            track_conditional(state, memory, instruction, info)
        }
        _ => track_unmodelled(state, instruction, info),
    }
}

// the environment stores the last x87 instruction pointer 12 bytes in
const ENVIRONMENT_IP: i64 = 12;
const ENVIRONMENT_LEN: i64 = 28;

fn is_x87(instruction: &Instruction) -> bool {
    (Mnemonic::F2xm1..=Mnemonic::Fyl2xp1).contains(&instruction.mnemonic())
}

fn track_x87(
    state: &mut MachineState,
    instruction: &Instruction,
    info: &mut InstructionInfoFactory,
) -> Option<CellStore> {
    let stores_environment = matches!(instruction.mnemonic(), Mnemonic::Fnstenv | Mnemonic::Fstenv);
    let control = stores_environment
        || matches!(
            instruction.mnemonic(),
            Mnemonic::Fnstcw
                | Mnemonic::Fstcw
                | Mnemonic::Fnstsw
                | Mnemonic::Fstsw
                | Mnemonic::Fldcw
                | Mnemonic::Fldenv
                | Mnemonic::Fninit
                | Mnemonic::Finit
                | Mnemonic::Fnclex
                | Mnemonic::Fclex
                | Mnemonic::Fnsave
                | Mnemonic::Fsave
                | Mnemonic::Frstor
                | Mnemonic::Fxsave
                | Mnemonic::Fxsave64
                | Mnemonic::Fxrstor
                | Mnemonic::Fxrstor64
                | Mnemonic::Femms
        );
    if !control {
        state.x87_ip = Some(instruction.ip());
    }
    let Value::StackAddress(offset) = memory_address(state, instruction) else {
        return track_unmodelled(state, instruction, info);
    };
    if !stores_environment {
        return track_unmodelled(state, instruction, info);
    }
    if instruction.memory_size().size() == 14 {
        state.clobber_stack(offset, offset.saturating_add(14));
        return None;
    }
    state.clobber_stack(offset, offset.saturating_add(ENVIRONMENT_LEN));
    let pointer = state.x87_ip.map_or(Value::Unknown, Value::Const);
    state.store_stack_bytes(offset.saturating_add(ENVIRONMENT_IP), 4, pointer);
    None
}

fn track_flag_word(state: &mut MachineState, mnemonic: Mnemonic) -> Option<CellStore> {
    if matches!(
        mnemonic,
        Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq
    ) {
        state.push(Value::Known {
            known: TRAP_FLAG,
            ones: 0,
        });
        return None;
    }
    let value = state.pop();
    state.forget_flags();
    let armed = Bits::of(value, 64);
    state.trap = if armed.known & armed.ones & TRAP_FLAG == 0 {
        Trap::Clear
    } else {
        Trap::Armed
    };
    None
}

fn carry_only(state: &mut MachineState, carry: Option<bool>) -> Option<CellStore> {
    state.set_carry(carry);
    None
}

fn track_mov(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
) -> Option<CellStore> {
    if instruction.op0_kind() == OpKind::Register && !instruction.op0_register().is_gpr() {
        return None;
    }
    let value = operand_value(state, memory, instruction, 1);
    write_operand(state, instruction, value)
}

fn track_extend(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
) -> Option<CellStore> {
    let source_bits = operand_bits(instruction, 1);
    let value = match operand_value(state, memory, instruction, 1) {
        Value::Const(bits) if instruction.mnemonic() == Mnemonic::Movzx => {
            Value::Const(bits & low_mask(source_bits))
        }
        Value::Const(bits) => Value::Const(
            sign_extended(bits, source_bits).cast_unsigned()
                & low_mask(operand_bits(instruction, 0)),
        ),
        source if instruction.mnemonic() == Mnemonic::Movzx => {
            let low = Bits::of(source, source_bits);
            let width = operand_bits(instruction, 0);
            Bits {
                known: low.known | (low_mask(width) & !low_mask(source_bits)),
                ones: low.ones,
            }
            .value(width)
        }
        source => {
            let width = operand_bits(instruction, 0);
            sign_extended_bits(Bits::of(source, source_bits), source_bits, width).value(width)
        }
    };
    write_operand(state, instruction, value)
}

fn sign_extended_bits(low: Bits, source_bits: u32, width: u32) -> Bits {
    let inside = low_mask(source_bits);
    let (known, ones) = (low.known & inside, low.ones & inside);
    let sign = 1u64 << source_bits.saturating_sub(1);
    if known & sign == 0 {
        return Bits { known, ones };
    }
    let upper = low_mask(width) & !inside;
    let filled = if ones & sign == 0 { 0 } else { upper };
    Bits {
        known: known | upper,
        ones: ones | filled,
    }
}

fn track_push(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
) -> Option<CellStore> {
    let value = operand_value(state, memory, instruction, 0);
    let whole_word =
        operand_bits(instruction, 0) >= state.mode.bits() || is_immediate(instruction.op0_kind());
    let masked = match value {
        Value::Const(bits) => Value::Const(bits & low_mask(state.mode.bits())),
        other => other,
    };

    if instruction.stack_pointer_increment() == -2 {
        state.move_stack_pointer(-2);
        store_top(state, masked);
    } else {
        state.push(if whole_word { masked } else { Value::Unknown });
    }
    None
}

fn is_immediate(kind: OpKind) -> bool {
    !matches!(kind, OpKind::Register | OpKind::Memory)
}

fn store_top(state: &mut MachineState, value: Value) {
    if let Value::StackAddress(offset) = state.stack_pointer() {
        state.store_stack_bytes(offset, 2, value);
    }
}
fn track_pop(state: &mut MachineState, instruction: &Instruction) -> Option<CellStore> {
    let value = if instruction.stack_pointer_increment() == 2 {
        let value = match state.stack_pointer() {
            Value::StackAddress(offset) => narrow_stack_load(state, offset, 2),
            _ => Value::Unknown,
        };
        state.move_stack_pointer(2);
        value
    } else {
        state.pop()
    };
    write_operand(state, instruction, value)
}

fn track_leave(state: &mut MachineState) -> Option<CellStore> {
    let frame = state.register(frame_register(state.mode));
    state.set_stack_pointer(frame);
    let saved = state.pop();
    state.set_register(frame_register(state.mode), saved);
    None
}

fn frame_register(mode: Bitness) -> Register {
    match mode {
        Bitness::Bits32 => Register::EBP,
        Bitness::Bits64 => Register::RBP,
    }
}

fn track_binary(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
) -> Option<CellStore> {
    let width = operand_bits(instruction, 0);
    let mnemonic = instruction.mnemonic();
    let same_register = instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && instruction.op0_register() == instruction.op1_register();
    let cancels =
        same_register && matches!(mnemonic, Mnemonic::Xor | Mnemonic::Sub | Mnemonic::Cmp);

    let left = if cancels {
        Value::Const(0)
    } else {
        operand_value(state, memory, instruction, 0)
    };
    let right = if cancels {
        Value::Const(0)
    } else {
        operand_value(state, memory, instruction, 1)
    };
    let result = binary_result(mnemonic, left, right, width);
    set_binary_flags(state, mnemonic, left, right, width);
    if mnemonic == Mnemonic::Cmp && !cancels {
        remember_compare(state, instruction, right);
    }

    if matches!(mnemonic, Mnemonic::Cmp | Mnemonic::Test) {
        return None;
    }
    write_operand(state, instruction, result)
}

fn remember_compare(state: &mut MachineState, instruction: &Instruction, right: Value) {
    let Value::Const(operand) = right else {
        return;
    };
    let bits = operand_bits(instruction, 0);
    let index = match instruction.op0_kind() {
        OpKind::Register => register_index(instruction.op0_register()).map(Index::Register),
        OpKind::Memory => Some(Index::Cell(compared_cell(instruction))),
        _ => None,
    };
    state.compared = index.map(|index| (index, operand & low_mask(bits)));
}

pub(super) fn compared_cell(instruction: &Instruction) -> Cell {
    Cell {
        base: instruction.memory_base(),
        index: instruction.memory_index(),
        scale: instruction.memory_index_scale(),
        displacement: instruction.memory_displacement64(),
        segment: instruction.memory_segment(),
    }
}

fn binary_result(mnemonic: Mnemonic, left: Value, right: Value, width: u32) -> Value {
    if left == Value::Unknown && right == Value::Unknown {
        return Value::Unknown;
    }
    let (a, b) = (Bits::of(left, width), Bits::of(right, width));
    match mnemonic {
        Mnemonic::Add => match add(left, right, width) {
            Value::Unknown => a.add(b).value(width),
            sum => sum,
        },
        Mnemonic::Sub | Mnemonic::Cmp => subtract(left, right, width),
        Mnemonic::And | Mnemonic::Test => a.and(b).value(width),

        Mnemonic::Xor | Mnemonic::Or if right == Value::Const(0) => left,
        Mnemonic::Or => a.or(b).value(width),
        Mnemonic::Xor => a.xor(b).value(width),
        _ => Value::Unknown,
    }
}

fn partial_flags(state: &mut MachineState, result: Value, width: u32) -> bool {
    if !matches!(result, Value::Known { .. } | Value::Set { .. }) {
        return false;
    }
    let Bits { known, ones } = Bits::of(result, width);
    let top = 1u64 << (width - 1);
    let zero = (ones != 0).then_some(false);
    let sign = (known & top != 0).then_some(ones & top != 0);
    let parity = (known & 0xFF == 0xFF).then_some((ones & 0xFF).count_ones() % 2 == 0);
    state.set_partial_flags(zero, sign, parity);
    true
}

fn stack_flags(state: &mut MachineState, mnemonic: Mnemonic, left: Value, right: Value) -> bool {
    let stack = matches!(left, Value::StackAddress(_));
    let decided = match (mnemonic, right) {
        (Mnemonic::Cmp | Mnemonic::Sub, Value::Const(constant)) => {
            left == Value::StackAddress(0) && constant < LOWEST_STACK
        }
        (Mnemonic::Test, Value::StackAddress(0)) => stack && left == right,
        _ => false,
    };
    if !decided {
        return false;
    }
    state.forget_flags();
    state.set_zero(Some(false));
    state.set_carry(Some(false));
    true
}

fn differs(state: &mut MachineState, left: Value, right: Value, width: u32) -> bool {
    let (a, b) = (Bits::of(left, width), Bits::of(right, width));
    let both = a.known & b.known;
    if both == 0 || (a.ones ^ b.ones) & both == 0 {
        return false;
    }
    state.forget_flags();
    state.set_zero(Some(false));
    true
}

fn set_binary_flags(
    state: &mut MachineState,
    mnemonic: Mnemonic,
    left: Value,
    right: Value,
    width: u32,
) {
    let flags = match (mnemonic, left, right) {
        (Mnemonic::Add, Value::Const(a), Value::Const(b)) => Some(add_flags(a, b, width)),
        (Mnemonic::Sub | Mnemonic::Cmp, Value::Const(a), Value::Const(b)) => {
            Some(subtract_flags(a, b, width))
        }
        _ => match binary_result(mnemonic, left, right, width) {
            Value::Const(result)
                if !matches!(mnemonic, Mnemonic::Add | Mnemonic::Sub | Mnemonic::Cmp) =>
            {
                Some(result_flags(result, width, false, false))
            }
            _ => None,
        },
    };
    let logic = matches!(
        mnemonic,
        Mnemonic::And | Mnemonic::Test | Mnemonic::Or | Mnemonic::Xor
    );
    let partial = flags.is_none()
        && (stack_flags(state, mnemonic, left, right)
            || logic && partial_flags(state, binary_result(mnemonic, left, right, width), width)
            || matches!(mnemonic, Mnemonic::Sub | Mnemonic::Cmp)
                && differs(state, left, right, width));
    if partial {
        return;
    }

    match flags {
        Some(flags) => state.set_flags(flags),
        None => state.forget_flags(),
    }
}

fn track_step(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
) -> Option<CellStore> {
    let width = operand_bits(instruction, 0);
    let value = operand_value(state, memory, instruction, 0);
    let increments = instruction.mnemonic() == Mnemonic::Inc;
    let one = Value::Const(1);
    let result = if increments {
        add(value, one, width)
    } else {
        subtract(value, one, width)
    };

    let carry = state.carry();
    match value {
        Value::Const(bits) if increments => state.set_flags(add_flags(bits, 1, width)),
        Value::Const(bits) => state.set_flags(subtract_flags(bits, 1, width)),
        _ => state.forget_flags(),
    }
    state.set_carry(carry); // inc and dec leave the carry flag alone
    write_operand(state, instruction, result)
}

fn track_unary(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
) -> Option<CellStore> {
    let width = operand_bits(instruction, 0);
    let negates = instruction.mnemonic() == Mnemonic::Neg;
    let result = match operand_value(state, memory, instruction, 0) {
        value if negates => negate(value, width),
        Value::Const(bits) => Value::Const(!bits & low_mask(width)),
        value @ (Value::Known { .. } | Value::Set { .. }) => {
            let bits = Bits::of(value, width);
            Bits {
                known: bits.known,
                ones: !bits.ones & bits.known,
            }
            .value(width)
        }
        _ => Value::Unknown,
    };

    if negates {
        state.forget_flags();
    }
    write_operand(state, instruction, result)
}

fn track_shift(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
) -> Option<CellStore> {
    let mnemonic = instruction.mnemonic();
    let width = operand_bits(instruction, 0);
    let value = operand_value(state, memory, instruction, 0);
    let count = match operand_value(state, memory, instruction, 1) {
        Value::Const(count) => Some(count & if width == 64 { 63 } else { 31 }),
        _ => None,
    };
    let result = match (value, count) {
        (Value::Const(bits), Some(count)) => Value::Const(shifted(mnemonic, bits, count, width)),
        (Value::Known { .. } | Value::Unknown, Some(count)) => {
            shifted_bits(mnemonic, value, count, width)
        }
        _ => Value::Unknown,
    };

    match (value, count) {
        (_, Some(0)) => {}
        (Value::Const(bits), Some(count)) => set_shift_flags(state, mnemonic, bits, count, width),
        _ => state.forget_flags(),
    }
    write_operand(state, instruction, result)
}

fn set_shift_flags(
    state: &mut MachineState,
    mnemonic: Mnemonic,
    bits: u64,
    count: u64,
    width: u32,
) {
    let result = shifted(mnemonic, bits, count, width);
    let top = width - 1;
    let within = u32::try_from(count)
        .ok()
        .filter(|count| (1..width).contains(count));
    let carry = match (mnemonic, within) {
        (Mnemonic::Rol, _) => Some(bit(result, 0)),
        (Mnemonic::Ror, _) => Some(bit(result, top)),
        (Mnemonic::Shl, Some(count)) => Some(bit(bits, width - count)),
        (Mnemonic::Shr | Mnemonic::Sar, Some(count)) => Some(bit(bits, count - 1)),
        _ => None,
    };
    let overflow = match mnemonic {
        _ if count != 1 => None,
        Mnemonic::Shl | Mnemonic::Rol => carry.map(|carry| bit(result, top) != carry),
        Mnemonic::Shr => Some(bit(bits, top)),
        Mnemonic::Sar => Some(false),
        Mnemonic::Ror => Some(bit(result, top) != bit(result, top - 1)),
        _ => None,
    };

    if !matches!(mnemonic, Mnemonic::Rol | Mnemonic::Ror) {
        state.set_flags(result_flags(result, width, false, false));
    }
    state.set_carry(carry);
    state.set_overflow(overflow);
}

fn bit(value: u64, index: u32) -> bool {
    value >> index & 1 == 1
}

fn shifted_bits(mnemonic: Mnemonic, value: Value, count: u64, width: u32) -> Value {
    let bits = Bits::of(value, width);
    let count = u32::try_from(count).unwrap_or(64);
    match mnemonic {
        Mnemonic::Shl => bits.shift_left(count).value(width),
        Mnemonic::Shr => bits.shift_right(count, width).value(width),
        _ => Value::Unknown,
    }
}

fn shifted(mnemonic: Mnemonic, bits: u64, count: u64, width: u32) -> u64 {
    let mask = low_mask(width);
    let count = u32::try_from(count & if width == 64 { 63 } else { 31 }).unwrap_or_default();
    let bits = bits & mask;
    let rotate = count % width;
    let result = match mnemonic {
        Mnemonic::Shl => bits.checked_shl(count).unwrap_or(0),
        Mnemonic::Shr => bits.checked_shr(count).unwrap_or(0),
        Mnemonic::Sar => (sign_extended(bits, width) >> count.min(63)).cast_unsigned(),
        Mnemonic::Rol if rotate != 0 => (bits << rotate) | (bits >> (width - rotate)),
        Mnemonic::Ror if rotate != 0 => (bits >> rotate) | (bits << (width - rotate)),
        _ => bits,
    };
    result & mask
}

fn track_multiply(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
) -> Option<CellStore> {
    let width = operand_bits(instruction, 0);
    let last = instruction.op_count() - 1;
    let left = operand_value(state, memory, instruction, last - 1);
    let right = operand_value(state, memory, instruction, last);
    let result = match (left, right) {
        (Value::Const(a), Value::Const(b)) => Value::Const(a.wrapping_mul(b) & low_mask(width)),
        _ => Bits::of(left, width)
            .multiply(Bits::of(right, width))
            .value(width),
    };

    state.forget_flags();
    write_operand(state, instruction, result)
}

fn track_exchange(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
) -> Option<CellStore> {
    let first = operand_value(state, memory, instruction, 0);
    let second = operand_value(state, memory, instruction, 1);
    if instruction.op0_kind() == OpKind::Memory {
        let stored = store(state, instruction, second);
        write_register(state, instruction.op1_register(), first);
        return stored;
    }
    if instruction.op1_kind() == OpKind::Register {
        write_register(state, instruction.op1_register(), first);
    }
    write_operand(state, instruction, second)
}

fn track_conditional(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
    info: &mut InstructionInfoFactory,
) -> Option<CellStore> {
    let holds = state.condition(instruction.condition_code());
    let is_set = instruction.op_count() == 1 && operand_bits(instruction, 0) == 8;
    let is_move = instruction.op_count() == 2 && instruction.rflags_modified() == 0;

    if is_set {
        let value = holds.map_or(BOTH_BITS, |holds| Value::Const(u64::from(holds)));
        return write_operand(state, instruction, value);
    }
    if !is_move {
        return track_unmodelled(state, instruction, info);
    }
    match holds {
        Some(true) => track_mov(state, memory, instruction),
        Some(false) => {
            let unchanged = operand_value(state, memory, instruction, 0);
            write_operand(state, instruction, unchanged)
        }
        None => {
            let unchanged = operand_value(state, memory, instruction, 0);
            let moved = operand_value(state, memory, instruction, 1);
            write_operand(state, instruction, joined_value(unchanged, moved))
        }
    }
}

fn track_widen(state: &mut MachineState, mnemonic: Mnemonic) -> Option<CellStore> {
    let (source, target, bits) = match mnemonic {
        Mnemonic::Cbw => (Register::AL, Register::AX, 8),
        Mnemonic::Cwde => (Register::AX, Register::EAX, 16),
        Mnemonic::Cdqe => (Register::EAX, Register::RAX, 32),
        Mnemonic::Cwd => (Register::AX, Register::DX, 16),
        Mnemonic::Cdq => (Register::EAX, Register::EDX, 32),
        _ => (Register::RAX, Register::RDX, 64),
    };
    let value = match state.register(source) {
        Value::Const(value) => {
            let shift = 64 - bits;
            let signed = i64::from_ne_bytes((value << shift).to_ne_bytes()) >> shift;
            let widened = u64::from_ne_bytes(signed.to_ne_bytes());
            let into_data = matches!(target, Register::DX | Register::EDX | Register::RDX);
            let result = if into_data {
                0u64.wrapping_sub(widened >> 63)
            } else {
                widened
            };
            let width = u32::try_from(target.size() * 8).unwrap_or(64);
            Value::Const(result & low_mask(width))
        }
        _ => Value::Unknown,
    };
    state.set_register(target, value);
    None
}

fn track_unmodelled(
    state: &mut MachineState,
    instruction: &Instruction,
    info: &mut InstructionInfoFactory,
) -> Option<CellStore> {
    if instruction.rflags_modified() != 0 {
        state.forget_flags();
    }
    clobber_string_destination(state, instruction);
    let stack_step = i64::from(instruction.stack_pointer_increment());
    let used = info.info_options(instruction, InstructionInfoOptions::NO_MEMORY_USAGE);

    let stored = if instruction.op0_kind() == OpKind::Memory
        && matches!(
            used.op0_access(),
            OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite
        ) {
        invalidate_store(state, instruction)
    } else {
        None
    };
    for register in used.used_registers() {
        let writes = matches!(
            register.access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        );
        if !writes {
            continue;
        }
        if register.register().full_register() != Register::RSP {
            state.set_register(register.register().full_register(), Value::Unknown);
        } else if stack_step == 0 {
            state.forget_stack();
        }
    }

    step_stack(state, stack_step);
    stored
}

fn invalidate_store(state: &mut MachineState, ins: &Instruction) -> Option<CellStore> {
    if matches!(
        ins.mnemonic(),
        Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc
    ) && ins.op1_kind() == OpKind::Register
        && stack_relative(state, ins)
    {
        state.clobber_stack(i64::MIN, i64::MAX);
        return None;
    }
    store(state, ins, Value::Unknown)
}

fn step_stack(state: &mut MachineState, bytes: i64) {
    let word = state.word();
    let pushes = if bytes < 0 { -bytes / word } else { 0 };

    for _ in 0..pushes.min(16) {
        state.push(Value::Unknown);
    }
    if bytes > 0 {
        state.move_stack_pointer(bytes);
    }
}
