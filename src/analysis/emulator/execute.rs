use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::emulator::Halt;
use crate::analysis::emulator::exceptions::{
    ACCESS_VIOLATION, BREAKPOINT, ILLEGAL_INSTRUCTION, SINGLE_STEP,
};
use crate::analysis::emulator::extended::{extended, handles};
use crate::analysis::emulator::machine::{CARRY, Machine, OVERFLOW, mask};
use crate::analysis::emulator::x87;

const MOST_ROUNDS: u64 = 0x100_0000;
const FAST_FAIL: u8 = 0x29;

#[derive(Clone, Copy)]
pub(super) enum Flow {
    Next,
    Jump(u64),
    Call(u64),
}

fn sign(value: u64, bits: u32) -> bool {
    value >> (bits - 1) & 1 == 1
}

fn signed(value: u64, bits: u32) -> i128 {
    let value = value & mask(bits);
    if sign(value, bits) {
        i128::from(value) - (1i128 << bits)
    } else {
        i128::from(value)
    }
}

fn add_flags(machine: &mut Machine<'_>, a: u64, b: u64, carry_in: u64, bits: u32) -> u64 {
    let wide = u128::from(a & mask(bits)) + u128::from(b & mask(bits)) + u128::from(carry_in);
    let result = u64::try_from(wide & u128::from(mask(bits))).unwrap_or(0);
    let carry = wide >> bits != 0;
    let overflow = sign((a ^ result) & (b ^ result), bits);
    machine.set_result_flags(result, bits, carry, overflow);
    machine.flags |= u16::try_from((a ^ b ^ result) & 16)
        .ok()
        .unwrap_or_default();
    result
}

fn sub_flags(machine: &mut Machine<'_>, a: u64, b: u64, borrow: u64, bits: u32) -> u64 {
    let (a, b) = (a & mask(bits), b & mask(bits));
    let result = a.wrapping_sub(b).wrapping_sub(borrow) & mask(bits);
    let carry = u128::from(a) < u128::from(b) + u128::from(borrow);
    let overflow = sign((a ^ b) & (a ^ result), bits);
    machine.set_result_flags(result, bits, carry, overflow);
    machine.flags |= u16::try_from((a ^ b ^ result) & 16)
        .ok()
        .unwrap_or_default();
    result
}

fn arithmetic(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 0);
    let a = machine.read(instruction, 0)?;
    let b = machine.read(instruction, 1)?;
    let carry = u64::from(machine.flag(CARRY));
    let result = match instruction.mnemonic() {
        Mnemonic::Add => add_flags(machine, a, b, 0, bits),
        Mnemonic::Adc => add_flags(machine, a, b, carry, bits),
        Mnemonic::Sub | Mnemonic::Cmp => sub_flags(machine, a, b, 0, bits),
        Mnemonic::Sbb => sub_flags(machine, a, b, carry, bits),
        Mnemonic::And | Mnemonic::Test => a & b,
        Mnemonic::Or => a | b,
        Mnemonic::Xor => a ^ b,
        _ => return None,
    };
    if matches!(
        instruction.mnemonic(),
        Mnemonic::And | Mnemonic::Test | Mnemonic::Or | Mnemonic::Xor
    ) {
        machine.set_result_flags(result, bits, false, false);
    }
    if !matches!(instruction.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
        machine.write(instruction, 0, result)?;
    }
    Some(Flow::Next)
}

fn unary(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 0);
    let value = machine.read(instruction, 0)?;
    let kept = machine.flags & CARRY;
    let result = match instruction.mnemonic() {
        Mnemonic::Not => !value & mask(bits),
        Mnemonic::Neg => {
            let result = sub_flags(machine, 0, value, 0, bits);
            machine.flags = (machine.flags & !CARRY) | if value == 0 { 0 } else { CARRY };
            result
        }
        Mnemonic::Inc => add_flags(machine, value, 1, 0, bits),
        Mnemonic::Dec => sub_flags(machine, value, 1, 0, bits),
        Mnemonic::Bswap if bits == 32 => u64::from(u32::try_from(value).ok()?.swap_bytes()),
        Mnemonic::Bswap => value.swap_bytes(),
        _ => return None,
    };
    if matches!(instruction.mnemonic(), Mnemonic::Inc | Mnemonic::Dec) {
        machine.flags = (machine.flags & !CARRY) | kept;
    }
    machine.write(instruction, 0, result)?;
    Some(Flow::Next)
}

fn shifted(mnemonic: Mnemonic, value: u64, count: u32, bits: u32) -> Option<(u64, bool)> {
    let value = value & mask(bits);
    let out = |bit: u32| value >> bit & 1 == 1;
    Some(match mnemonic {
        Mnemonic::Shl | Mnemonic::Sal => (value << count & mask(bits), out(bits - count)),
        Mnemonic::Shr => (value >> count, out(count - 1)),
        Mnemonic::Sar => {
            let fill = if sign(value, bits) {
                mask(bits) << (bits - count)
            } else {
                0
            };
            ((value >> count | fill) & mask(bits), out(count - 1))
        }
        Mnemonic::Rol => {
            let count = count % bits;
            let result = (value << count | value >> ((bits - count) % bits)) & mask(bits);
            (result, result & 1 == 1)
        }
        Mnemonic::Ror => {
            let count = count % bits;
            let result = (value >> count | value << ((bits - count) % bits)) & mask(bits);
            (result, sign(result, bits))
        }
        _ => return None,
    })
}

pub(super) fn zero_shift(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    if instruction.op0_register().size() == 4 {
        let value = machine.read(instruction, 0)?;
        machine.write(instruction, 0, value)?;
    }
    Some(Flow::Next)
}

fn shift(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 0);
    let limit = if bits == 64 { 0x3f } else { 0x1f };
    let count = u32::try_from(machine.read(instruction, 1)? & limit).ok()?;
    if count == 0 {
        return zero_shift(machine, instruction);
    }
    let value = machine.read(instruction, 0)?;
    if count > bits && matches!(instruction.mnemonic(), Mnemonic::Shl | Mnemonic::Shr) {
        machine.set_result_flags(0, bits, false, false);
        machine.write(instruction, 0, 0)?;
        return Some(Flow::Next);
    }
    let (result, carry) = shifted(instruction.mnemonic(), value, count.min(bits), bits)?;
    let overflow = count == 1
        && match instruction.mnemonic() {
            Mnemonic::Shr => sign(value, bits),
            Mnemonic::Sar => false,
            Mnemonic::Ror => sign(result, bits) != sign(result << 1, bits),
            _ => sign(result, bits) != carry,
        };
    let rotate = matches!(instruction.mnemonic(), Mnemonic::Rol | Mnemonic::Ror);
    if rotate {
        let others = machine.flags & !(CARRY | OVERFLOW);
        machine.flags = others | u16::from(carry) | (u16::from(overflow) * OVERFLOW);
    } else {
        machine.set_result_flags(result, bits, carry, overflow);
    }
    machine.write(instruction, 0, result)?;
    Some(Flow::Next)
}

fn multiply(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    if instruction.op_count() < 2 {
        return None;
    }
    let bits = Machine::operand_bits(instruction, 0);
    let final_operand = instruction.op_count() - 1;
    let left = signed(machine.read(instruction, final_operand - 1)?, bits);
    let right = signed(machine.read(instruction, final_operand)?, bits);
    let product = left.wrapping_mul(right);
    let result = u64::try_from(product & i128::from(mask(bits))).ok()?;
    let truncated = signed(result, bits) != product;
    machine.set_result_flags(result, bits, truncated, truncated);
    machine.write(instruction, 0, result)?;
    Some(Flow::Next)
}

fn moves(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let source_bits = Machine::operand_bits(instruction, 1);
    let value = match instruction.mnemonic() {
        Mnemonic::Lea => machine.address(instruction, 1)?,
        Mnemonic::Movsx | Mnemonic::Movsxd => {
            u64::try_from(signed(machine.read(instruction, 1)?, source_bits) & i128::from(u64::MAX))
                .ok()?
        }
        Mnemonic::Xchg => {
            let other = machine.read(instruction, 0)?;
            let value = machine.read(instruction, 1)?;
            machine.write(instruction, 0, value)?;
            machine.write(instruction, 1, other)?;
            return Some(Flow::Next);
        }
        _ => machine.read(instruction, 1)?,
    };
    machine.write(instruction, 0, value)?;
    Some(Flow::Next)
}

fn conditional(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let holds = machine.holds(instruction.condition_code());
    match instruction.mnemonic() {
        _ if instruction.is_jcc_short_or_near() => Some(if holds {
            Flow::Jump(instruction.near_branch_target())
        } else {
            Flow::Next
        }),
        _ if instruction.op_count() == 1 => {
            machine.write(instruction, 0, u64::from(holds))?;
            Some(Flow::Next)
        }
        _ if holds => moves(machine, instruction),
        _ => {
            let value = machine.read(instruction, 0)?;
            machine.write(instruction, 0, value)?;
            Some(Flow::Next)
        }
    }
}

fn counter(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let register = match instruction.mnemonic() {
        Mnemonic::Jecxz => Register::ECX,
        Mnemonic::Jrcxz => Register::RCX,
        Mnemonic::Jcxz => Register::CX,
        _ => iced_x86::InstructionInfoFactory::new()
            .info(instruction)
            .used_registers()
            .iter()
            .map(iced_x86::UsedRegister::register)
            .find(|r| r.full_register() == Register::RCX)?,
    };
    let mut count = machine.get(register)?;
    if !matches!(
        instruction.mnemonic(),
        Mnemonic::Jecxz | Mnemonic::Jrcxz | Mnemonic::Jcxz
    ) {
        count = count.wrapping_sub(1) & mask(u32::try_from(register.size() * 8).ok()?);
        machine.set(register, count)?;
    }
    let zero = machine.holds(iced_x86::ConditionCode::e);
    let taken = match instruction.mnemonic() {
        Mnemonic::Loop => count != 0,
        Mnemonic::Loope => count != 0 && zero,
        Mnemonic::Loopne => count != 0 && !zero,
        _ => count == 0,
    };
    Some(if taken {
        Flow::Jump(instruction.near_branch_target())
    } else {
        Flow::Next
    })
}

fn string(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 0).max(Machine::operand_bits(instruction, 1));
    let len = u64::from(bits / 8);
    let step = if machine.backwards {
        len.wrapping_neg()
    } else {
        len
    };
    let repeats = instruction.has_rep_prefix() || instruction.has_repne_prefix();
    let (si, di, cx) = match [instruction.op0_kind(), instruction.op1_kind()] {
        [OpKind::MemoryESRDI | OpKind::MemorySegRSI, _]
        | [_, OpKind::MemorySegRSI | OpKind::MemoryESRDI] => {
            (Register::RSI, Register::RDI, Register::RCX)
        }
        [OpKind::MemoryESEDI | OpKind::MemorySegESI, _]
        | [_, OpKind::MemorySegESI | OpKind::MemoryESEDI] => {
            (Register::ESI, Register::EDI, Register::ECX)
        }
        _ => (Register::SI, Register::DI, Register::CX),
    };
    let mut rounds = if repeats { machine.get(cx)? } else { 1 };
    if rounds == 0 {
        machine.set(cx, 0)?;
    }
    let searches = compares(instruction.mnemonic());
    if rounds > MOST_ROUNDS && !searches {
        machine.halt = Some(Halt::Repeats(rounds));
        return None;
    }
    let mut left = MOST_ROUNDS;
    while rounds > 0 {
        left = left.checked_sub(1)?;
        string_once(machine, instruction.mnemonic(), si, di, bits)?;
        let (source, target) = movement(instruction.mnemonic());
        if source != 0 {
            machine.set(si, machine.get(si)?.wrapping_add(step))?;
        }
        if target != 0 {
            machine.set(di, machine.get(di)?.wrapping_add(step))?;
        }
        rounds -= 1;
        if repeats {
            machine.set(cx, rounds)?;
        }
        if repeats && searches && stops(machine, instruction) {
            break;
        }
    }
    Some(Flow::Next)
}

fn movement(mnemonic: Mnemonic) -> (u64, u64) {
    match mnemonic {
        Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq => (1, 0),
        Mnemonic::Movsb
        | Mnemonic::Movsw
        | Mnemonic::Movsd
        | Mnemonic::Movsq
        | Mnemonic::Cmpsb
        | Mnemonic::Cmpsw
        | Mnemonic::Cmpsd
        | Mnemonic::Cmpsq => (1, 1),
        _ => (0, 1),
    }
}

fn compares(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Scasb
            | Mnemonic::Scasw
            | Mnemonic::Scasd
            | Mnemonic::Scasq
            | Mnemonic::Cmpsb
            | Mnemonic::Cmpsw
            | Mnemonic::Cmpsd
            | Mnemonic::Cmpsq
    )
}

fn stops(machine: &Machine<'_>, instruction: &Instruction) -> bool {
    let equal = machine.holds(iced_x86::ConditionCode::e);
    if instruction.has_repne_prefix() {
        equal
    } else {
        !equal
    }
}

fn string_once(
    machine: &mut Machine<'_>,
    mnemonic: Mnemonic,
    si: Register,
    di: Register,
    bits: u32,
) -> Option<()> {
    let len = usize::try_from(bits / 8).ok()?;
    let accumulator = match bits {
        8 => Register::AL,
        16 => Register::AX,
        32 => Register::EAX,
        _ => Register::RAX,
    };
    let (source, target) = (machine.get(si)?, machine.get(di)?);
    let ip = machine.ip;
    match mnemonic {
        Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq => {
            let value = machine.get(accumulator)?;
            machine.memory.write(target, len, value, ip)
        }
        Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq => {
            let value = machine.memory.read(source, len)?;
            machine.set(accumulator, value)
        }
        Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq => {
            let value = machine.memory.read(source, len)?;
            machine.memory.write(target, len, value, ip)
        }
        Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd | Mnemonic::Scasq => {
            let value = machine.memory.read(target, len)?;
            let accumulator = machine.get(accumulator)?;
            sub_flags(machine, accumulator, value, 0, bits);
            Some(())
        }
        Mnemonic::Cmpsb | Mnemonic::Cmpsw | Mnemonic::Cmpsd | Mnemonic::Cmpsq => {
            let left = machine.memory.read(source, len)?;
            let right = machine.memory.read(target, len)?;
            sub_flags(machine, left, right, 0, bits);
            Some(())
        }
        _ => None,
    }
}

fn push_all(machine: &mut Machine<'_>) -> Option<()> {
    let saved = machine.registers;
    for value in &saved[..8] {
        machine.push(value & mask(32))?;
    }
    Some(())
}

fn pop_all(machine: &mut Machine<'_>) -> Option<()> {
    for index in [7, 6, 5, 4, 3, 2, 1, 0] {
        let value = machine.pop()?;
        if index != 4 {
            machine.registers[index] = value;
        }
    }
    Some(())
}

fn stack(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    match instruction.mnemonic() {
        Mnemonic::Push => {
            let value = machine.read(instruction, 0)?;
            machine.push_bytes(
                value,
                instruction
                    .stack_pointer_increment()
                    .unsigned_abs()
                    .try_into()
                    .ok()?,
            )?;
        }
        Mnemonic::Pop => {
            let value =
                machine.pop_bytes(instruction.stack_pointer_increment().try_into().ok()?)?;
            machine.write(instruction, 0, value)?;
        }
        Mnemonic::Leave => {
            let frame = if machine.width() == 64 {
                Register::RBP
            } else {
                Register::EBP
            };
            machine.registers[4] = machine.get(frame)?;
            let value = machine.pop()?;
            machine.set(frame, value)?;
        }
        Mnemonic::Pushad => push_all(machine)?,
        Mnemonic::Popad => pop_all(machine)?,
        _ => return None,
    }
    Some(Flow::Next)
}

fn transfer(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let target = || -> Option<u64> {
        match instruction.op0_kind() {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                Some(instruction.near_branch_target())
            }
            _ => machine.read(instruction, 0),
        }
    };
    match instruction.mnemonic() {
        Mnemonic::Jmp => Some(Flow::Jump(target()?)),
        Mnemonic::Call => Some(Flow::Call(target()?)),
        Mnemonic::Ret => {
            let to = machine.pop()?;
            let extra = u64::from(instruction.immediate16());
            machine.registers[4] = machine.registers[4].wrapping_add(extra);
            Some(Flow::Jump(to))
        }
        _ => None,
    }
}

fn widen(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    match instruction.mnemonic() {
        Mnemonic::Cdq => {
            let high = if sign(machine.get(Register::EAX)?, 32) {
                mask(32)
            } else {
                0
            };
            machine.set(Register::EDX, high)?;
        }
        Mnemonic::Cqo => {
            let high = if sign(machine.get(Register::RAX)?, 64) {
                u64::MAX
            } else {
                0
            };
            machine.set(Register::RDX, high)?;
        }
        Mnemonic::Cwde => {
            let value = signed(machine.get(Register::AX)?, 16) & i128::from(mask(32));
            machine.set(Register::EAX, u64::try_from(value).ok()?)?;
        }
        Mnemonic::Cdqe => {
            let value = signed(machine.get(Register::EAX)?, 32) & i128::from(u64::MAX);
            machine.set(Register::RAX, u64::try_from(value).ok()?)?;
        }
        _ => return None,
    }
    Some(Flow::Next)
}

fn single_flag(machine: &mut Machine<'_>, mnemonic: Mnemonic) {
    match mnemonic {
        Mnemonic::Cld | Mnemonic::Std => machine.backwards = mnemonic == Mnemonic::Std,
        Mnemonic::Clc => machine.flags &= !CARRY,
        Mnemonic::Stc => machine.flags |= CARRY,
        _ => {}
    }
}

// the environment holds the last x87 instruction pointer 12 bytes in
fn store_environment(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<()> {
    let address = machine.address(instruction, 0)?;
    let short = instruction.memory_size().size() == 14;
    let stride = if short { 2 } else { 4 };
    let (control, status, tags) = x87::environment(machine)?;
    let values = [
        u64::from(control),
        status,
        u64::from(tags),
        machine.x87_ip,
        0,
        0,
        0,
    ];
    for (i, value) in (0u64..).zip(values) {
        machine.memory.write(
            address.wrapping_add(i * stride),
            usize::try_from(stride).ok()?,
            value,
            machine.ip,
        )?;
    }
    x87::mask_exceptions(machine);
    Some(())
}

fn x87(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let mnemonic = instruction.mnemonic();
    if matches!(mnemonic, Mnemonic::Fnstenv | Mnemonic::Fstenv) {
        store_environment(machine, instruction)?;
        return Some(Flow::Next);
    }
    if !x87::is_control(mnemonic) {
        machine.x87_ip = instruction.ip();
    }
    if x87::step(machine, instruction).is_none() {
        if machine.memory.fault.get().is_some() {
            return None;
        }
        if x87::reaches_out(instruction) {
            let name = format!("{mnemonic:?}").to_lowercase();
            machine.halt = Some(Halt::Floating(name));
            return None;
        }
        machine.fpu.forget();
    }
    Some(Flow::Next)
}

fn interrupt(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    if instruction.mnemonic() == Mnemonic::Int && instruction.immediate8() == FAST_FAIL {
        machine.halt = Some(Halt::Exited("int 0x29".to_string()));
        return None;
    }
    machine.raised = match instruction.mnemonic() {
        Mnemonic::Int3 => Some(BREAKPOINT),
        Mnemonic::Int1 => Some(SINGLE_STEP),
        Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2 => Some(ILLEGAL_INSTRUCTION),
        Mnemonic::Int if machine.system_v => Some(ACCESS_VIOLATION),
        _ => return unsupported(machine, instruction.mnemonic()),
    };
    None
}

fn unsupported(machine: &mut Machine<'_>, mnemonic: Mnemonic) -> Option<Flow> {
    machine.halt = Some(Halt::Unsupported(format!("{mnemonic:?}").to_lowercase()));
    None
}

pub(super) fn execute(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    if (Mnemonic::F2xm1..=Mnemonic::Fyl2xp1).contains(&instruction.mnemonic()) {
        return x87(machine, instruction);
    }
    match instruction.mnemonic() {
        Mnemonic::Add
        | Mnemonic::Adc
        | Mnemonic::Sub
        | Mnemonic::Sbb
        | Mnemonic::Cmp
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Xor
        | Mnemonic::Test => arithmetic(machine, instruction),
        Mnemonic::Not | Mnemonic::Neg | Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Bswap => {
            unary(machine, instruction)
        }
        Mnemonic::Shl
        | Mnemonic::Sal
        | Mnemonic::Shr
        | Mnemonic::Sar
        | Mnemonic::Rol
        | Mnemonic::Ror => shift(machine, instruction),
        Mnemonic::Imul if instruction.op_count() > 1 => multiply(machine, instruction),
        Mnemonic::Mov
        | Mnemonic::Movzx
        | Mnemonic::Movsx
        | Mnemonic::Movsxd
        | Mnemonic::Lea
        | Mnemonic::Xchg => moves(machine, instruction),
        Mnemonic::Loop
        | Mnemonic::Loope
        | Mnemonic::Loopne
        | Mnemonic::Jecxz
        | Mnemonic::Jrcxz
        | Mnemonic::Jcxz => counter(machine, instruction),
        _ => control(machine, instruction),
    }
}

fn control(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    match instruction.mnemonic() {
        Mnemonic::Push | Mnemonic::Pop | Mnemonic::Leave | Mnemonic::Pushad | Mnemonic::Popad => {
            stack(machine, instruction)
        }
        Mnemonic::Jmp | Mnemonic::Call | Mnemonic::Ret => transfer(machine, instruction),
        Mnemonic::Int
        | Mnemonic::Int3
        | Mnemonic::Int1
        | Mnemonic::Into
        | Mnemonic::Ud0
        | Mnemonic::Ud1
        | Mnemonic::Ud2 => interrupt(machine, instruction),
        Mnemonic::Cdq | Mnemonic::Cqo | Mnemonic::Cwde | Mnemonic::Cdqe => {
            widen(machine, instruction)
        }
        Mnemonic::Cld
        | Mnemonic::Std
        | Mnemonic::Clc
        | Mnemonic::Stc
        | Mnemonic::Nop
        | Mnemonic::Endbr64
        | Mnemonic::Endbr32 => {
            single_flag(machine, instruction.mnemonic());
            Some(Flow::Next)
        }
        _ if instruction.condition_code() != iced_x86::ConditionCode::None => {
            conditional(machine, instruction)
        }
        _ if instruction.is_string_instruction() => string(machine, instruction),
        mnemonic if handles(mnemonic) => extended(machine, instruction),
        mnemonic => unsupported(machine, mnemonic),
    }
}
