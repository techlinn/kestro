use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::emulator::exceptions::{DIVIDE_BY_ZERO, INTEGER_OVERFLOW};
use crate::analysis::emulator::execute::Flow;
use crate::analysis::emulator::floating::{
    floating, handles as floating_handles, shift, shift_handles,
};
use crate::analysis::emulator::machine::{CARRY, Machine, OVERFLOW, PARITY, SIGN, ZERO, mask};
use crate::analysis::emulator::packed::{handles as packed_handles, packed};
use crate::analysis::emulator::vector::{handles as vector_handles, vector};

const AUXILIARY: u16 = 0x10;
const DIRECTION: u16 = 0x400;
const FIXED_FLAGS: u64 = 0x202;
const CYCLE_STEP: u64 = 1000;

fn accumulators(bits: u32) -> (Register, Register) {
    match bits {
        8 => (Register::AL, Register::AH),
        16 => (Register::AX, Register::DX),
        32 => (Register::EAX, Register::EDX),
        _ => (Register::RAX, Register::RDX),
    }
}

fn signed(value: u64, bits: u32) -> i128 {
    let value = value & mask(bits);
    if bits < 64 && value >> (bits - 1) & 1 == 1 {
        i128::from(value) - (1i128 << bits)
    } else if bits == 64 {
        i128::from(value.cast_signed())
    } else {
        i128::from(value)
    }
}

fn low(value: u128, bits: u32) -> u64 {
    u64::try_from(value & u128::from(mask(bits))).unwrap_or(0)
}

fn wide_multiply(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 0);
    let (low_register, high_register) = accumulators(bits);
    let source = machine.read(instruction, 0)?;
    let accumulator = machine.get(if bits == 8 {
        Register::AL
    } else {
        low_register
    })?;
    let product = if instruction.mnemonic() == Mnemonic::Mul {
        u128::from(accumulator & mask(bits)) * u128::from(source & mask(bits))
    } else {
        u128::from_ne_bytes((signed(accumulator, bits) * signed(source, bits)).to_ne_bytes())
    };
    let (result_low, result_high) = (low(product, bits), low(product >> bits, bits));
    let spills = if instruction.mnemonic() == Mnemonic::Mul {
        result_high != 0
    } else {
        signed(result_low, bits) != i128::from_ne_bytes(product.to_ne_bytes())
    };
    if bits == 8 {
        machine.set(Register::AX, result_high << 8 | result_low)?;
    } else {
        machine.set(low_register, result_low)?;
        machine.set(high_register, result_high)?;
    }
    machine.set_result_flags(result_low, bits, spills, spills);
    Some(Flow::Next)
}

fn divide(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 0);
    let (low_register, high_register) = accumulators(bits);
    let divisor = machine.read(instruction, 0)? & mask(bits);
    if divisor == 0 {
        machine.raised = Some(DIVIDE_BY_ZERO);
        return None;
    }
    machine.raised = Some(INTEGER_OVERFLOW);
    let dividend = if bits == 8 {
        u128::from(machine.get(Register::AX)?)
    } else {
        u128::from(machine.get(high_register)?) << bits | u128::from(machine.get(low_register)?)
    };
    let (quotient, remainder) = if instruction.mnemonic() == Mnemonic::Div {
        let quotient = dividend / u128::from(divisor);
        (quotient, dividend % u128::from(divisor))
    } else {
        let wide =
            i128::from_ne_bytes((dividend << (128 - 2 * bits)).to_ne_bytes()) >> (128 - 2 * bits);
        let by = signed(divisor, bits);
        let (quotient, remainder) = (wide.checked_div(by)?, wide.checked_rem(by)?);
        let fits = signed(low(u128::from_ne_bytes(quotient.to_ne_bytes()), bits), bits) == quotient;
        fits.then_some(())?;
        (
            u128::from_ne_bytes(quotient.to_ne_bytes()) & u128::from(mask(bits)),
            u128::from_ne_bytes(remainder.to_ne_bytes()),
        )
    };
    (quotient >> bits == 0).then_some(())?;
    machine.raised = None;
    let (quotient, remainder) = (low(quotient, bits), low(remainder, bits));
    if bits == 8 {
        machine.set(Register::AX, remainder << 8 | quotient)?;
    } else {
        machine.set(low_register, quotient)?;
        machine.set(high_register, remainder)?;
    }
    Some(Flow::Next)
}

fn carry_rotate(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 0);
    let limit = if bits == 64 { 0x3f } else { 0x1f };
    let count = u32::try_from(machine.read(instruction, 1)? & limit).ok()? % (bits + 1);
    let mut value = machine.read(instruction, 0)? & mask(bits);
    let mut carry = machine.flag(CARRY);
    for _ in 0..count {
        let (out, incoming) = if instruction.mnemonic() == Mnemonic::Rcl {
            (value >> (bits - 1) & 1 == 1, u64::from(carry))
        } else {
            (value & 1 == 1, u64::from(carry) << (bits - 1))
        };
        value = if instruction.mnemonic() == Mnemonic::Rcl {
            (value << 1 | incoming) & mask(bits)
        } else {
            value >> 1 | incoming
        };
        carry = out;
    }
    machine.flags = (machine.flags & !CARRY) | u16::from(carry);
    if count == 1 {
        let high = value >> (bits - 1);
        let other = if instruction.mnemonic() == Mnemonic::Rcl {
            u64::from(carry)
        } else {
            (value >> (bits - 2)) & 1
        };
        machine.flags = (machine.flags & !OVERFLOW) | (u16::from(high != other) * OVERFLOW);
    }
    machine.write(instruction, 0, value)?;
    Some(Flow::Next)
}

fn double_shift(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 0);
    let limit = if bits == 64 { 0x3f } else { 0x1f };
    let count = u32::try_from(machine.read(instruction, 2)? & limit).ok()?;
    if count == 0 {
        return super::execute::zero_shift(machine, instruction);
    }
    if count > bits {
        return Some(Flow::Next);
    }
    let (value, fill) = (
        machine.read(instruction, 0)? & mask(bits),
        machine.read(instruction, 1)? & mask(bits),
    );
    let joined = if instruction.mnemonic() == Mnemonic::Shld {
        (u128::from(value) << bits | u128::from(fill)) << count >> bits
    } else {
        (u128::from(fill) << bits | u128::from(value)) >> count
    };
    let result = low(joined, bits);
    let carry = if instruction.mnemonic() == Mnemonic::Shld {
        value >> (bits - count) & 1 == 1
    } else {
        value >> (count - 1) & 1 == 1
    };
    machine.set_result_flags(
        result,
        bits,
        carry,
        count == 1 && (value ^ result) >> (bits - 1) != 0,
    );
    machine.write(instruction, 0, result)?;
    Some(Flow::Next)
}

fn bit_test(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 0);
    let raw = machine.read(instruction, 1)?;
    let index = raw % u64::from(bits);
    let bytes = usize::try_from(bits / 8).ok()?;
    let address = if instruction.op0_kind() == OpKind::Memory
        && instruction.op1_kind() == OpKind::Register
    {
        let word = signed(raw, bits).div_euclid(i128::from(bits));
        let offset = i64::try_from(word * i128::from(bits / 8)).ok()?;
        Some(machine.address(instruction, 0)?.wrapping_add_signed(offset) & mask(machine.width()))
    } else {
        None
    };
    let value = match address {
        Some(at) => machine.memory.read(at, bytes)?,
        None => machine.read(instruction, 0)?,
    };
    let bit = 1u64 << index;
    machine.flags = (machine.flags & !CARRY) | if value & bit != 0 { CARRY } else { 0 };
    let changed = match instruction.mnemonic() {
        Mnemonic::Bts => value | bit,
        Mnemonic::Btr => value & !bit,
        Mnemonic::Btc => value ^ bit,
        _ => return Some(Flow::Next),
    };
    if let Some(at) = address {
        machine.memory.write(at, bytes, changed, machine.ip)?;
    } else {
        machine.write(instruction, 0, changed)?;
    }
    Some(Flow::Next)
}

fn bit_scan(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 0);
    let source = machine.read(instruction, 1)? & mask(bits);
    let zero = source == 0;
    let result = match instruction.mnemonic() {
        Mnemonic::Bsf | Mnemonic::Bsr if zero => return Some(set_zero(machine, true)),
        Mnemonic::Bsf | Mnemonic::Tzcnt => source.trailing_zeros().min(bits),
        Mnemonic::Bsr => source.ilog2(),
        Mnemonic::Lzcnt => source.leading_zeros() - (64 - bits),
        _ => source.count_ones(),
    };
    machine.write(instruction, 0, u64::from(result))?;
    let zf = match instruction.mnemonic() {
        Mnemonic::Popcnt => {
            machine.flags = 0;
            zero
        }
        Mnemonic::Bsf | Mnemonic::Bsr => zero,
        _ => {
            machine.flags = (machine.flags & !CARRY) | u16::from(zero);
            result == 0
        }
    };
    Some(set_zero(machine, zf))
}

fn set_zero(machine: &mut Machine<'_>, zero: bool) -> Flow {
    machine.flags = (machine.flags & !ZERO) | if zero { ZERO } else { 0 };
    Flow::Next
}

fn exchange(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 0);
    let (target, source) = (machine.read(instruction, 0)?, machine.read(instruction, 1)?);
    if instruction.mnemonic() == Mnemonic::Xadd {
        let sum = target.wrapping_add(source) & mask(bits);
        let carry = u128::from(target & mask(bits)) + u128::from(source & mask(bits))
            > u128::from(mask(bits));
        let overflow = ((target ^ sum) & (source ^ sum)) >> (bits - 1) & 1 == 1;
        machine.set_result_flags(sum, bits, carry, overflow);
        machine.flags |= u16::try_from((target ^ source ^ sum) & 16).ok()?;
        if instruction.op0_kind() == OpKind::Memory {
            machine.write(instruction, 0, sum)?;
            machine.write(instruction, 1, target)?;
        } else {
            machine.write(instruction, 1, target)?;
            machine.write(instruction, 0, sum)?;
        }
        return Some(Flow::Next);
    }
    let accumulator = accumulators(bits).0;
    let expected = machine.get(accumulator)?;
    let equal = expected & mask(bits) == target & mask(bits);
    let difference = expected.wrapping_sub(target) & mask(bits);
    machine.set_result_flags(
        difference,
        bits,
        (expected & mask(bits)) < (target & mask(bits)),
        ((expected ^ target) & (expected ^ difference)) >> (bits - 1) & 1 != 0,
    );
    machine.flags |= u16::try_from((expected ^ target ^ difference) & 16).ok()?;
    if equal {
        machine.write(instruction, 0, source)?;
    } else {
        machine.set(accumulator, target)?;
    }
    Some(Flow::Next)
}

fn flag_word(machine: &Machine<'_>) -> u64 {
    let direction = if machine.backwards { DIRECTION } else { 0 };
    u64::from(machine.flags | direction) | FIXED_FLAGS
}

fn flag_moves(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let kept = CARRY | PARITY | AUXILIARY | ZERO | SIGN | OVERFLOW;
    match instruction.mnemonic() {
        Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq => {
            machine.push_bytes(
                flag_word(machine),
                instruction
                    .stack_pointer_increment()
                    .unsigned_abs()
                    .try_into()
                    .ok()?,
            )?;
        }
        Mnemonic::Popf | Mnemonic::Popfd | Mnemonic::Popfq => {
            let word = machine.pop_bytes(instruction.stack_pointer_increment().try_into().ok()?)?;
            machine.flags = u16::try_from(word & u64::from(kept)).ok()?;
            machine.backwards = word & u64::from(DIRECTION) != 0;
        }
        Mnemonic::Lahf => machine.set(Register::AH, flag_word(machine) & 0xff)?,
        Mnemonic::Sahf => {
            let byte = u16::try_from(machine.get(Register::AH)? & 0xd5).ok()?;
            machine.flags = (machine.flags & 0xff00) | byte;
        }
        Mnemonic::Cmc => machine.flags ^= CARRY,
        _ => return None,
    }
    Some(Flow::Next)
}

fn conversions(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    match instruction.mnemonic() {
        Mnemonic::Cbw => {
            let value = signed(machine.get(Register::AL)?, 8);
            machine.set(
                Register::AX,
                low(u128::from_ne_bytes(value.to_ne_bytes()), 16),
            )?;
        }
        Mnemonic::Cwd => {
            let negative = machine.get(Register::AX)? >> 15 & 1 == 1;
            machine.set(Register::DX, if negative { 0xffff } else { 0 })?;
        }
        Mnemonic::Xlatb => {
            let table = if machine.width() == 64 {
                Register::RBX
            } else {
                Register::EBX
            };
            let at = machine.get(table)?.wrapping_add(machine.get(Register::AL)?);
            let value = machine.memory.read(at & mask(machine.width()), 1)?;
            machine.set(Register::AL, value)?;
        }
        _ => return None,
    }
    Some(Flow::Next)
}

fn swapped_move(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 0);
    let value = machine.read(instruction, 1)?.swap_bytes() >> (64 - bits);
    machine.write(instruction, 0, value)?;
    Some(Flow::Next)
}

fn processor(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    match instruction.mnemonic() {
        Mnemonic::Rdtsc | Mnemonic::Rdtscp => {
            machine.cycles += CYCLE_STEP;
            machine.set(Register::EAX, machine.cycles & mask(32))?;
            machine.set(Register::EDX, machine.cycles >> 32)?;
            if instruction.mnemonic() == Mnemonic::Rdtscp {
                machine.set(Register::ECX, 0)?;
            }
        }
        Mnemonic::Stmxcsr => machine.write(instruction, 0, u64::from(machine.mxcsr))?,
        Mnemonic::Ldmxcsr => machine.mxcsr = u32::try_from(machine.read(instruction, 0)?).ok()?,
        Mnemonic::Xgetbv => {
            machine.set(Register::EAX, 0)?;
            machine.set(Register::EDX, 0)?;
        }
        Mnemonic::Cpuid => {
            let leaf = machine.get(Register::EAX)?;
            let values: [u64; 4] = match leaf {
                0 => [0xd, 0x756e_6547, 0x6c65_746e, 0x4965_6e69],
                1 => [0x0009_06ea, 0x0010_0800, 0, 0xbfeb_fbff],
                0x8000_0000 => [0x8000_0008, 0, 0, 0],
                _ => [0; 4],
            };
            let registers = [Register::EAX, Register::EBX, Register::ECX, Register::EDX];
            for (register, value) in registers.into_iter().zip(values) {
                machine.set(register, value)?;
            }
        }
        _ => return None,
    }
    Some(Flow::Next)
}

fn quiet(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Wait
            | Mnemonic::Pause
            | Mnemonic::Lfence
            | Mnemonic::Mfence
            | Mnemonic::Sfence
            | Mnemonic::Prefetchnta
            | Mnemonic::Prefetcht0
            | Mnemonic::Prefetcht1
            | Mnemonic::Prefetcht2
            | Mnemonic::Prefetchw
    )
}

fn flag_move(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Pushf
            | Mnemonic::Pushfd
            | Mnemonic::Pushfq
            | Mnemonic::Popf
            | Mnemonic::Popfd
            | Mnemonic::Popfq
            | Mnemonic::Lahf
            | Mnemonic::Sahf
            | Mnemonic::Cmc
    )
}

pub(super) fn handles(mnemonic: Mnemonic) -> bool {
    let arithmetic = matches!(
        mnemonic,
        Mnemonic::Mul
            | Mnemonic::Imul
            | Mnemonic::Div
            | Mnemonic::Idiv
            | Mnemonic::Rcl
            | Mnemonic::Rcr
            | Mnemonic::Shld
            | Mnemonic::Shrd
            | Mnemonic::Bt
            | Mnemonic::Bts
            | Mnemonic::Btr
            | Mnemonic::Btc
            | Mnemonic::Bsf
            | Mnemonic::Bsr
            | Mnemonic::Tzcnt
            | Mnemonic::Lzcnt
            | Mnemonic::Popcnt
            | Mnemonic::Xadd
            | Mnemonic::Cmpxchg
            | Mnemonic::Cbw
            | Mnemonic::Cwd
            | Mnemonic::Xlatb
            | Mnemonic::Rdtsc
            | Mnemonic::Rdtscp
            | Mnemonic::Movbe
            | Mnemonic::Cpuid
            | Mnemonic::Xgetbv
            | Mnemonic::Stmxcsr
            | Mnemonic::Ldmxcsr
    );
    arithmetic
        || quiet(mnemonic)
        || flag_move(mnemonic)
        || vector_handles(mnemonic)
        || packed_handles(mnemonic)
        || floating_handles(mnemonic)
        || shift_handles(mnemonic)
}

pub(super) fn extended(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    match instruction.mnemonic() {
        Mnemonic::Mul | Mnemonic::Imul => wide_multiply(machine, instruction),
        Mnemonic::Div | Mnemonic::Idiv => divide(machine, instruction),
        Mnemonic::Rcl | Mnemonic::Rcr => carry_rotate(machine, instruction),
        Mnemonic::Shld | Mnemonic::Shrd => double_shift(machine, instruction),
        Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc => {
            bit_test(machine, instruction)
        }
        Mnemonic::Bsf | Mnemonic::Bsr | Mnemonic::Tzcnt | Mnemonic::Lzcnt | Mnemonic::Popcnt => {
            bit_scan(machine, instruction)
        }
        Mnemonic::Xadd | Mnemonic::Cmpxchg => exchange(machine, instruction),
        Mnemonic::Cbw | Mnemonic::Cwd | Mnemonic::Xlatb => conversions(machine, instruction),
        Mnemonic::Rdtsc
        | Mnemonic::Rdtscp
        | Mnemonic::Cpuid
        | Mnemonic::Xgetbv
        | Mnemonic::Ldmxcsr
        | Mnemonic::Stmxcsr => processor(machine, instruction),
        Mnemonic::Movbe => swapped_move(machine, instruction),
        mnemonic if quiet(mnemonic) => Some(Flow::Next),
        mnemonic if packed_handles(mnemonic) => packed(machine, instruction),
        mnemonic if floating_handles(mnemonic) => floating(machine, instruction),
        mnemonic if shift_handles(mnemonic) => shift(machine, instruction),
        mnemonic if flag_move(mnemonic) => flag_moves(machine, instruction),
        _ => vector(machine, instruction),
    }
}
