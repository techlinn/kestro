use iced_x86::{Instruction, Mnemonic, OpKind};

use crate::analysis::emulator::execute::Flow;
use crate::analysis::emulator::machine::{Machine, mask};
use crate::analysis::emulator::vector::{lane, read, write};

const LOW_HALF: u128 = u128::MAX >> 64;
const INDEFINITE_32: u64 = 0x8000_0000;
const INDEFINITE_64: u64 = 0x8000_0000_0000_0000;

pub(super) fn handles(mnemonic: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        mnemonic,
        M::Movss
            | M::Movsd
            | M::Movlps
            | M::Movlpd
            | M::Movhps
            | M::Movhpd
            | M::Paddb
            | M::Paddw
            | M::Paddd
            | M::Paddq
            | M::Psubb
            | M::Psubw
            | M::Psubd
            | M::Psubq
            | M::Pcmpeqb
            | M::Pcmpeqw
            | M::Pcmpeqd
            | M::Pmovmskb
            | M::Cvtsi2sd
            | M::Cvttsd2si
            | M::Cvtsd2si
            | M::Cvttss2si
            | M::Cvtss2si
    )
}

fn source_bytes(instruction: &Instruction) -> usize {
    match instruction.op1_kind() {
        OpKind::Memory => instruction.memory_size().size(),
        _ => 16,
    }
}

fn to_vector(instruction: &Instruction) -> bool {
    instruction.op0_kind() == OpKind::Register && lane(instruction.op0_register()).is_some()
}

fn partial_move(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    use Mnemonic as M;
    let mnemonic = instruction.mnemonic();
    let high = matches!(mnemonic, M::Movhps | M::Movhpd);
    let bytes = if mnemonic == M::Movss { 4 } else { 8 };
    let kept = (1u128 << (bytes * 8)) - 1;
    let source = read(machine, instruction, 1, source_bytes(instruction))?;
    if !to_vector(instruction) {
        let value = if high { source >> 64 } else { source & kept };
        return write(machine, instruction, value, bytes).map(|()| Flow::Next);
    }
    let target = read(machine, instruction, 0, 16)?;
    let from_memory = instruction.op1_kind() == OpKind::Memory;
    let value = match (high, matches!(mnemonic, M::Movss | M::Movsd) && from_memory) {
        (true, _) => (target & LOW_HALF) | (source & LOW_HALF) << 64,
        (false, true) => source & kept,
        (false, false) => (target & !kept) | (source & kept),
    };
    write(machine, instruction, value, 16).map(|()| Flow::Next)
}

fn lanes(a: u128, b: u128, width: u32, operation: fn(u128, u128) -> u128) -> u128 {
    let lane_mask = if width == 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    };
    (0..128 / width).fold(0u128, |result, index| {
        let shift = index * width;
        let value = operation(a >> shift & lane_mask, b >> shift & lane_mask) & lane_mask;
        result | value << shift
    })
}

fn wrapping_add(a: u128, b: u128) -> u128 {
    a.wrapping_add(b)
}

fn wrapping_sub(a: u128, b: u128) -> u128 {
    a.wrapping_sub(b)
}

fn equal(a: u128, b: u128) -> u128 {
    if a == b { u128::MAX } else { 0 }
}

fn lanewise(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    use Mnemonic as M;
    let (width, operation): (u32, fn(u128, u128) -> u128) = match instruction.mnemonic() {
        M::Paddb => (8, wrapping_add),
        M::Paddw => (16, wrapping_add),
        M::Paddd => (32, wrapping_add),
        M::Paddq => (64, wrapping_add),
        M::Psubb => (8, wrapping_sub),
        M::Psubw => (16, wrapping_sub),
        M::Psubd => (32, wrapping_sub),
        M::Psubq => (64, wrapping_sub),
        M::Pcmpeqb => (8, equal),
        M::Pcmpeqw => (16, equal),
        _ => (32, equal),
    };
    to_vector(instruction).then_some(())?;
    let left = read(machine, instruction, 0, 16)?;
    let right = read(machine, instruction, 1, 16)?;
    write(
        machine,
        instruction,
        lanes(left, right, width, operation),
        16,
    )
    .map(|()| Flow::Next)
}

fn byte_signs(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let source = read(machine, instruction, 1, 16)?;
    let signs = (0..16u32).fold(0u64, |result, index| {
        result | u64::from(source >> (index * 8 + 7) & 1 == 1) << index
    });
    machine.set(instruction.op0_register(), signs)?;
    Some(Flow::Next)
}

#[expect(
    clippy::cast_precision_loss,
    reason = "a 64-bit integer rounds to the nearest double, as the instruction does"
)]
fn integer_to_double(value: i64) -> f64 {
    value as f64
}

fn to_double(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let bits = Machine::operand_bits(instruction, 1);
    let raw = machine.read(instruction, 1)?;
    let shift = 64 - bits;
    let signed = i64::from_ne_bytes((raw << shift).to_ne_bytes()) >> shift;
    let double = match i32::try_from(signed) {
        Ok(small) => f64::from(small),
        Err(_) => integer_to_double(signed),
    };
    let target = read(machine, instruction, 0, 16)?;
    let value = (target & !LOW_HALF) | u128::from(double.to_bits());
    write(machine, instruction, value, 16).map(|()| Flow::Next)
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "the whole value was checked to fit the integer before the cast"
)]
fn whole_to_integer(whole: f64, bits: u32) -> Option<u64> {
    let limit = if bits == 64 {
        2f64.powi(63)
    } else {
        2f64.powi(31)
    };
    let fits = whole >= -limit && whole < limit;
    fits.then(|| u64::from_ne_bytes((whole as i64).to_ne_bytes()) & mask(bits))
}

fn to_integer(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    use Mnemonic as M;
    let bytes = source_bytes(instruction).min(8);
    let source = u64::try_from(read(machine, instruction, 1, bytes)? & LOW_HALF).ok()?;
    let value = if matches!(instruction.mnemonic(), M::Cvttss2si | M::Cvtss2si) {
        f64::from(f32::from_bits(u32::try_from(source & mask(32)).ok()?))
    } else {
        f64::from_bits(source)
    };
    let whole = match instruction.mnemonic() {
        M::Cvtsd2si | M::Cvtss2si => match (machine.mxcsr >> 13) & 3 {
            1 => value.floor(),
            2 => value.ceil(),
            3 => value.trunc(),
            _ => value.round_ties_even(),
        },
        _ => value.trunc(),
    };
    let bits = Machine::operand_bits(instruction, 0);
    let indefinite = if bits == 64 {
        INDEFINITE_64
    } else {
        INDEFINITE_32
    };
    let result = whole_to_integer(whole, bits).unwrap_or(indefinite);
    machine.set(instruction.op0_register(), result)?;
    Some(Flow::Next)
}

pub(super) fn packed(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    use Mnemonic as M;
    match instruction.mnemonic() {
        M::Movss | M::Movsd | M::Movlps | M::Movlpd | M::Movhps | M::Movhpd => {
            partial_move(machine, instruction)
        }
        M::Pmovmskb => byte_signs(machine, instruction),
        M::Cvtsi2sd => to_double(machine, instruction),
        M::Cvttsd2si | M::Cvtsd2si | M::Cvttss2si | M::Cvtss2si => to_integer(machine, instruction),
        _ => lanewise(machine, instruction),
    }
}
