use std::cmp::Ordering;

use iced_x86::{Instruction, Mnemonic, OpKind};

use crate::analysis::emulator::execute::Flow;
use crate::analysis::emulator::machine::{CARRY, Machine, OVERFLOW, PARITY, SIGN, ZERO};
use crate::analysis::emulator::vector::{read, write};

const ADJUST: u16 = 0x10;
const INDEFINITE: u32 = 0x8000_0000;

#[derive(Clone, Copy)]
enum Operation {
    Add,
    Subtract,
    Multiply,
    Divide,
    Minimum,
    Maximum,
    Root,
}

#[derive(Clone, Copy, PartialEq)]
enum Shape {
    Single,
    Double,
    Singles,
    Doubles,
}

fn arithmetic(mnemonic: Mnemonic) -> Option<(Operation, Shape)> {
    use Mnemonic as M;
    use Operation as O;
    use Shape as S;
    Some(match mnemonic {
        M::Addss => (O::Add, S::Single),
        M::Addsd => (O::Add, S::Double),
        M::Addps => (O::Add, S::Singles),
        M::Addpd => (O::Add, S::Doubles),
        M::Subss => (O::Subtract, S::Single),
        M::Subsd => (O::Subtract, S::Double),
        M::Subps => (O::Subtract, S::Singles),
        M::Subpd => (O::Subtract, S::Doubles),
        M::Mulss => (O::Multiply, S::Single),
        M::Mulsd => (O::Multiply, S::Double),
        M::Mulps => (O::Multiply, S::Singles),
        M::Mulpd => (O::Multiply, S::Doubles),
        M::Divss => (O::Divide, S::Single),
        M::Divsd => (O::Divide, S::Double),
        M::Divps => (O::Divide, S::Singles),
        M::Divpd => (O::Divide, S::Doubles),
        M::Minss => (O::Minimum, S::Single),
        M::Minsd => (O::Minimum, S::Double),
        M::Minps => (O::Minimum, S::Singles),
        M::Minpd => (O::Minimum, S::Doubles),
        M::Maxss => (O::Maximum, S::Single),
        M::Maxsd => (O::Maximum, S::Double),
        M::Maxps => (O::Maximum, S::Singles),
        M::Maxpd => (O::Maximum, S::Doubles),
        M::Sqrtss => (O::Root, S::Single),
        M::Sqrtsd => (O::Root, S::Double),
        M::Sqrtps => (O::Root, S::Singles),
        M::Sqrtpd => (O::Root, S::Doubles),
        _ => return None,
    })
}

pub(super) fn handles(mnemonic: Mnemonic) -> bool {
    use Mnemonic as M;
    arithmetic(mnemonic).is_some()
        || matches!(
            mnemonic,
            M::Ucomiss
                | M::Ucomisd
                | M::Comiss
                | M::Comisd
                | M::Cvtsi2ss
                | M::Cvtss2sd
                | M::Cvtsd2ss
                | M::Cvtdq2pd
                | M::Cvtdq2ps
                | M::Cvtps2pd
                | M::Cvtpd2ps
                | M::Cvttps2dq
                | M::Cvtps2dq
                | M::Cvttpd2dq
                | M::Cvtpd2dq
                | M::Shufps
                | M::Shufpd
                | M::Unpcklps
                | M::Unpckhps
                | M::Unpcklpd
                | M::Unpckhpd
                | M::Movlhps
                | M::Movhlps
        )
}

fn calculate64(operation: Operation, left: f64, right: f64) -> f64 {
    match operation {
        Operation::Add => left + right,
        Operation::Subtract => left - right,
        Operation::Multiply => left * right,
        Operation::Divide => left / right,
        Operation::Minimum => {
            if left < right {
                left
            } else {
                right
            }
        }
        Operation::Maximum => {
            if left > right {
                left
            } else {
                right
            }
        }
        Operation::Root => right.sqrt(),
    }
}

fn calculate32(operation: Operation, left: f32, right: f32) -> f32 {
    match operation {
        Operation::Add => left + right,
        Operation::Subtract => left - right,
        Operation::Multiply => left * right,
        Operation::Divide => left / right,
        Operation::Minimum => {
            if left < right {
                left
            } else {
                right
            }
        }
        Operation::Maximum => {
            if left > right {
                left
            } else {
                right
            }
        }
        Operation::Root => right.sqrt(),
    }
}

fn single(value: u128, index: u32) -> f32 {
    f32::from_bits(u32::try_from(value >> (index * 32) & 0xffff_ffff).unwrap_or(0))
}

fn double(value: u128, index: u32) -> f64 {
    f64::from_bits(u64::try_from(value >> (index * 64) & u128::from(u64::MAX)).unwrap_or(0))
}

fn source_bytes(instruction: &Instruction, scalar: usize) -> usize {
    match instruction.op1_kind() {
        OpKind::Memory => instruction.memory_size().size().min(16).max(scalar),
        _ => 16,
    }
}

fn compute(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let (operation, shape) = arithmetic(instruction.mnemonic())?;
    let scalar = match shape {
        Shape::Single => 4,
        Shape::Double => 8,
        Shape::Singles | Shape::Doubles => 16,
    };
    let left = read(machine, instruction, 0, 16)?;
    let right = read(machine, instruction, 1, source_bytes(instruction, scalar))?;
    let (width, count) = match shape {
        Shape::Single => (32, 1),
        Shape::Double => (64, 1),
        Shape::Singles => (32, 4),
        Shape::Doubles => (64, 2),
    };
    let mut result = left;
    for index in 0..count {
        let bits = if width == 32 {
            u128::from(calculate32(operation, single(left, index), single(right, index)).to_bits())
        } else {
            u128::from(calculate64(operation, double(left, index), double(right, index)).to_bits())
        };
        let invalid = if width == 32 {
            f32::from_bits(u32::try_from(bits).ok()?).is_nan()
                && !single(left, index).is_nan()
                && !single(right, index).is_nan()
        } else {
            f64::from_bits(u64::try_from(bits).ok()?).is_nan()
                && !double(left, index).is_nan()
                && !double(right, index).is_nan()
        };
        machine.mxcsr |= u32::from(invalid);
        let lane = ((1u128 << width) - 1) << (index * width);
        result = (result & !lane) | bits << (index * width);
    }
    write(machine, instruction, result, 16).map(|()| Flow::Next)
}

fn compare(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    use Mnemonic as M;
    let wide = matches!(instruction.mnemonic(), M::Ucomisd | M::Comisd);
    let left = read(machine, instruction, 0, 16)?;
    let right = read(machine, instruction, 1, source_bytes(instruction, 8))?;
    let order = if wide {
        double(left, 0).partial_cmp(&double(right, 0))
    } else {
        single(left, 0).partial_cmp(&single(right, 0))
    };
    let cleared = machine.flags & !(CARRY | PARITY | ADJUST | ZERO | SIGN | OVERFLOW);
    let set = match order {
        None => ZERO | PARITY | CARRY,
        Some(Ordering::Less) => CARRY,
        Some(Ordering::Equal) => ZERO,
        Some(Ordering::Greater) => 0,
    };
    machine.flags = cleared | set;
    Some(Flow::Next)
}

#[expect(
    clippy::cast_precision_loss,
    reason = "an integer rounds to the nearest single, as the instruction does"
)]
fn integer_to_single(value: i64) -> f32 {
    value as f32
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "a double rounds to the nearest single, as the instruction does"
)]
fn double_to_single(value: f64) -> f32 {
    value as f32
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "the whole value was checked to fit 32 bits before the cast"
)]
fn whole_to_integer(value: f64, truncate: bool) -> u32 {
    let whole = if truncate {
        value.trunc()
    } else {
        value.round_ties_even()
    };
    let fits = whole >= -2f64.powi(31) && whole < 2f64.powi(31);
    if fits {
        u32::from_ne_bytes((whole as i32).to_ne_bytes())
    } else {
        INDEFINITE
    }
}

fn lane32(value: u128, index: u32) -> u32 {
    u32::try_from(value >> (index * 32) & 0xffff_ffff).unwrap_or(0)
}

fn signed32(value: u128, index: u32) -> i32 {
    i32::from_ne_bytes(lane32(value, index).to_ne_bytes())
}

fn join32(lanes: [u32; 4]) -> u128 {
    lanes
        .iter()
        .enumerate()
        .fold(0u128, |result, (index, &lane)| {
            result | u128::from(lane) << (index * 32)
        })
}

fn join64(low: u64, high: u64) -> u128 {
    u128::from(high) << 64 | u128::from(low)
}

fn scalar_convert(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    use Mnemonic as M;
    let target = read(machine, instruction, 0, 16)?;
    let value = match instruction.mnemonic() {
        M::Cvtsi2ss => {
            let bits = Machine::operand_bits(instruction, 1);
            let raw = machine.read(instruction, 1)?;
            let shift = 64 - bits;
            let signed = i64::from_ne_bytes((raw << shift).to_ne_bytes()) >> shift;
            (target & !0xffff_ffff) | u128::from(integer_to_single(signed).to_bits())
        }
        M::Cvtss2sd => {
            let source = read(machine, instruction, 1, source_bytes(instruction, 4))?;
            let wide = f64::from(single(source, 0)).to_bits();
            (target & !u128::from(u64::MAX)) | u128::from(wide)
        }
        _ => {
            let source = read(machine, instruction, 1, source_bytes(instruction, 8))?;
            let narrow = double_to_single(double(source, 0)).to_bits();
            (target & !0xffff_ffff) | u128::from(narrow)
        }
    };
    write(machine, instruction, value, 16).map(|()| Flow::Next)
}

fn packed_convert(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    use Mnemonic as M;
    let mnemonic = instruction.mnemonic();
    let source = read(machine, instruction, 1, source_bytes(instruction, 8))?;
    let value = match mnemonic {
        M::Cvtdq2pd => join64(
            f64::from(signed32(source, 0)).to_bits(),
            f64::from(signed32(source, 1)).to_bits(),
        ),
        M::Cvtdq2ps => join32(
            [0, 1, 2, 3]
                .map(|index| integer_to_single(i64::from(signed32(source, index))).to_bits()),
        ),
        M::Cvtps2pd => join64(
            f64::from(single(source, 0)).to_bits(),
            f64::from(single(source, 1)).to_bits(),
        ),
        M::Cvtpd2ps => join32([
            double_to_single(double(source, 0)).to_bits(),
            double_to_single(double(source, 1)).to_bits(),
            0,
            0,
        ]),
        M::Cvttps2dq | M::Cvtps2dq => {
            let truncate = mnemonic == M::Cvttps2dq;
            join32(
                [0, 1, 2, 3]
                    .map(|index| whole_to_integer(f64::from(single(source, index)), truncate)),
            )
        }
        _ => {
            let truncate = mnemonic == M::Cvttpd2dq;
            join32([
                whole_to_integer(double(source, 0), truncate),
                whole_to_integer(double(source, 1), truncate),
                0,
                0,
            ])
        }
    };
    write(machine, instruction, value, 16).map(|()| Flow::Next)
}

fn rearrange(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    use Mnemonic as M;
    let left = read(machine, instruction, 0, 16)?;
    let right = read(machine, instruction, 1, source_bytes(instruction, 16))?;
    let pick = |value: u128, index: u64| lane32(value, u32::try_from(index & 3).unwrap_or(0));
    let half = |value: u128, high: bool| {
        u64::try_from(value >> (u32::from(high) * 64) & u128::from(u64::MAX)).unwrap_or(0)
    };
    let selector = instruction.immediate8().into();
    let value = match instruction.mnemonic() {
        M::Shufps => join32([
            pick(left, selector),
            pick(left, selector >> 2),
            pick(right, selector >> 4),
            pick(right, selector >> 6),
        ]),
        M::Shufpd => join64(
            half(left, selector & 1 == 1),
            half(right, selector & 2 == 2),
        ),
        M::Unpcklps => join32([
            lane32(left, 0),
            lane32(right, 0),
            lane32(left, 1),
            lane32(right, 1),
        ]),
        M::Unpckhps => join32([
            lane32(left, 2),
            lane32(right, 2),
            lane32(left, 3),
            lane32(right, 3),
        ]),
        M::Unpcklpd | M::Movlhps => join64(half(left, false), half(right, false)),
        M::Unpckhpd => join64(half(left, true), half(right, true)),
        _ => join64(half(right, true), half(left, true)),
    };
    write(machine, instruction, value, 16).map(|()| Flow::Next)
}

pub(super) fn floating(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    use Mnemonic as M;
    match instruction.mnemonic() {
        M::Ucomiss | M::Ucomisd | M::Comiss | M::Comisd => compare(machine, instruction),
        M::Cvtsi2ss | M::Cvtss2sd | M::Cvtsd2ss => scalar_convert(machine, instruction),
        M::Cvtdq2pd
        | M::Cvtdq2ps
        | M::Cvtps2pd
        | M::Cvtpd2ps
        | M::Cvttps2dq
        | M::Cvtps2dq
        | M::Cvttpd2dq
        | M::Cvtpd2dq => packed_convert(machine, instruction),
        mnemonic if arithmetic(mnemonic).is_some() => compute(machine, instruction),
        _ => rearrange(machine, instruction),
    }
}

pub(super) fn shift_handles(mnemonic: Mnemonic) -> bool {
    shift_kind(mnemonic).is_some()
}

#[derive(Clone, Copy, PartialEq)]
enum Direction {
    Left,
    Right,
    Arithmetic,
}

fn shift_kind(mnemonic: Mnemonic) -> Option<(Direction, u32)> {
    use Direction as D;
    use Mnemonic as M;
    Some(match mnemonic {
        M::Psllw => (D::Left, 16),
        M::Pslld => (D::Left, 32),
        M::Psllq => (D::Left, 64),
        M::Pslldq => (D::Left, 128),
        M::Psrlw => (D::Right, 16),
        M::Psrld => (D::Right, 32),
        M::Psrlq => (D::Right, 64),
        M::Psrldq => (D::Right, 128),
        M::Psraw => (D::Arithmetic, 16),
        M::Psrad => (D::Arithmetic, 32),
        _ => return None,
    })
}

fn shift_lane(value: u128, count: u64, (direction, width): (Direction, u32)) -> u128 {
    let lane = if width == 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    };
    let sign = value >> (width - 1) & 1 == 1;
    if count >= u64::from(width) {
        return if direction == Direction::Arithmetic && sign {
            lane
        } else {
            0
        };
    }
    let count = u32::try_from(count).unwrap_or(0);
    match direction {
        Direction::Left => value << count & lane,
        Direction::Arithmetic if sign => (value >> count | lane << (width - count)) & lane,
        Direction::Right | Direction::Arithmetic => value >> count,
    }
}

pub(super) fn shift(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let (direction, width) = shift_kind(instruction.mnemonic())?;
    let value = read(machine, instruction, 0, 16)?;
    let count = if instruction.op1_kind() == OpKind::Immediate8 {
        u64::from(instruction.immediate8())
    } else {
        u64::try_from(read(machine, instruction, 1, 16)? & u128::from(u64::MAX)).ok()?
    };
    let count = if width == 128 {
        count.min(16) * 8
    } else {
        count
    };
    let lanes = 128 / width;
    let lane = if width == 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    };
    let result = (0..lanes).fold(0u128, |result, index| {
        let part = value >> (index * width) & lane;
        result | shift_lane(part, count, (direction, width)) << (index * width)
    });
    write(machine, instruction, result, 16).map(|()| Flow::Next)
}
