use iced_x86::{Code, Instruction, Mnemonic, Register};

use crate::analysis::emulator::execute::Flow;
use crate::analysis::emulator::machine::{CARRY, Machine, OVERFLOW, PARITY, SIGN, ZERO};
use crate::analysis::emulator::vector::read;

const ADJUST: u16 = 0x10;

#[derive(Clone, Copy, PartialEq)]
enum Aggregation {
    EqualAny,
    Ranges,
    EqualEach,
    EqualOrdered,
}

struct Strings {
    left: Vec<i64>,
    right: Vec<i64>,
    left_length: usize,
    right_length: usize,
}

pub(super) fn handles(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Pcmpistri | Mnemonic::Pcmpistrm | Mnemonic::Pcmpestri | Mnemonic::Pcmpestrm
    )
}

fn elements(value: u128, control: u8) -> Vec<i64> {
    let (width, signed) = match control & 3 {
        0 => (8, false),
        1 => (16, false),
        2 => (8, true),
        _ => (16, true),
    };
    let lane = (1u128 << width) - 1;
    (0..128 / width)
        .map(|index| {
            let raw = i64::try_from(value >> (index * width) & lane).unwrap_or(0);
            let top = 1i64 << (width - 1);
            if signed && raw & top != 0 {
                raw - (top << 1)
            } else {
                raw
            }
        })
        .collect()
}

fn implicit_length(values: &[i64]) -> usize {
    values
        .iter()
        .position(|&value| value == 0)
        .unwrap_or(values.len())
}

fn explicit_length(
    machine: &Machine<'_>,
    quad: bool,
    register: Register,
    count: usize,
) -> Option<usize> {
    let raw = machine.get(register)?;
    let signed = if quad {
        i64::from_ne_bytes(raw.to_ne_bytes())
    } else {
        i64::from(i32::from_ne_bytes(
            u32::try_from(raw & 0xffff_ffff).ok()?.to_ne_bytes(),
        ))
    };
    Some(usize::try_from(signed.unsigned_abs()).ok()?.min(count))
}

fn equal_any(strings: &Strings, j: usize) -> bool {
    j < strings.right_length
        && strings.left[..strings.left_length]
            .iter()
            .any(|&value| value == strings.right[j])
}

fn ranges(strings: &Strings, j: usize) -> bool {
    let bounds = strings.left_length / 2 * 2;
    j < strings.right_length
        && strings.left[..bounds]
            .chunks(2)
            .any(|pair| pair[0] <= strings.right[j] && strings.right[j] <= pair[1])
}

fn equal_each(strings: &Strings, j: usize) -> bool {
    match (j < strings.left_length, j < strings.right_length) {
        (true, true) => strings.left[j] == strings.right[j],
        (false, false) => true,
        _ => false,
    }
}

fn equal_ordered(strings: &Strings, j: usize) -> bool {
    let count = strings.right.len();
    (0..count - j).all(|k| {
        k >= strings.left_length
            || j + k < strings.right_length && strings.left[k] == strings.right[j + k]
    })
}

fn result_bits(strings: &Strings, aggregation: Aggregation) -> u32 {
    let test: fn(&Strings, usize) -> bool = match aggregation {
        Aggregation::EqualAny => equal_any,
        Aggregation::Ranges => ranges,
        Aggregation::EqualEach => equal_each,
        Aggregation::EqualOrdered => equal_ordered,
    };
    (0..strings.right.len()).fold(0u32, |bits, j| bits | u32::from(test(strings, j)) << j)
}

fn polarity(bits: u32, control: u8, strings: &Strings) -> u32 {
    let all = (1u32 << strings.right.len()) - 1;
    let valid = (1u32 << strings.right_length) - 1;
    match control >> 4 & 3 {
        1 => !bits & all,
        3 => (bits ^ valid) & all,
        _ => bits,
    }
}

fn gather(machine: &Machine<'_>, instruction: &Instruction) -> Option<(Strings, u8)> {
    let control = instruction.immediate8();
    let left = elements(read(machine, instruction, 0, 16)?, control);
    let right = elements(read(machine, instruction, 1, 16)?, control);
    let count = left.len();
    let explicit = matches!(
        instruction.mnemonic(),
        Mnemonic::Pcmpestri | Mnemonic::Pcmpestrm
    );
    let quad = matches!(
        instruction.code(),
        Code::Pcmpestri64_xmm_xmmm128_imm8 | Code::Pcmpestrm64_xmm_xmmm128_imm8
    );
    let (left_length, right_length) = if explicit {
        (
            explicit_length(machine, quad, Register::RAX, count)?,
            explicit_length(machine, quad, Register::RDX, count)?,
        )
    } else {
        (implicit_length(&left), implicit_length(&right))
    };
    let strings = Strings {
        left,
        right,
        left_length,
        right_length,
    };
    Some((strings, control))
}

pub(super) fn compare(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let (strings, control) = gather(machine, instruction)?;
    let aggregation = match control >> 2 & 3 {
        0 => Aggregation::EqualAny,
        1 => Aggregation::Ranges,
        2 => Aggregation::EqualEach,
        _ => Aggregation::EqualOrdered,
    };
    let bits = polarity(result_bits(&strings, aggregation), control, &strings);
    let count = strings.right.len();
    let index_form = matches!(
        instruction.mnemonic(),
        Mnemonic::Pcmpistri | Mnemonic::Pcmpestri
    );
    if index_form {
        let index = match (bits, control & 0x40 != 0) {
            (0, _) => count,
            (_, false) => usize::try_from(bits.trailing_zeros()).ok()?,
            (_, true) => usize::try_from(bits.ilog2()).ok()?,
        };
        machine.set(Register::ECX, u64::try_from(index).ok()?)?;
    } else {
        machine.vectors[0] = mask_result(bits, control, count);
    }
    let mut flags = machine.flags & !(CARRY | PARITY | ADJUST | ZERO | SIGN | OVERFLOW);
    flags |= if bits != 0 { CARRY } else { 0 };
    flags |= if strings.right_length < count {
        ZERO
    } else {
        0
    };
    flags |= if strings.left_length < count { SIGN } else { 0 };
    flags |= if bits & 1 == 1 { OVERFLOW } else { 0 };
    machine.flags = flags;
    Some(Flow::Next)
}

fn mask_result(bits: u32, control: u8, count: usize) -> u128 {
    if control & 0x40 == 0 {
        return u128::from(bits);
    }
    let width = 128 / count;
    let lane = (1u128 << width) - 1;
    (0..count).fold(0u128, |result, index| {
        if bits >> index & 1 == 1 {
            result | lane << (index * width)
        } else {
            result
        }
    })
}
