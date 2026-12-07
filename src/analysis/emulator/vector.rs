use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::emulator::execute::Flow;
use crate::analysis::emulator::machine::Machine;

pub(super) fn lane(register: Register) -> Option<usize> {
    let index = (register as usize).checked_sub(Register::XMM0 as usize)?;
    (index < 16).then_some(index)
}

pub(super) fn read(
    machine: &Machine<'_>,
    instruction: &Instruction,
    operand: u32,
    bytes: usize,
) -> Option<u128> {
    match instruction.op_kind(operand) {
        OpKind::Register => {
            let register = instruction.op_register(operand);
            match lane(register) {
                Some(index) => Some(machine.vectors[index]),
                None => machine.get(register).map(u128::from),
            }
        }
        OpKind::Memory => {
            let address = machine.address(instruction, operand)?;
            let low = machine.memory.read(address, bytes.min(8))?;
            let high = if bytes > 8 {
                machine.memory.read(address + 8, bytes - 8)?
            } else {
                0
            };
            Some(u128::from(high) << 64 | u128::from(low))
        }
        _ => None,
    }
}

pub(super) fn write(
    machine: &mut Machine<'_>,
    instruction: &Instruction,
    value: u128,
    bytes: usize,
) -> Option<()> {
    let kept = if bytes >= 16 {
        u128::MAX
    } else {
        (1u128 << (bytes * 8)) - 1
    };
    let value = value & kept;
    match instruction.op0_kind() {
        OpKind::Register => {
            let register = instruction.op0_register();
            match lane(register) {
                Some(index) => machine.vectors[index] = value,
                None => machine.set(register, u64::try_from(value).ok()?)?,
            }
            Some(())
        }
        OpKind::Memory => {
            let address = machine.address(instruction, 0)?;
            let ip = instruction.ip();
            let low = u64::try_from(value & u128::from(u64::MAX)).ok()?;
            machine.memory.write(address, bytes.min(8), low, ip)?;
            if bytes > 8 {
                let high = u64::try_from(value >> 64).ok()?;
                machine.memory.write(address + 8, bytes - 8, high, ip)?;
            }
            Some(())
        }
        _ => None,
    }
}

fn exclusive(a: u128, b: u128) -> u128 {
    a ^ b
}

fn both(a: u128, b: u128) -> u128 {
    a & b
}

fn either(a: u128, b: u128) -> u128 {
    a | b
}

fn second_only(a: u128, b: u128) -> u128 {
    !a & b
}

fn moved_bytes(mnemonic: Mnemonic) -> usize {
    match mnemonic {
        Mnemonic::Movd => 4,
        Mnemonic::Movq => 8,
        _ => 16,
    }
}

fn interleave_low(a: u128, b: u128, width: u32) -> u128 {
    let lanes = 64 / width;
    let mask = (1u128 << width) - 1;
    let mut result = 0u128;
    for index in 0..lanes {
        let left = a >> (index * width) & mask;
        let right = b >> (index * width) & mask;
        result |= (left | right << width) << (2 * index * width);
    }
    result
}

fn shuffle(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let source = read(machine, instruction, 1, 16)?;
    let order = u32::from(instruction.immediate8());
    let mut result = 0u128;
    for index in 0..4 {
        let pick = order >> (2 * index) & 3;
        result |= (source >> (32 * pick) & 0xffff_ffff) << (32 * index);
    }
    write(machine, instruction, result, 16)?;
    Some(Flow::Next)
}

fn unpack(machine: &mut Machine<'_>, instruction: &Instruction, width: u32) -> Option<Flow> {
    let (left, right) = (
        read(machine, instruction, 0, 16)?,
        read(machine, instruction, 1, 16)?,
    );
    write(machine, instruction, interleave_low(left, right, width), 16)?;
    Some(Flow::Next)
}

pub(super) fn handles(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Punpcklbw
            | Mnemonic::Punpcklwd
            | Mnemonic::Punpckldq
            | Mnemonic::Punpcklqdq
            | Mnemonic::Pshufd
            | Mnemonic::Pxor
            | Mnemonic::Xorps
            | Mnemonic::Xorpd
            | Mnemonic::Pand
            | Mnemonic::Andps
            | Mnemonic::Andpd
            | Mnemonic::Por
            | Mnemonic::Orps
            | Mnemonic::Orpd
            | Mnemonic::Pandn
            | Mnemonic::Andnps
            | Mnemonic::Andnpd
            | Mnemonic::Movups
            | Mnemonic::Movaps
            | Mnemonic::Movupd
            | Mnemonic::Movapd
            | Mnemonic::Movdqu
            | Mnemonic::Movdqa
            | Mnemonic::Lddqu
            | Mnemonic::Movq
            | Mnemonic::Movd
    )
}

fn bitwise(mnemonic: Mnemonic) -> Option<fn(u128, u128) -> u128> {
    match mnemonic {
        Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd => Some(exclusive),
        Mnemonic::Pand | Mnemonic::Andps | Mnemonic::Andpd => Some(both),
        Mnemonic::Por | Mnemonic::Orps | Mnemonic::Orpd => Some(either),
        Mnemonic::Pandn | Mnemonic::Andnps | Mnemonic::Andnpd => Some(second_only),
        _ => None,
    }
}

pub(super) fn vector(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let mnemonic = instruction.mnemonic();
    let width = match mnemonic {
        Mnemonic::Punpcklbw => 8,
        Mnemonic::Punpcklwd => 16,
        Mnemonic::Punpckldq => 32,
        Mnemonic::Punpcklqdq => 64,
        Mnemonic::Pshufd => return shuffle(machine, instruction),
        _ => 0,
    };
    if width > 0 {
        return unpack(machine, instruction, width);
    }
    let bytes = moved_bytes(mnemonic);
    let source = read(machine, instruction, 1, bytes)?;
    let value = match bitwise(mnemonic) {
        Some(operation) => operation(read(machine, instruction, 0, 16)?, source),
        None => source,
    };
    let to_vector =
        instruction.op0_kind() == OpKind::Register && lane(instruction.op0_register()).is_some();
    write(
        machine,
        instruction,
        value,
        if to_vector { 16 } else { bytes },
    )?;
    Some(Flow::Next)
}
