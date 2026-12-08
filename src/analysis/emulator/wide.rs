use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::emulator::execute::Flow;
use crate::analysis::emulator::machine::Machine;
use crate::analysis::emulator::vector::lane;

type Halves = (u128, u128);

pub(super) fn handles(mnemonic: Mnemonic) -> bool {
    use Mnemonic as M;
    bitwise(mnemonic).is_some()
        || matches!(
            mnemonic,
            M::Vmovdqu
                | M::Vmovdqa
                | M::Vmovups
                | M::Vmovaps
                | M::Vmovupd
                | M::Vmovapd
                | M::Vinsertf128
                | M::Vinserti128
                | M::Vextractf128
                | M::Vextracti128
                | M::Vzeroupper
                | M::Vzeroall
                | M::Vpcmpeqb
                | M::Vpcmpeqw
                | M::Vpcmpeqd
                | M::Vpmovmskb
        )
}

fn bitwise(mnemonic: Mnemonic) -> Option<fn(u128, u128) -> u128> {
    use Mnemonic as M;
    Some(match mnemonic {
        M::Vpxor | M::Vxorps | M::Vxorpd => |a, b| a ^ b,
        M::Vpand | M::Vandps | M::Vandpd => |a, b| a & b,
        M::Vpor | M::Vorps | M::Vorpd => |a, b| a | b,
        M::Vpandn | M::Vandnps | M::Vandnpd => |a, b| !a & b,
        _ => return None,
    })
}

fn ymm(register: Register) -> Option<usize> {
    let index = (register as usize).checked_sub(Register::YMM0 as usize)?;
    (index < 16).then_some(index)
}

fn wide_operand(instruction: &Instruction) -> bool {
    let register = (0..instruction.op_count())
        .filter(|&operand| instruction.op_kind(operand) == OpKind::Register)
        .any(|operand| ymm(instruction.op_register(operand)).is_some());
    let memory =
        instruction.op_kind(0) == OpKind::Memory || instruction.op_kind(1) == OpKind::Memory;
    register || memory && instruction.memory_size().size() == 32
}

fn load(machine: &Machine<'_>, address: u64) -> Option<u128> {
    let low = machine.memory.read(address, 8)?;
    let high = machine.memory.read(address.wrapping_add(8), 8)?;
    Some(u128::from(high) << 64 | u128::from(low))
}

fn store(machine: &mut Machine<'_>, address: u64, value: u128, ip: u64) -> Option<()> {
    let low = u64::try_from(value & u128::from(u64::MAX)).ok()?;
    let high = u64::try_from(value >> 64).ok()?;
    machine.memory.write(address, 8, low, ip)?;
    machine.memory.write(address.wrapping_add(8), 8, high, ip)
}

fn fetch(machine: &Machine<'_>, instruction: &Instruction, operand: u32) -> Option<Halves> {
    match instruction.op_kind(operand) {
        OpKind::Register => {
            let register = instruction.op_register(operand);
            if let Some(index) = ymm(register) {
                return Some((machine.vectors[index], machine.upper[index]));
            }
            Some((machine.vectors[lane(register)?], 0))
        }
        OpKind::Memory => {
            let address = machine.address(instruction, operand)?;
            let wide = instruction.memory_size().size() == 32;
            let high = if wide {
                load(machine, address + 16)?
            } else {
                0
            };
            Some((load(machine, address)?, high))
        }
        _ => None,
    }
}

fn put(machine: &mut Machine<'_>, instruction: &Instruction, (low, high): Halves) -> Option<()> {
    match instruction.op0_kind() {
        OpKind::Register => {
            let register = instruction.op0_register();
            if let Some(index) = ymm(register) {
                machine.vectors[index] = low;
                machine.upper[index] = high;
                return Some(());
            }
            let index = lane(register)?;
            machine.vectors[index] = low;
            machine.upper[index] = 0;
            Some(())
        }
        OpKind::Memory => {
            let address = machine.address(instruction, 0)?;
            let ip = instruction.ip();
            store(machine, address, low, ip)?;
            if instruction.memory_size().size() == 32 {
                store(machine, address + 16, high, ip)?;
            }
            Some(())
        }
        _ => None,
    }
}

fn equal_lanes(a: u128, b: u128, width: u32) -> u128 {
    let lane_mask = (1u128 << width) - 1;
    (0..128 / width).fold(0u128, |result, index| {
        let shift = index * width;
        let same = a >> shift & lane_mask == b >> shift & lane_mask;
        if same {
            result | lane_mask << shift
        } else {
            result
        }
    })
}

fn signs(value: u128) -> u64 {
    (0..16u32).fold(0u64, |result, index| {
        result | u64::from(value >> (index * 8 + 7) & 1 == 1) << index
    })
}

fn insert(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let (low, high) = fetch(machine, instruction, 1)?;
    let (part, _) = fetch(machine, instruction, 2)?;
    let value = if instruction.immediate8() & 1 == 1 {
        (low, part)
    } else {
        (part, high)
    };
    put(machine, instruction, value).map(|()| Flow::Next)
}

fn extract(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    let (low, high) = fetch(machine, instruction, 1)?;
    let part = if instruction.immediate8() & 1 == 1 {
        high
    } else {
        low
    };
    put(machine, instruction, (part, 0)).map(|()| Flow::Next)
}

fn clear(machine: &mut Machine<'_>, all: bool) -> Flow {
    machine.upper = [0; 16];
    if all {
        machine.vectors = [0; 16];
    }
    Flow::Next
}

pub(super) fn wide(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<Flow> {
    use Mnemonic as M;
    let mnemonic = instruction.mnemonic();
    let keep_high = wide_operand(instruction);
    let value = match mnemonic {
        M::Vzeroupper | M::Vzeroall => return Some(clear(machine, mnemonic == M::Vzeroall)),
        M::Vinsertf128 | M::Vinserti128 => return insert(machine, instruction),
        M::Vextractf128 | M::Vextracti128 => return extract(machine, instruction),
        M::Vpmovmskb => {
            let (low, high) = fetch(machine, instruction, 1)?;
            let mask = signs(low) | if keep_high { signs(high) << 16 } else { 0 };
            machine.set(instruction.op0_register(), mask)?;
            return Some(Flow::Next);
        }
        M::Vpcmpeqb | M::Vpcmpeqw | M::Vpcmpeqd => {
            let width = match mnemonic {
                M::Vpcmpeqb => 8,
                M::Vpcmpeqw => 16,
                _ => 32,
            };
            let (a, b) = (
                fetch(machine, instruction, 1)?,
                fetch(machine, instruction, 2)?,
            );
            (equal_lanes(a.0, b.0, width), equal_lanes(a.1, b.1, width))
        }
        _ => match bitwise(mnemonic) {
            Some(operation) => {
                let (a, b) = (
                    fetch(machine, instruction, 1)?,
                    fetch(machine, instruction, 2)?,
                );
                (operation(a.0, b.0), operation(a.1, b.1))
            }
            None => fetch(machine, instruction, 1)?,
        },
    };
    let value = if keep_high { value } else { (value.0, 0) };
    put(machine, instruction, value).map(|()| Flow::Next)
}
