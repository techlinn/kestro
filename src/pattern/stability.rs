use iced_x86::{Instruction, Mnemonic, OpKind};

use crate::loader::{Program, narrow_text};
use crate::pattern::classes::ByteClass;

const FRAME_WEIGHT: f64 = 0.25;
const STACK_WEIGHT: f64 = 0.5;
const PLAIN_WEIGHT: f64 = 1.0;
const ANCHOR_WEIGHT: f64 = 3.0;
const SMALLEST_MAGIC: u64 = 0x100;
const FRAME_MNEMONICS: [Mnemonic; 6] = [
    Mnemonic::Push,
    Mnemonic::Pop,
    Mnemonic::Ret,
    Mnemonic::Leave,
    Mnemonic::Enter,
    Mnemonic::Endbr64,
];

pub(crate) fn survival(program: &Program, instruction: &Instruction, classes: &[ByteClass]) -> f64 {
    if references_string(program, instruction) || magic_constant(instruction, classes) {
        return ANCHOR_WEIGHT;
    }
    let frame = classes.contains(&ByteClass::FrameSize)
        || (FRAME_MNEMONICS.contains(&instruction.mnemonic())
            && !classes.contains(&ByteClass::Immediate));
    if frame {
        return FRAME_WEIGHT;
    }
    if classes.contains(&ByteClass::Stack) {
        return STACK_WEIGHT;
    }
    PLAIN_WEIGHT
}

fn references_string(program: &Program, instruction: &Instruction) -> bool {
    let target = if instruction.is_ip_rel_memory_operand() {
        Some(instruction.ip_rel_memory_address())
    } else {
        (0..instruction.op_count())
            .find(|&index| {
                matches!(
                    instruction.op_kind(index),
                    OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64
                )
            })
            .map(|index| instruction.immediate(index))
    };
    target.is_some_and(|target| narrow_text(&program.image, target).is_some())
}

fn magic_constant(instruction: &Instruction, classes: &[ByteClass]) -> bool {
    if !classes.contains(&ByteClass::Immediate) {
        return false;
    }
    (0..instruction.op_count()).any(|index| {
        let kind = instruction.op_kind(index);
        let immediate = matches!(
            kind,
            OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate32to64
                | OpKind::Immediate64
        );
        let value = instruction.immediate(index);
        immediate
            && value >= SMALLEST_MAGIC
            && !value.is_power_of_two()
            && value.wrapping_add(1) & value != 0
    })
}
