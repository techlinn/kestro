use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::flow::machine_state::{MachineState, Value};
use crate::loader::Bitness;

pub(super) fn installed_handler(state: &MachineState, instruction: &Instruction) -> Option<u64> {
    let links_frame = state.mode == Bitness::Bits32
        && instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_kind() == OpKind::Memory
        && instruction.memory_segment() == Register::FS
        && instruction.op1_kind() == OpKind::Register
        && instruction.op1_register() == Register::ESP
        && segment_offset(state, instruction) == Some(0); // mov fs:[0], esp
    if !links_frame {
        return None;
    }

    match state.stack_word(1) {
        Value::Const(handler) => Some(handler),
        _ => None,
    }
}

fn segment_offset(state: &MachineState, instruction: &Instruction) -> Option<u64> {
    let part = |register: Register| match register {
        Register::None => Some(0),
        register => match state.register(register) {
            Value::Const(value) => Some(value),
            _ => None,
        },
    };
    let base = part(instruction.memory_base())?;
    let index = part(instruction.memory_index())?;
    let scale = u64::from(instruction.memory_index_scale());
    let offset = base
        .wrapping_add(index.wrapping_mul(scale))
        .wrapping_add(instruction.memory_displacement64());
    Some(offset & 0xFFFF_FFFF)
}
