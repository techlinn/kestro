use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::flow::machine_state::{MachineState, Value};
use crate::loader::Bitness;

pub(super) fn installed_handler(state: &MachineState, instruction: &Instruction) -> Option<u64> {
    let links_frame = state.mode == Bitness::Bits32
        && instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_kind() == OpKind::Memory
        && instruction.memory_segment() == Register::FS
        && instruction.memory_base() == Register::None
        && instruction.memory_displacement64() == 0 // mov fs:[0], esp
        && instruction.op1_kind() == OpKind::Register
        && instruction.op1_register() == Register::ESP;
    if !links_frame {
        return None;
    }

    match state.stack_word(1) {
        Value::Const(handler) => Some(handler),
        _ => None,
    }
}
