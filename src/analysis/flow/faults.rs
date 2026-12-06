use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::flow::machine_state::{MachineState, Value};
use crate::analysis::flow::value_tracking::memory_address;
use crate::loader::Image;

// user mode never maps the lowest 64 KiB
const NULL_PAGES: u64 = 0x1_0000;

fn always_faults(instruction: &Instruction) -> bool {
    let locked_register = instruction.has_lock_prefix() && instruction.op0_kind() != OpKind::Memory;
    locked_register
        || matches!(
            instruction.mnemonic(),
            Mnemonic::Int3 | Mnemonic::Int1 | Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Ud2
        )
}

fn faults_in_user_mode(instruction: &Instruction) -> bool {
    instruction.is_privileged()
        || matches!(
            instruction.mnemonic(),
            Mnemonic::Vmcall
                | Mnemonic::Vmlaunch
                | Mnemonic::Vmresume
                | Mnemonic::Vmxoff
                | Mnemonic::Vmxon
                | Mnemonic::Vmread
                | Mnemonic::Vmwrite
                | Mnemonic::Vmptrld
                | Mnemonic::Vmclear
        )
}

fn divides_by_zero(instruction: &Instruction, state: &MachineState) -> bool {
    matches!(instruction.mnemonic(), Mnemonic::Div | Mnemonic::Idiv)
        && instruction.op0_kind() == OpKind::Register
        && state.register(instruction.op0_register()) == Value::Const(0)
}

fn touches_null_page(instruction: &Instruction, state: &MachineState, image: &Image) -> bool {
    let accesses = (0..instruction.op_count())
        .any(|operand| instruction.op_kind(operand) == OpKind::Memory)
        && !matches!(
            instruction.mnemonic(),
            Mnemonic::Lea | Mnemonic::Nop | Mnemonic::Prefetchnta | Mnemonic::Prefetcht0
        )
        && !matches!(instruction.memory_segment(), Register::FS | Register::GS);
    if !accesses {
        return false;
    }
    match memory_address(state, instruction) {
        Value::Const(address) => address < NULL_PAGES && !image.is_mapped(address),
        _ => false,
    }
}

pub(super) const SINGLE_STEP: u64 = 0x8000_0004;
pub(super) const ILLEGAL_INSTRUCTION: u64 = 0xc000_001d;

pub(super) fn proven_fault(
    instruction: &Instruction,
    state: &MachineState,
    image: &Image,
    user_mode: bool,
) -> Option<u64> {
    let code = match instruction.mnemonic() {
        Mnemonic::Int3 => 0x8000_0003,
        Mnemonic::Int1 => SINGLE_STEP,
        _ if always_faults(instruction) => ILLEGAL_INSTRUCTION,
        _ if user_mode && faults_in_user_mode(instruction) => 0xc000_0096,
        _ if divides_by_zero(instruction, state) => 0xc000_0094,
        _ if touches_null_page(instruction, state, image) => 0xc000_0005,
        _ => return None,
    };
    Some(code)
}
