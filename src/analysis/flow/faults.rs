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

fn division_fault(ins: &Instruction, state: &MachineState) -> bool {
    if !matches!(ins.mnemonic(), Mnemonic::Div | Mnemonic::Idiv) {
        return false;
    }
    let (value, size) = if ins.op0_kind() == OpKind::Register {
        (
            state.register(ins.op0_register()),
            ins.op0_register().size(),
        )
    } else {
        let size = ins.memory_size().size();
        if size != state.mode.pointer_bytes() {
            return false;
        }
        (state.load_stack(memory_address(state, ins)), size)
    };
    let Value::Const(divisor) = value else {
        return false;
    };
    if divisor == 0 {
        return true;
    }
    let high = match size {
        1 => Register::AH,
        2 => Register::DX,
        4 => Register::EDX,
        _ => Register::RDX,
    };
    ins.mnemonic() == Mnemonic::Div && matches!(state.register(high),Value::Const(n) if n>=divisor)
}

fn touches_null_page(instruction: &Instruction, state: &MachineState, image: &Image) -> bool {
    if instruction.has_op_mask() {
        return false;
    }
    let accesses = (0..instruction.op_count())
        .any(|operand| instruction.op_kind(operand) == OpKind::Memory)
        && !matches!(
            instruction.mnemonic(),
            Mnemonic::Lea
                | Mnemonic::Nop
                | Mnemonic::Prefetchnta
                | Mnemonic::Prefetcht0
                | Mnemonic::Prefetcht1
                | Mnemonic::Prefetcht2
                | Mnemonic::Prefetch
                | Mnemonic::Prefetchw
                | Mnemonic::Vmaskmovps
                | Mnemonic::Vmaskmovpd
                | Mnemonic::Vpmaskmovd
                | Mnemonic::Vpmaskmovq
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
pub(super) const DIVIDE_ERROR: u64 = 0xc000_0094;
pub(super) const ACCESS_VIOLATION: u64 = 0xc000_0005;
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
        _ if division_fault(instruction, state) => DIVIDE_ERROR,
        _ if touches_null_page(instruction, state, image) => ACCESS_VIOLATION,
        _ => return None,
    };
    Some(code)
}
