use iced_x86::{ConditionCode, FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::analysis::code_map::Evidence;
use crate::analysis::flow::{Flow, Note, Run};
use crate::loader::Bitness;

const LONGEST_SCAN: usize = 8;
const MOST_DEAD: usize = 0x1_0000;

fn whole_register(instruction: &Instruction, mode: Bitness) -> Option<u16> {
    if instruction.op0_kind() != OpKind::Register {
        return None;
    }
    let register = instruction.op0_register();
    let full = register.full_register();
    let covers = register.size() == full.size() || mode == Bitness::Bits64 && register.size() == 4;
    let stack = matches!(full, Register::RSP | Register::RBP);
    (covers && full.is_gpr() && !stack).then(|| 1u16 << full.number())
}

fn pure_move(instruction: &Instruction) -> bool {
    matches!(
        instruction.mnemonic(),
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd | Mnemonic::Lea
    ) && instruction.op1_kind() != OpKind::Memory
        || instruction.mnemonic() == Mnemonic::Lea
}

fn mentions(instruction: &Instruction, bit: u16) -> bool {
    let named = |register: Register| {
        let full = register.full_register();
        full.is_gpr() && 1u16 << full.number() == bit
    };
    let operands = (0..instruction.op_count()).any(|operand| {
        instruction.op_kind(operand) == OpKind::Register && named(instruction.op_register(operand))
    });
    let implicit = instruction.is_string_instruction()
        || matches!(
            instruction.mnemonic(),
            Mnemonic::Cpuid
                | Mnemonic::Rdtsc
                | Mnemonic::Cdq
                | Mnemonic::Cqo
                | Mnemonic::Cwde
                | Mnemonic::Cdqe
                | Mnemonic::Mul
                | Mnemonic::Div
                | Mnemonic::Idiv
                | Mnemonic::Xlatb
                | Mnemonic::Xchg
                | Mnemonic::Cmpxchg
                | Mnemonic::Syscall
        )
        || instruction.mnemonic() == Mnemonic::Imul && instruction.op_count() == 1;
    operands || named(instruction.memory_base()) || named(instruction.memory_index()) || implicit
}

fn kills(instruction: &Instruction, mode: Bitness, bit: u16) -> bool {
    instruction.condition_code() == ConditionCode::None
        && whole_register(instruction, mode).is_some_and(|written| written == bit)
}

impl Flow<'_> {
    fn settle_pending(&mut self, instruction: &Instruction, mode: Bitness) {
        let mut pending = std::mem::take(&mut self.pending_writes);
        pending.retain_mut(|(address, bit, age)| {
            *age += 1;
            if *age > LONGEST_SCAN {
                return false;
            }
            if !mentions(instruction, *bit) {
                return true;
            }
            let (reads, _) = self.register_use(instruction);
            if reads & *bit == 0 && kills(instruction, mode, *bit) && self.dead_count < MOST_DEAD {
                self.set_note(*address, Note::NoEffect);
                self.dead_count += 1;
            }
            false
        });
        self.pending_writes = pending;
    }

    pub(super) fn note_segment(&mut self, instruction: &Instruction, run: &Run) {
        if run.evidence != Evidence::Flow {
            return;
        }
        if !self.pending_writes.is_empty() {
            self.settle_pending(instruction, run.mode);
        }
        if instruction.flow_control() != FlowControl::Next {
            self.pending_writes.clear();
            return;
        }
        let candidate = whole_register(instruction, run.mode).filter(|_| pure_move(instruction));
        if let Some(bit) = candidate {
            self.pending_writes.retain(|pending| pending.1 != bit);
            self.pending_writes.push((instruction.ip(), bit, 0));
        }
    }

    pub(super) fn end_segment(&mut self) {
        self.pending_writes.clear();
    }
}
