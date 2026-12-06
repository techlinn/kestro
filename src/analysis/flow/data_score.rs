use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::flow::Flow;

const FEWEST_INSTRUCTIONS: usize = 4;
const PRINTABLE_SHARE: usize = 90;
const ODD_SHARE: usize = 25;

fn is_rare(instruction: &Instruction) -> bool {
    matches!(
        instruction.mnemonic(),
        Mnemonic::In
            | Mnemonic::Out
            | Mnemonic::Insb
            | Mnemonic::Insw
            | Mnemonic::Insd
            | Mnemonic::Outsb
            | Mnemonic::Outsw
            | Mnemonic::Outsd
            | Mnemonic::Arpl
            | Mnemonic::Bound
            | Mnemonic::Aaa
            | Mnemonic::Aas
            | Mnemonic::Daa
            | Mnemonic::Das
            | Mnemonic::Aam
            | Mnemonic::Aad
            | Mnemonic::Into
            | Mnemonic::Les
            | Mnemonic::Lds
            | Mnemonic::Salc
            | Mnemonic::Xlatb
            | Mnemonic::Iret
            | Mnemonic::Iretd
            | Mnemonic::Iretq
            | Mnemonic::Retf
            | Mnemonic::Sahf
            | Mnemonic::Lahf
            | Mnemonic::Cmc
            | Mnemonic::Wait
            | Mnemonic::Enter
            | Mnemonic::Loop
            | Mnemonic::Loope
            | Mnemonic::Loopne
    ) || instruction.is_privileged()
        || instruction.is_call_far()
        || instruction.is_jmp_far()
}

fn is_register_swap(instruction: &Instruction) -> bool {
    instruction.mnemonic() == Mnemonic::Xchg
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && instruction.op0_register() != instruction.op1_register()
}

#[derive(Clone, Copy, Default)]
pub(super) struct DataCounts {
    total: usize,
    odd: usize,
    bytes: usize,
    printable: usize,
}

impl Flow<'_> {
    pub(super) fn count_data(&mut self, instruction: &Instruction, address: u64) {
        let raw = self
            .image
            .bytes_at(address, instruction.len())
            .unwrap_or_default();
        let printable = raw
            .iter()
            .filter(|&&byte| (0x20..0x7f).contains(&byte))
            .count();
        let odd = usize::from(self.is_odd(instruction));
        let counts = &mut self.data_counts;
        counts.total += 1;
        counts.odd += odd;
        counts.bytes += raw.len();
        counts.printable += printable;
    }

    pub(super) fn looks_like_data(&self) -> bool {
        if self.unbalanced_return {
            return true;
        }
        let counts = self.data_counts;
        let mostly_printable =
            counts.bytes > 0 && counts.printable * 100 >= counts.bytes * PRINTABLE_SHARE;
        counts.total >= FEWEST_INSTRUCTIONS
            && (counts.odd * 100 >= counts.total * ODD_SHARE || mostly_printable)
    }

    fn is_odd(&self, instruction: &Instruction) -> bool {
        is_rare(instruction)
            || instruction.has_segment_prefix()
            || is_register_swap(instruction)
            || self.points_outside(instruction)
    }

    fn points_outside(&self, instruction: &Instruction) -> bool {
        let memory = (0..instruction.op_count())
            .any(|operand| instruction.op_kind(operand) == OpKind::Memory);
        let address = if instruction.is_ip_rel_memory_operand() {
            Some(instruction.ip_rel_memory_address())
        } else {
            let absolute = instruction.memory_base() == Register::None
                && instruction.memory_index() == Register::None;
            absolute.then(|| instruction.memory_displacement64())
        };
        memory && address.is_some_and(|address| !self.image.is_backed(address))
    }
}
