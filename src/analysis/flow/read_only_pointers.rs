use iced_x86::{Instruction, OpKind, Register};

use crate::analysis::flow::Flow;
use crate::analysis::flow::machine_state::{MachineState, Value};
use crate::analysis::flow::value_tracking::memory_address;

impl Flow<'_> {
    pub(super) fn through_read_only(
        &self,
        value: Value,
        instruction: &Instruction,
        state: &MachineState,
    ) -> Value {
        let fixed = instruction.is_ip_rel_memory_operand()
            || instruction.memory_base() == Register::None
                && instruction.memory_index() == Register::None;
        if value != Value::Unknown || instruction.op0_kind() != OpKind::Memory || !fixed {
            return value;
        }
        let Value::Const(cell) = memory_address(state, instruction) else {
            return value;
        };
        if self.import_at(cell).is_some() {
            return value;
        }
        let relocated = self.image.relocated();
        let found = match relocated.binary_search_by_key(&cell, |entry| entry.0) {
            Ok(index) => Some(relocated[index].1),
            Err(_) if !self.image.is_writable(cell) => {
                let width = self.image.pointer_width.pointer_bytes();
                self.image.load(cell, width)
            }
            Err(_) => None,
        };
        match found {
            Some(target) if self.image.is_executable(target) => Value::Const(target),
            _ => value,
        }
    }
}
