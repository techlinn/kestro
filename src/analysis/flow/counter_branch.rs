use iced_x86::{ConditionCode, Instruction, Mnemonic, Register};

use crate::analysis::flow::machine_state::{Value, low_mask};
use crate::analysis::flow::{Flow, Run};

impl Flow<'_> {
    pub(super) fn counter_branch(
        &mut self,
        instruction: &Instruction,
        run: &mut Run,
    ) -> Option<bool> {
        let counter = match instruction.mnemonic() {
            Mnemonic::Jcxz => Register::CX,
            Mnemonic::Jecxz => Register::ECX,
            Mnemonic::Jrcxz => Register::RCX,
            Mnemonic::Loop | Mnemonic::Loope | Mnemonic::Loopne => {
                self.loop_counter(instruction)?
            }
            _ => return None,
        };
        let bits = u32::try_from(counter.size() * 8).unwrap_or(64);
        let Value::Const(value) = run.state.register(counter) else {
            let decrements = matches!(
                instruction.mnemonic(),
                Mnemonic::Loop | Mnemonic::Loope | Mnemonic::Loopne
            );
            if decrements {
                run.state.set_register(counter, Value::Unknown);
            }
            return None;
        };
        let value = value & low_mask(bits);
        match instruction.mnemonic() {
            Mnemonic::Jcxz | Mnemonic::Jecxz | Mnemonic::Jrcxz => Some(value == 0),
            mnemonic => {
                let left = value.wrapping_sub(1) & low_mask(bits);
                run.state.set_register(counter, Value::Const(left));
                let zero = run.state.condition(ConditionCode::e);
                match mnemonic {
                    _ if left == 0 => Some(false),
                    Mnemonic::Loope => zero,
                    Mnemonic::Loopne => zero.map(|zero| !zero),
                    _ => Some(true),
                }
            }
        }
    }

    fn loop_counter(&mut self, instruction: &Instruction) -> Option<Register> {
        self.info
            .info(instruction)
            .used_registers()
            .iter()
            .map(iced_x86::UsedRegister::register)
            .find(|register| register.full_register() == Register::RCX)
    }
}
