use iced_x86::Instruction;

use crate::analysis::flow::call_returns::Exit;
use crate::analysis::flow::machine_state::{Carried, MachineState};
use crate::analysis::flow::{Flow, Run, Seed, Task};
use crate::loader::{Bitness, FileFormat};

// ebx, ebp, esi, edi
const SAVED_32: u16 = 0b1110_1000;
// rbx, rbp, r12 to r15
const SAVED_SYSV: u16 = 0b1111_0000_0010_1000;
const SAVED_WIN64: u16 = SAVED_SYSV | 0b1100_0000;

impl Flow<'_> {
    pub(super) fn saved_registers(&self, mode: Bitness) -> u16 {
        match (mode, self.program.format) {
            (Bitness::Bits32, _) => SAVED_32,
            (Bitness::Bits64, FileFormat::Pe) => SAVED_WIN64,
            (Bitness::Bits64, _) => SAVED_SYSV,
        }
    }

    pub(super) fn carried(&self, exit: Exit, mode: Bitness) -> Carried {
        let saved = self.saved_registers(mode);
        match exit {
            Exit::Balanced { pops, gives } => Carried {
                saved,
                pops: Some(pops),
                gives,
            },
            Exit::Registers => Carried {
                saved,
                pops: None,
                gives: None,
            },
            Exit::Unseen | Exit::Reset => Carried {
                saved: 0,
                pops: None,
                gives: None,
            },
        }
    }

    pub(super) fn import_exit(&self, mode: Bitness) -> Exit {
        let caller_cleans = mode == Bitness::Bits64 || self.program.format == FileFormat::Elf;
        if caller_cleans {
            Exit::Balanced {
                pops: 0,
                gives: None,
            }
        } else {
            Exit::Registers
        }
    }

    pub(super) fn exit_at_return(run: &Run, instruction: &Instruction, popped: i64) -> Exit {
        if run.state.depth() != Some(popped) {
            return Exit::Reset;
        }
        let pops = if instruction.op_count() > 0 {
            instruction.immediate16()
        } else {
            0
        };
        Exit::Balanced {
            pops,
            gives: run.state.return_address_register(),
        }
    }

    pub(super) fn seed_after_call(&self, exit: Exit, run: &mut Run, next: u64) {
        let carried = self.carried(exit, run.mode);
        run.seed = Self::seed(run.state.after_call(&carried, next));
    }

    fn seed(state: MachineState) -> Option<Seed> {
        let keeps_head = state.knows_registers(u16::MAX);
        (keeps_head || state.has_return_slot()).then_some(Seed { state, keeps_head })
    }

    pub(super) fn keep_call_state(&mut self, callee: u32, run: &mut Run) {
        let saved = self.saved_registers(run.mode);
        if self.calls.exit(callee) == Exit::Reset {
            return;
        }
        let knows_registers = run.state.knows_registers(saved);
        if knows_registers {
            self.mark_decision(run);
        }
        if knows_registers || run.state.has_return_slot() {
            self.after_calls
                .insert(run.current, (callee, run.state.clone()));
        }
    }

    pub(super) fn call_seed(&mut self, task: &Task) -> Option<Seed> {
        let from = task.from?;
        if task.enters_function {
            return None;
        }
        let (callee, state) = if task.address == from.end {
            self.after_calls.remove(&from.address)?
        } else {
            self.after_calls.get(&from.address).cloned()?
        };
        let carried = self.carried(self.calls.exit(callee), task.mode);
        Self::seed(state.after_call(&carried, task.address))
    }
}
