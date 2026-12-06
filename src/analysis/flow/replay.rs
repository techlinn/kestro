use iced_x86::{Instruction, InstructionInfoFactory};

use crate::analysis::flow::machine_state::MachineState;
use crate::analysis::flow::value_sets::track_members;
use crate::analysis::flow::value_tracking::{Memory, track};
use crate::loader::Image;

pub(super) struct Replay<'a> {
    pub(super) image: &'a Image,
    pub(super) reads_tables: bool,
    pub(super) trail: &'a [Instruction],
}

impl<'a> Replay<'a> {
    pub(super) fn memory(&self) -> Memory<'a> {
        Memory {
            image: self.image,
            reads_tables: self.reads_tables,
        }
    }

    pub(super) fn run<F>(
        &self,
        mut state: MachineState,
        info: &mut InstructionInfoFactory,
        mut handled: F,
    ) -> Option<MachineState>
    where
        F: FnMut(&Instruction, &mut MachineState, &mut InstructionInfoFactory) -> Option<bool>,
    {
        let memory = self.memory();
        for instruction in self.trail {
            if handled(instruction, &mut state, info)? {
                continue;
            }
            if state.holds_sets() {
                track_members(&mut state, &memory, instruction, info);
            } else {
                track(&mut state, &memory, instruction, info);
            }
        }
        Some(state)
    }
}
