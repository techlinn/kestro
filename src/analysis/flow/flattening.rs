use iced_x86::{FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpKind};

use crate::analysis::flow::machine_state::{MachineState, Value};
use crate::analysis::flow::value_tracking::{operand_value, track};
use crate::analysis::flow::{Flow, Note, Run};
use crate::loader::Bitness;

const LONGEST_DISPATCH: usize = 256;

fn dispatches(instruction: &Instruction) -> bool {
    matches!(
        instruction.mnemonic(),
        Mnemonic::Mov
            | Mnemonic::Movzx
            | Mnemonic::Movsxd
            | Mnemonic::Cmp
            | Mnemonic::Sub
            | Mnemonic::Add
            | Mnemonic::Test
            | Mnemonic::Lea
            | Mnemonic::Nop
    )
}

fn continues_dispatch(instruction: &Instruction) -> bool {
    let copies = matches!(
        instruction.mnemonic(),
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsxd
    ) && matches!(instruction.op1_kind(), OpKind::Register | OpKind::Memory);
    copies
        || matches!(
            instruction.flow_control(),
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
        )
        || matches!(
            instruction.mnemonic(),
            Mnemonic::Cmp | Mnemonic::Sub | Mnemonic::Test
        )
}

impl Flow<'_> {
    fn loads_known_cell(&mut self, target: u64, run: &mut Run) -> bool {
        let Some(first) = self.decoding.decode(run.mode, target) else {
            return false;
        };
        if first.mnemonic() != Mnemonic::Mov || first.op1_kind() != OpKind::Memory {
            return false;
        }
        let memory = self.memory();
        matches!(
            operand_value(&mut run.state, &memory, &first, 1),
            Value::Const(_)
        )
    }

    fn dispatch_step(
        &mut self,
        state: &mut MachineState,
        at: u64,
        mode: Bitness,
    ) -> Option<(u64, bool)> {
        let instruction = self.decoding.decode(mode, at)?;
        let next = mode.wrap(instruction.next_ip());
        match instruction.flow_control() {
            FlowControl::ConditionalBranch => {
                let taken = state.condition(instruction.condition_code())?;
                let target = mode.wrap(instruction.near_branch_target());
                Some((if taken { target } else { next }, true))
            }
            FlowControl::UnconditionalBranch if instruction.op0_kind() != OpKind::Memory => {
                Some((mode.wrap(instruction.near_branch_target()), false))
            }
            FlowControl::Next if dispatches(&instruction) => {
                let memory = self.memory();
                let mut info = InstructionInfoFactory::new();
                track(state, &memory, &instruction, &mut info);
                Some((next, false))
            }
            _ => None,
        }
    }

    pub(super) fn flattened_successor(&mut self, target: u64, run: &mut Run) -> Option<u64> {
        if !self.loads_known_cell(target, run) {
            return None;
        }
        let mut state = run.state.clone();
        let mut at = target;
        let mut decided = false;
        for _ in 0..LONGEST_DISPATCH {
            let Some((next, branch)) = self.dispatch_step(&mut state, at, run.mode) else {
                return decided.then_some(at);
            };
            decided |= branch;
            at = next;
            let lands = self.decoding.decode(run.mode, next);
            if branch && lands.is_some_and(|instruction| !continues_dispatch(&instruction)) {
                return Some(next);
            }
        }
        None
    }

    pub(super) fn link_flattened(&mut self, target: u64, run: &mut Run) {
        let Some(successor) = self.flattened_successor(target, run) else {
            return;
        };
        if successor == target {
            return;
        }
        self.set_note(run.current, Note::Flattened(successor));
        self.add_edge(run.current, successor);
        self.mark_decision(run);
    }
}
