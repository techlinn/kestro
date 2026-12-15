use iced_x86::{ConditionCode, FlowControl, Instruction, Mnemonic, OpKind};

use crate::analysis::code_map::Place;
use crate::analysis::flow::machine_state::{
    Index, IndexBound, MachineState, Value, register_index,
};
use crate::analysis::flow::{Flow, Run, Seed, Task};
use crate::loader::Bitness;

const FIRST_INSTRUCTIONS: usize = 8;

#[derive(Clone, Copy)]
pub(super) struct EdgeFact {
    condition: ConditionCode,
    equal: Option<(usize, u64)>,
    bound: Option<IndexBound>,
}

impl Flow<'_> {
    pub(super) fn keep_edge_facts(
        &mut self,
        instruction: &Instruction,
        condition: ConditionCode,
        run: &mut Run,
    ) {
        let equal = self.compared_whole_register(run);
        let target = run.mode.wrap(instruction.near_branch_target());
        let taken_equal = equal.filter(|_| condition == ConditionCode::e);
        let (flags, registers) = self.read_first(target, run.mode);
        let uses_equal = taken_equal.is_some_and(|(index, _)| registers & (1 << index) != 0);
        let bound = run
            .state
            .taken_bound(condition)
            .filter(|&(index, _)| matches!(index, Index::Register(read) if registers & (1 << read) != 0))
            .map(|(index, largest)| run.state.bounded(index, largest, 0));
        if flags || uses_equal || bound.is_some() {
            let fact = EdgeFact {
                condition,
                equal: taken_equal.filter(|_| uses_equal),
                bound,
            };
            self.edge_facts.insert((run.current, target), fact);
        }
        if let Some((index, value)) = equal.filter(|_| condition == ConditionCode::ne) {
            run.state.set_full_register(index, Value::Const(value));
        }
    }

    fn read_first(&mut self, start: u64, mode: Bitness) -> (bool, u16) {
        let (mut reads, mut written) = (0u16, 0u16);
        let mut at = start;
        for _ in 0..FIRST_INSTRUCTIONS {
            let Some(instruction) = self.decoding.decode(mode, at) else {
                break;
            };
            if instruction.rflags_read() != 0 {
                return (true, reads);
            }
            let (read, write) = self.register_use(&instruction);
            reads |= read & !written;
            written |= write;
            if instruction.rflags_modified() != 0 || instruction.flow_control() != FlowControl::Next
            {
                break;
            }
            at = instruction.next_ip();
        }
        (false, reads)
    }

    fn compared_whole_register(&mut self, run: &Run) -> Option<(usize, u64)> {
        let at = self.trail.len().checked_sub(2)?;
        let compare = *self.trail_instructions(at, at + 1, run.mode).first()?;
        let width = match run.mode {
            Bitness::Bits32 => 4,
            Bitness::Bits64 => 8,
        };
        let register = compare.op0_register();
        let immediate = matches!(
            compare.op1_kind(),
            OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32
                | OpKind::Immediate32to64
        );
        let whole = compare.op0_kind() == OpKind::Register && register.size() == width;
        if compare.mnemonic() != Mnemonic::Cmp || !whole || !immediate {
            return None;
        }
        let value = run.mode.wrap(compare.immediate(1));
        Some((register_index(register)?, value))
    }

    pub(super) fn edge_seed(&mut self, task: &Task) -> Option<Seed> {
        let from = task.from?;
        if task.address == from.end {
            return None;
        }
        let fact = self.edge_facts.remove(&(from.address, task.address))?;
        let place = Place::at(self.image, task.address)?;
        if self.map.start_evidence(place) >= task.evidence {
            return None;
        }
        let mut state = MachineState::at_join(task.mode);
        state.assume(fact.condition);
        if let Some((index, value)) = fact.equal {
            state.set_full_register(index, Value::Const(value));
        }
        state.bound = fact.bound;
        if fact.bound.is_some() {
            self.state_at_bound.clone_from(&state);
        }
        Some(Seed {
            state,
            keeps_head: true,
        })
    }
}
