use iced_x86::{FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpKind, Register};

use crate::analysis::code_map::Place;

use crate::analysis::flow::machine_state::{MachineState, Value};
use crate::analysis::flow::value_tracking::{operand_value, track};
use crate::analysis::flow::{Flow, Note, Run};
use crate::analysis::xrefs::Reference;
use crate::loader::Bitness;

const LONGEST_DISPATCH: usize = 256;
const LONGEST_STATE_SEARCH: usize = 16;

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

fn same_cell(store: &Instruction, load: &Instruction) -> bool {
    store.op0_kind() == OpKind::Memory
        && store.memory_base() == load.memory_base()
        && store.memory_index() == load.memory_index()
        && store.memory_index_scale() == load.memory_index_scale()
        && store.memory_displacement64() == load.memory_displacement64()
}

fn steps_value(instruction: &Instruction) -> bool {
    matches!(
        instruction.mnemonic(),
        Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Lea
            | Mnemonic::Adc
            | Mnemonic::Sbb
    )
}

fn counter_step(
    instruction: &Instruction,
    load: &Instruction,
    source: &mut Option<Register>,
) -> Option<bool> {
    if let Some(register) = *source {
        let writes = instruction.op0_kind() == OpKind::Register
            && instruction.op0_register().full_register() == register;
        return writes.then(|| steps_value(instruction));
    }
    if !same_cell(instruction, load) {
        return None;
    }
    if instruction.mnemonic() == Mnemonic::Mov && instruction.op1_kind() == OpKind::Register {
        *source = Some(instruction.op1_register().full_register());
        return None;
    }
    Some(steps_value(instruction))
}

impl Flow<'_> {
    fn instruction_before(&self, address: u64) -> Option<u64> {
        let place = Place::at(self.image, address)?;
        let before = self.map.instruction_ending_at(place)?;
        let offset = u64::try_from(before.offset).ok()?;
        Some(self.image.spans()[before.span].start + offset)
    }

    fn writes_cell(&mut self, at: u64, load: &Instruction, mode: Bitness) -> bool {
        self.decoding.decode(mode, at).is_some_and(|instruction| {
            let reads = matches!(instruction.mnemonic(), Mnemonic::Cmp | Mnemonic::Test);
            !reads && same_cell(&instruction, load)
        })
    }

    fn stores_counter(&mut self, load: &Instruction, run: &Run) -> bool {
        let mut at = run.current;
        let mut source = None;
        for _ in 0..LONGEST_STATE_SEARCH {
            let Some(instruction) = self
                .instruction_before(at)
                .and_then(|before| self.decoding.decode(run.mode, before))
            else {
                return false;
            };
            if instruction.flow_control() != FlowControl::Next {
                return false;
            }
            at = instruction.ip();
            if let Some(counter) = counter_step(&instruction, load, &mut source) {
                return counter;
            }
        }
        false
    }

    fn loads_known_cell(&mut self, target: u64, run: &mut Run) -> Option<Instruction> {
        let first = self.decoding.decode(run.mode, target)?;
        if first.mnemonic() != Mnemonic::Mov || first.op1_kind() != OpKind::Memory {
            return None;
        }
        let memory = self.memory();
        let known = matches!(
            operand_value(&mut run.state, &memory, &first, 1),
            Value::Const(_)
        );
        (known && !self.stores_counter(&first, run)).then_some(first)
    }

    fn dispatch_step(
        &mut self,
        state: &mut MachineState,
        at: u64,
        mode: Bitness,
    ) -> Option<(u64, Option<bool>)> {
        let instruction = self.decoding.decode(mode, at)?;
        let next = mode.wrap(instruction.next_ip());
        match instruction.flow_control() {
            FlowControl::ConditionalBranch => {
                let taken = state.condition(instruction.condition_code())?;
                let target = mode.wrap(instruction.near_branch_target());
                Some((if taken { target } else { next }, Some(true)))
            }
            FlowControl::UnconditionalBranch if instruction.op0_kind() != OpKind::Memory => {
                Some((mode.wrap(instruction.near_branch_target()), Some(false)))
            }
            FlowControl::Next if dispatches(&instruction) => {
                let memory = self.memory();
                let mut info = InstructionInfoFactory::new();
                track(state, &memory, &instruction, &mut info);
                Some((next, None))
            }
            _ => None,
        }
    }

    pub(super) fn flattened_successor(&mut self, target: u64, run: &mut Run) -> Option<u64> {
        let load = self.loads_known_cell(target, run)?;
        let mut state = run.state.clone();
        let mut at = target;
        let mut decided = false;
        let mut landed = target;
        for _ in 0..LONGEST_DISPATCH {
            if self.writes_cell(at, &load, run.mode) {
                return decided.then_some(landed);
            }
            let Some((next, jump)) = self.dispatch_step(&mut state, at, run.mode) else {
                return decided.then_some(landed);
            };
            let branch = jump == Some(true);
            decided |= branch;
            if jump.is_some() {
                landed = next;
            }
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

    fn entered_by_jump(&self, address: u64) -> bool {
        self.references
            .to(Reference::Jump, address)
            .next()
            .is_some()
            || self
                .references
                .to(Reference::Branch, address)
                .next()
                .is_some()
    }

    fn sets_state_alone(&mut self, jump: u64, mode: Bitness) -> bool {
        let Some(load) = self
            .decoding
            .decode(mode, jump)
            .and_then(|instruction| self.decoding.decode(mode, instruction.near_branch_target()))
        else {
            return false;
        };
        let mut wanted = None;
        let mut at = jump;
        for _ in 0..LONGEST_STATE_SEARCH {
            if self.entered_by_jump(at) {
                return false;
            }
            let Some(instruction) = self
                .instruction_before(at)
                .and_then(|before| self.decoding.decode(mode, before))
                .filter(|instruction| instruction.flow_control() == FlowControl::Next)
            else {
                return false;
            };
            at = instruction.ip();
            let defines = match wanted {
                None => same_cell(&instruction, &load),
                Some(register) => {
                    instruction.op0_kind() == OpKind::Register
                        && instruction.op0_register().full_register() == register
                }
            };
            if !defines {
                continue;
            }
            if instruction.mnemonic() != Mnemonic::Mov {
                return false;
            }
            match instruction.op1_kind() {
                OpKind::Register => wanted = Some(instruction.op1_register().full_register()),
                OpKind::Memory => return false,
                _ => return true,
            }
        }
        false
    }

    pub(in crate::analysis) fn drop_shared_flattened(&mut self) {
        let mode = self.image.bitness;
        let shared: Vec<u64> = self
            .notes
            .iter()
            .filter(|(_, note)| matches!(note, Note::Flattened(_)))
            .map(|(&at, _)| at)
            .collect();
        for at in shared {
            if !self.sets_state_alone(at, mode) {
                self.notes.remove(&at);
            }
        }
    }
}
