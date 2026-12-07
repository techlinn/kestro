use iced_x86::{Instruction, InstructionInfoFactory, Mnemonic, OpKind, Register};

use crate::analysis::code_map::Flag;
use crate::analysis::flow::known_bits::Bits;
use crate::analysis::flow::machine_state::{MachineState, Value, low_mask};
use crate::analysis::flow::replay::Replay;
use crate::analysis::flow::value_tracking::memory_address;
use crate::analysis::flow::{Flow, Note, Run, Step};
use crate::loader::{Bitness, Image};

const LONGEST_SLICE: usize = 30;
const MOST_CELLS: u64 = 256;
const FEWEST_CELLS: usize = 2;
const MOST_INDEX_BITS: u32 = 8;

fn applies_key(instruction: &Instruction) -> bool {
    let immediate = instruction.op_count() == 2
        && !matches!(instruction.op1_kind(), OpKind::Register | OpKind::Memory);
    match instruction.mnemonic() {
        Mnemonic::Not | Mnemonic::Neg | Mnemonic::Bswap => true,
        Mnemonic::Xor | Mnemonic::Add | Mnemonic::Sub | Mnemonic::Rol | Mnemonic::Ror => immediate,
        _ => false,
    }
}

fn seed_cell(
    state: &mut MachineState,
    instruction: &Instruction,
    image: &Image,
    cell: u64,
) -> Option<(u64, u64)> {
    state.set_register(instruction.memory_index(), Value::Const(cell));
    let Value::Const(address) = memory_address(state, instruction) else {
        return None;
    };
    let bits = image.load(address, instruction.memory_size().size())?;
    Some((bits, address))
}

fn indexed_load(instruction: &Instruction) -> bool {
    matches!(
        instruction.mnemonic(),
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd
    ) && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Memory
        && instruction.memory_index() != Register::None
}

impl Flow<'_> {
    pub(super) fn jump_otherwise(
        &mut self,
        instruction: &Instruction,
        run: &mut Run,
        constant_index: bool,
    ) -> Option<Step> {
        if let Some(step) = self.jump_through_set(instruction, run) {
            return Some(step);
        }
        if constant_index {
            return None;
        }
        if let Some(step) = self.jump_through_bounded_index(instruction, run) {
            return Some(step);
        }
        if let Some(step) = self.jump_through_constants(instruction, run) {
            return Some(step);
        }
        self.jump_through_encoded_table(instruction, run)
    }

    fn jump_through_bounded_index(
        &mut self,
        instruction: &Instruction,
        run: &mut Run,
    ) -> Option<Step> {
        let index = instruction.memory_index();
        if instruction.op0_kind() != OpKind::Memory || index == Register::None {
            return None;
        }
        let width = u32::try_from(index.size() * 8).ok()?;
        let known = Bits::of(run.state.register(index), width);
        let unknown = low_mask(width) & !known.known;
        if unknown == 0 || unknown.count_ones() > MOST_INDEX_BITS {
            return None;
        }
        let mut targets = Vec::new();
        let mut free = 0;
        loop {
            let mut state = run.state.clone();
            state.set_register(index, Value::Const(known.ones | free));
            let [target] = self.state_targets(instruction, &state)?[..] else {
                return None;
            };
            if !self.image.runs_at(target) {
                return None;
            }
            targets.push(target);
            free = free.wrapping_sub(unknown) & unknown;
            if free == 0 {
                break;
            }
        }
        targets.sort_unstable();
        targets.dedup();
        let note = if unknown == 0xff {
            Note::BytecodeDispatch(targets.len())
        } else {
            Note::JumpTable(targets.len())
        };
        self.set_note(run.current, note);
        self.mark_decision(run);
        for &target in &targets {
            self.stage_branch(target, run);
        }
        Some(Step::Stop)
    }

    fn slice_before_jump(&mut self, run: &Run) -> Option<Vec<Instruction>> {
        let end = self.trail.len().checked_sub(1)?;
        let first = end.saturating_sub(LONGEST_SLICE).max(run.head);
        Some(self.trail_instructions(first, end, run.mode))
    }

    fn jump_through_encoded_table(
        &mut self,
        instruction: &Instruction,
        run: &mut Run,
    ) -> Option<Step> {
        let decoded = self.slice_before_jump(run)?;
        let at = decoded.iter().rposition(indexed_load)?;
        if !decoded[at + 1..].iter().any(applies_key) {
            return None;
        }
        let load = decoded[at];
        let mut targets = Vec::new();
        let mut cells = Vec::new();
        for cell in 0..MOST_CELLS {
            let Some((target, address)) =
                self.encoded_target(instruction, run.mode, &decoded, &load, cell)
            else {
                break;
            };
            targets.push(target);
            cells.push(address);
        }
        if targets.len() < FEWEST_CELLS {
            return None;
        }
        let len = u64::try_from(load.memory_size().size()).unwrap_or(0);
        for address in cells {
            self.map
                .set_range(self.image, address, len, Flag::TableData);
        }
        targets.sort_unstable();
        targets.dedup();
        Some(self.jump_to_targets(&targets, run))
    }

    fn encoded_target(
        &mut self,
        jump: &Instruction,
        mode: Bitness,
        slice: &[Instruction],
        load: &Instruction,
        cell: u64,
    ) -> Option<(u64, u64)> {
        let image = self.image;
        let replay = Replay {
            image,
            reads_tables: true,
            trail: slice,
        };
        let mut raw = None;
        let mut info = InstructionInfoFactory::new();
        let start = MachineState::at_join(mode);
        let state = replay.run(start, &mut info, |instruction, state, _| {
            if instruction.ip() == load.ip() {
                raw = seed_cell(state, instruction, image, cell);
            }
            Some(false)
        })?;
        let [target] = self.state_targets(jump, &state)?[..] else {
            return None;
        };
        let (bits, address) = raw?;
        (bits != target && image.runs_at(target)).then_some((target, address))
    }

    fn jump_through_constants(&mut self, instruction: &Instruction, run: &mut Run) -> Option<Step> {
        let slice = self.slice_before_jump(run)?;
        let replay = Replay {
            image: self.image,
            reads_tables: true,
            trail: &slice,
        };
        let mut info = InstructionInfoFactory::new();
        let start = MachineState::at_join(run.mode);
        let state = replay.run(start, &mut info, |_, _, _| Some(false))?;
        let targets = self.state_targets(instruction, &state)?;
        Some(self.jump_to_targets(&targets, run))
    }
}
