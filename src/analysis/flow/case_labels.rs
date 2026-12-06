use iced_x86::{Instruction, OpKind, Register};

use crate::analysis::code_map::{Evidence, Flag, Place};
use crate::analysis::flow::machine_state::Value;
use crate::analysis::flow::{Flow, Note, Run};

const MOST_CELLS: u64 = 4096;
const FEWEST_CELLS: usize = 3;

impl Flow<'_> {
    pub(super) fn walk_case_labels(&mut self, instruction: &Instruction, run: &Run) -> bool {
        let Some(base) = self.unbounded_table(instruction, run) else {
            return false;
        };
        let Some(entry) = self.calls.entry(run.owner) else {
            return false;
        };
        let Some(end) = self.known_end(entry) else {
            return false;
        };
        let width = self.image.pointer_width.pointer_bytes();
        let targets: Vec<u64> = self
            .table_cells(base, run.current)
            .into_iter()
            .take_while(|&target| target >= entry && target < end)
            .collect();
        if targets.len() < FEWEST_CELLS {
            return false;
        }
        let cells = targets.len() as u64 * width as u64;
        self.map.set_range(self.image, base, cells, Flag::TableData);
        let mut distinct = targets.clone();
        distinct.sort_unstable();
        distinct.dedup();
        self.set_note(run.current, Note::JumpTable(distinct.len()));
        for target in distinct {
            self.stage_branch(target, run);
        }
        true
    }

    fn unbounded_table(&self, instruction: &Instruction, run: &Run) -> Option<u64> {
        let width = self.image.pointer_width.pointer_bytes();
        let scaled = instruction.op0_kind() == OpKind::Memory
            && instruction.memory_index() != Register::None
            && instruction.memory_index_scale() as usize == width;
        if !scaled || instruction.is_ip_rel_memory_operand() {
            return None;
        }
        let base = match instruction.memory_base() {
            Register::None => 0,
            register => match run.state.register(register) {
                Value::Const(value) => value,
                _ => return None,
            },
        };
        Some(
            run.mode
                .wrap(base.wrapping_add(instruction.memory_displacement64())),
        )
    }

    fn table_cells(&self, base: u64, jump: u64) -> Vec<u64> {
        let width = self.image.pointer_width.pointer_bytes();
        let region = self.image.region_at(jump).map(|region| region.start);
        let mut targets = Vec::new();
        for index in 0..MOST_CELLS {
            let cell = base.wrapping_add(index * width as u64);
            let taken = Place::at(self.image, cell).is_none_or(|place| {
                let marks = self.map.marks(place);
                self.map.start_evidence(place) != Evidence::None
                    || marks.has(Flag::TableData)
                    || marks.has(Flag::BranchTarget)
            });
            let target = self.image.load(cell, width).filter(|_| !taken);
            let Some(target) = target.filter(|_| !self.image.is_writable(cell)) else {
                break;
            };
            let same_region = self.image.region_at(target).map(|region| region.start) == region;
            if !self.image.is_executable(target) || !same_region {
                break;
            }
            targets.push(target);
        }
        targets
    }
}
