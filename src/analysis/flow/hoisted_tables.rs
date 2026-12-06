use iced_x86::{Instruction, Mnemonic, OpAccess, OpKind};

use crate::analysis::code_map::{Evidence, Flag, LABEL_OWNER, NO_OWNER, Place};
use crate::analysis::flow::jump_table::{Dispatch, enumerate_cases};
use crate::analysis::flow::machine_state::{IndexBound, MachineState, Value};
use crate::analysis::flow::{Flow, Note, Run, Source, Task};
use crate::analysis::hashing::FastSet;
use crate::loader::Bitness;

const MOST_ROUNDS: usize = 4;
const MOST_VISITS: usize = 4096;
const LONGEST_INSTRUCTION: u64 = 15;

pub(super) struct HoistedTable {
    jump: u64,
    owner: u32,
    mode: Bitness,
    bound: IndexBound,
    state: MachineState,
    since_bound: Vec<Instruction>,
    registers: u16,
}

enum Definition {
    Untouched,
    Constant(u64),
    Other,
}

fn access_reads(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn access_writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn loaded_constant(instruction: &Instruction, mode: Bitness) -> Option<u64> {
    let width = match mode {
        Bitness::Bits32 => 4,
        Bitness::Bits64 => 8,
    };
    if instruction.op0_kind() != OpKind::Register || instruction.op0_register().size() != width {
        return None;
    }
    match instruction.mnemonic() {
        Mnemonic::Lea if instruction.is_ip_rel_memory_operand() => {
            Some(instruction.ip_rel_memory_address())
        }
        Mnemonic::Lea if instruction.memory_base() == iced_x86::Register::None => {
            let no_index = instruction.memory_index() == iced_x86::Register::None;
            no_index.then(|| instruction.memory_displacement64())
        }
        Mnemonic::Mov
            if matches!(
                instruction.op1_kind(),
                OpKind::Immediate32to64 | OpKind::Immediate64 | OpKind::Immediate32
            ) =>
        {
            Some(instruction.immediate(1))
        }
        _ => None,
    }
}

impl Flow<'_> {
    pub(super) fn keep_hoisted_table(&mut self, jump: &Instruction, bound: IndexBound, run: &Run) {
        let real_owner = run.owner != NO_OWNER && run.owner != LABEL_OWNER;
        if run.evidence != Evidence::Flow || !real_owner || self.trail.is_empty() {
            return;
        }
        let end = self.trail.len() - 1;
        let since_bound = self.trail_instructions(bound.trail_len.min(end), end, run.mode);
        let registers = self.unknown_bases(&since_bound, jump, run.mode);
        if registers == 0 {
            return;
        }
        self.hoisted.push(HoistedTable {
            jump: run.current,
            owner: run.owner,
            mode: run.mode,
            bound,
            state: self.state_at_bound.clone(),
            since_bound,
            registers,
        });
    }

    fn unknown_bases(
        &mut self,
        since_bound: &[Instruction],
        jump: &Instruction,
        mode: Bitness,
    ) -> u16 {
        let (mut read, mut written) = (0u16, 0u16);
        for instruction in since_bound.iter().chain([jump]) {
            let (reads, writes) = self.register_use(instruction);
            read |= reads & !written;
            written |= writes;
        }
        let unknown = (0..16)
            .filter(|&index| self.state_at_bound.full_register(index) == Value::Unknown)
            .fold(0u16, |mask, index| mask | 1 << index);
        read & unknown & self.saved_registers(mode)
    }

    pub(super) fn register_use(&mut self, instruction: &Instruction) -> (u16, u16) {
        let (mut reads, mut writes) = (0u16, 0u16);
        for used in self.info.info(instruction).used_registers() {
            let register = used.register().full_register();
            let bit = if register.is_gpr() {
                1u16 << register.number()
            } else {
                0
            };
            if access_reads(used.access()) {
                reads |= bit;
            }
            if access_writes(used.access()) {
                writes |= bit;
            }
        }
        (reads, writes)
    }

    pub(in crate::analysis) fn resolve_hoisted_tables(&mut self) {
        for _ in 0..MOST_ROUNDS {
            let mut pending = std::mem::take(&mut self.hoisted);
            if pending.is_empty() {
                return;
            }
            pending.sort_by_key(|table| table.jump);
            pending.dedup_by_key(|table| table.jump);
            let mut by_target: Vec<(u64, u64)> =
                self.edges.iter().map(|(from, to)| (to, from)).collect();
            by_target.sort_unstable();
            by_target.dedup();
            let resolved = pending
                .iter()
                .filter(|table| self.resolve_hoisted(table, &by_target))
                .count();
            if resolved == 0 {
                return;
            }
            self.drain_tasks();
        }
    }

    fn resolve_hoisted(&mut self, table: &HoistedTable, by_target: &[(u64, u64)]) -> bool {
        let Some(place) = Place::at(self.image, table.jump) else {
            return false;
        };
        if self.map.start_evidence(place) != Evidence::Flow || self.notes.contains_key(&table.jump)
        {
            return false;
        }
        let mut state = table.state.clone();
        let mut seeded = false;
        for index in (0..16).filter(|&index| table.registers & (1 << index) != 0) {
            if let Some(value) = self.reaching_constant(table, index, by_target) {
                state.set_full_register(index, Value::Const(value));
                seeded = true;
            }
        }
        let Some(jump) = self
            .decoding
            .decode(table.mode, table.jump)
            .filter(|_| seeded)
        else {
            return false;
        };
        let dispatch = Dispatch {
            image: self.image,
            bound: table.bound,
            state_at_bound: &state,
            since_bound: &table.since_bound,
            jump: &jump,
        };
        let Some(cases) = enumerate_cases(&dispatch, &mut self.info) else {
            return false;
        };
        self.set_note(table.jump, Note::JumpTable(cases.targets.len()));
        for &(cell, len) in &cases.cells {
            self.map
                .set_range(self.image, cell, u64::from(len), Flag::TableData);
        }
        let from = Source {
            address: table.jump,
            end: table.mode.wrap(jump.next_ip()),
            place,
        };
        for &target in &cases.targets {
            self.map.set_at(self.image, target, Flag::BranchTarget);
            self.tasks.push(Task {
                address: target,
                owner: table.owner,
                evidence: Evidence::Flow,
                mode: table.mode,
                enters_function: false,
                return_consumed: false,
                fresh_function: false,
                from: Some(from),
            });
        }
        true
    }

    fn reaching_constant(
        &mut self,
        table: &HoistedTable,
        index: usize,
        by_target: &[(u64, u64)],
    ) -> Option<u64> {
        let entry = self.calls.entry(table.owner)?;
        let mut stack = self.predecessors(table.jump, by_target, table.mode);
        let mut seen = FastSet::default();
        let mut value = None;
        while let Some(address) = stack.pop() {
            if !seen.insert(address) {
                continue;
            }
            if seen.len() > MOST_VISITS {
                return None;
            }
            let goes_on = match self.definition(address, index, table.mode) {
                Definition::Constant(found) if value.is_none_or(|old| old == found) => {
                    value = Some(found);
                    true
                }
                Definition::Untouched if address != entry => {
                    let before = self.predecessors(address, by_target, table.mode);
                    stack.extend(before.iter().copied());
                    !before.is_empty()
                }
                _ => false,
            };
            if !goes_on {
                return None;
            }
        }
        value
    }

    fn predecessors(&mut self, address: u64, by_target: &[(u64, u64)], mode: Bitness) -> Vec<u64> {
        let first = by_target.partition_point(|&(to, _)| to < address);
        let mut found: Vec<u64> = by_target[first..]
            .iter()
            .take_while(|&&(to, _)| to == address)
            .map(|&(_, from)| from)
            .collect();
        for back in 1..=LONGEST_INSTRUCTION {
            let before = address.wrapping_sub(back);
            let steps = Place::at(self.image, before).is_some_and(|place| {
                self.map.start_evidence(place) == Evidence::Flow
                    && self.map.marks(place).has(Flag::Steps)
            });
            let reaches = steps
                && self
                    .decoding
                    .decode(mode, before)
                    .is_some_and(|instruction| instruction.len() as u64 == back);
            if reaches {
                found.push(before);
            }
        }
        found
    }

    fn definition(&mut self, address: u64, index: usize, mode: Bitness) -> Definition {
        let walked = Place::at(self.image, address)
            .is_some_and(|place| self.map.start_evidence(place) == Evidence::Flow);
        let Some(instruction) = self.decoding.decode(mode, address).filter(|_| walked) else {
            return Definition::Untouched;
        };
        let writes = self
            .info
            .info(&instruction)
            .used_registers()
            .iter()
            .any(|used| {
                let register = used.register().full_register();
                register.is_gpr() && register.number() == index && access_writes(used.access())
            });
        if !writes {
            return Definition::Untouched;
        }
        loaded_constant(&instruction, mode).map_or(Definition::Other, Definition::Constant)
    }
}
