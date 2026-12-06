use iced_x86::{Instruction, InstructionInfoFactory, InstructionInfoOptions, OpKind};

use crate::analysis::code_map::Flag;
use crate::analysis::flow::machine_state::{MachineState, Value, low_mask, register_index};
use crate::analysis::flow::value_tracking::{
    CellStore, Memory, memory_address, operand_value, track,
};
use crate::analysis::flow::{Flow, Note, Run, Step};

const MOST_MEMBERS: usize = 8;
const MOST_COMBINATIONS: usize = 16;
const MOST_CHOICES: usize = 4;

#[derive(Clone, Copy)]
pub(super) struct Members {
    pub(super) list: [u64; MOST_MEMBERS],
    pub(super) len: usize,
    pub(super) width: u32,
}

impl Members {
    pub(super) fn values(&mut self) -> &mut [u64] {
        &mut self.list[..self.len]
    }
}

pub(super) fn members(value: Value) -> Option<Members> {
    let mut found = Members {
        list: [0; MOST_MEMBERS],
        len: 1,
        width: 64,
    };
    match value {
        Value::Const(bits) => found.list[0] = bits,
        Value::Known { known, ones } if known != 0 && known.wrapping_add(1) & known == 0 => {
            found.list[0] = ones & known;
            found.width = known.count_ones();
        }
        Value::Set {
            first,
            step,
            count,
            width,
        } => {
            found.width = u32::from(width);
            found.len = usize::from(count).min(MOST_MEMBERS);
            for (index, member) in (0u64..).zip(found.list.iter_mut()) {
                *member = first.wrapping_add(step.wrapping_mul(index)) & low_mask(found.width);
            }
        }
        _ => return None,
    }
    Some(found)
}

pub(super) fn from_members(list: &mut [u64], width: u32) -> Value {
    let mask = low_mask(width);
    for member in list.iter_mut() {
        *member &= mask;
    }
    list.sort_unstable();
    let mut len = usize::from(!list.is_empty());
    for index in 1..list.len() {
        if list[index] != list[len - 1] {
            list[len] = list[index];
            len += 1;
        }
    }
    let list = &list[..len];
    match list {
        [] => Value::Unknown,
        [only] if width >= 64 => Value::Const(*only),
        [only] => Value::Known {
            known: mask,
            ones: *only,
        },
        _ if len > MOST_MEMBERS => Value::Unknown,
        [first, second, ..] => {
            let step = second - first;
            let even = list.windows(2).all(|pair| pair[1] - pair[0] == step);
            match (even, u8::try_from(len), u8::try_from(width)) {
                (true, Ok(count), Ok(width)) => Value::Set {
                    first: *first,
                    step,
                    count,
                    width,
                },
                _ => Value::Unknown,
            }
        }
    }
}

pub(super) fn joined_value(left: Value, right: Value) -> Value {
    if left == right {
        return left;
    }
    let (Some(mut left), Some(mut right)) = (members(left), members(right)) else {
        return Value::Unknown;
    };
    if left.width != right.width {
        return Value::Unknown;
    }
    let mut all = [0; 2 * MOST_MEMBERS];
    let len = left.len + right.len;
    all[..left.len].copy_from_slice(left.values());
    all[left.len..len].copy_from_slice(right.values());
    from_members(&mut all[..len], left.width)
}

fn member_value(member: u64, width: u32) -> Value {
    if width >= 64 {
        Value::Const(member)
    } else {
        Value::Known {
            known: low_mask(width),
            ones: member,
        }
    }
}

struct Choices {
    registers: [(usize, Members); MOST_CHOICES],
    count: usize,
    combinations: usize,
}

fn choices(
    state: &MachineState,
    instruction: &Instruction,
    info: &mut InstructionInfoFactory,
) -> Option<Choices> {
    let used = info.info_options(instruction, InstructionInfoOptions::NO_MEMORY_USAGE);
    let read = used
        .used_registers()
        .iter()
        .filter_map(|register| register_index(register.register().full_register()))
        .fold(0u16, |mask, index| mask | 1 << index);
    let holding = read & state.set_mask();
    let mut found = Choices {
        registers: [(0, members(Value::Const(0))?); MOST_CHOICES],
        count: 0,
        combinations: 1,
    };
    for index in (0..16).filter(|&index| holding & (1 << index) != 0) {
        let set = members(state.full_register(index))?;
        *found.registers.get_mut(found.count)? = (index, set);
        found.count += 1;
        found.combinations = found.combinations.checked_mul(set.len)?;
    }
    (found.count > 0 && found.combinations <= MOST_COMBINATIONS).then_some(found)
}

fn choice_state(state: &MachineState, choices: &Choices, combination: usize) -> MachineState {
    let mut copy = state.clone();
    let mut rest = combination;
    for (index, set) in &choices.registers[..choices.count] {
        let member = set.list[rest % set.len];
        copy.set_full_register(*index, member_value(member, set.width));
        rest /= set.len;
    }
    copy
}

pub(super) fn track_members(
    state: &mut MachineState,
    memory: &Memory<'_>,
    instruction: &Instruction,
    info: &mut InstructionInfoFactory,
) -> Option<CellStore> {
    let Some(choices) = choices(state, instruction, info) else {
        return track(state, memory, instruction, info);
    };
    let mut joined: Option<MachineState> = None;
    let (mut value, mut stored, mut replaces_return_address) = (None, false, false);
    for combination in 0..choices.combinations {
        let mut copy = choice_state(state, &choices, combination);
        let store = track(&mut copy, memory, instruction, info);
        let written = store.as_ref().map_or(Value::Unknown, |store| store.value);
        value = Some(value.map_or(written, |value| joined_value(value, written)));
        stored |= store.is_some();
        replaces_return_address |= store.is_some_and(|store| store.replaces_return_address);
        match &mut joined {
            Some(joined) => joined.join(&copy),
            None => joined = Some(copy),
        }
    }
    if let Some(joined) = joined {
        *state = joined;
    }
    stored.then(|| CellStore {
        value: value.unwrap_or(Value::Unknown),
        replaces_return_address,
    })
}

impl Flow<'_> {
    pub(super) fn state_targets(
        &mut self,
        instruction: &Instruction,
        state: &MachineState,
    ) -> Option<Vec<u64>> {
        let choices = choices(state, instruction, &mut self.info);
        let count = choices.as_ref().map_or(1, |choices| choices.combinations);
        let memory = Memory {
            image: self.image,
            reads_tables: true,
        };
        let mut targets = Vec::with_capacity(count);
        let mut cells = Vec::new();
        for combination in 0..count {
            let mut copy = match &choices {
                Some(choices) => choice_state(state, choices, combination),
                None => state.clone(),
            };
            if instruction.op0_kind() == OpKind::Memory {
                cells.push(memory_address(&copy, instruction));
            }
            match operand_value(&mut copy, &memory, instruction, 0) {
                Value::Const(target) if self.image.is_backed(target) => targets.push(target),
                _ => return None,
            }
        }
        let len = u64::try_from(instruction.memory_size().size()).unwrap_or(0);
        for cell in cells {
            if let Value::Const(cell) = cell {
                self.map.set_range(self.image, cell, len, Flag::TableData);
            }
        }
        targets.sort_unstable();
        targets.dedup();
        Some(targets)
    }

    pub(super) fn jump_through_set(
        &mut self,
        instruction: &Instruction,
        run: &mut Run,
    ) -> Option<Step> {
        if !run.state.holds_sets() {
            return None;
        }
        let targets = self.state_targets(instruction, &run.state)?;
        Some(self.jump_to_targets(&targets, run))
    }

    pub(super) fn jump_to_targets(&mut self, targets: &[u64], run: &mut Run) -> Step {
        self.set_note(run.current, Note::JumpTable(targets.len()));
        self.mark_decision(run);
        for &target in targets {
            self.stage_branch(target, run);
        }
        Step::Stop
    }

    pub(super) fn call_members(
        &mut self,
        targets: &[u64],
        instruction: &Instruction,
        run: &mut Run,
    ) -> Step {
        self.set_note(run.current, Note::JumpTable(targets.len()));
        self.mark_decision(run);
        for &target in targets {
            self.stage_function(target, run);
            self.called.insert(target);
        }
        self.resume_after_call(instruction, run)
    }
}
