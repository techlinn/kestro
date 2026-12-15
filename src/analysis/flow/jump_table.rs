use iced_x86::{
    Instruction, InstructionInfoFactory, InstructionInfoOptions, Mnemonic, OpAccess, OpKind,
};

use crate::analysis::flow::machine_state::{
    Cell, Index, IndexBound, MachineState, Value, register_index,
};
use crate::analysis::flow::replay::Replay;
use crate::analysis::flow::value_tracking::{compared_cell, operand_value};
use crate::loader::Image;

const MOST_CASES: u64 = 4096;
pub(super) const LONGEST_DISPATCH: usize = 64;

pub(super) struct JumpTable {
    pub(super) targets: Vec<u64>,
    pub(super) cells: Vec<(u64, u8)>,
}

pub(super) struct Dispatch<'a> {
    pub(super) image: &'a Image,
    pub(super) bound: IndexBound,
    pub(super) state_at_bound: &'a MachineState,
    pub(super) since_bound: &'a [Instruction],
    pub(super) jump: &'a Instruction,
    pub(super) excluded: &'a [u64],
}

pub(super) const EXCLUSION_WINDOW: usize = 16;

// cmp idx, k; je away on the path before the bound: k is no case of the table
pub(super) fn excluded_cases(before: &[Instruction], index: Index) -> Vec<u64> {
    let Index::Register(register) = index else {
        return Vec::new();
    };
    let writes = |instruction: &Instruction| {
        instruction.op0_kind() == OpKind::Register
            && register_index(instruction.op0_register().full_register()) == Some(register)
            && !matches!(instruction.mnemonic(), Mnemonic::Cmp | Mnemonic::Test)
    };
    let since_write = before.iter().rposition(writes).map_or(0, |at| at + 1);
    before[since_write..]
        .windows(3)
        .filter(|window| {
            let [compare, jump, next] = window else {
                return false;
            };
            compare.mnemonic() == Mnemonic::Cmp
                && compare.op0_kind() == OpKind::Register
                && register_index(compare.op0_register().full_register()) == Some(register)
                && compare.op1_kind() != OpKind::Register
                && compare.op1_kind() != OpKind::Memory
                && jump.mnemonic() == Mnemonic::Je
                && next.ip() == jump.next_ip()
        })
        .map(|window| window[0].immediate(1) & low_bits(window[0].op0_register().size()))
        .collect()
}

fn low_bits(bytes: usize) -> u64 {
    match bytes {
        8 => u64::MAX,
        _ => (1u64 << (bytes * 8)) - 1,
    }
}

pub(super) fn enumerate_cases(
    dispatch: &Dispatch<'_>,
    info: &mut InstructionInfoFactory,
) -> Option<JumpTable> {
    if dispatch.bound.largest >= MOST_CASES || dispatch.since_bound.len() > LONGEST_DISPATCH {
        return None;
    }
    let home = dispatch
        .image
        .region_at(dispatch.jump.ip())
        .map(|region| region.start);
    let mut table = JumpTable {
        targets: Vec::new(),
        cells: Vec::new(),
    };

    for index in dispatch.bound.smallest..=dispatch.bound.largest {
        let excluded = dispatch.excluded.contains(&index);
        let case = case_target(dispatch, index, info);
        let valid = case.as_ref().is_some_and(|(target, _)| {
            let region = dispatch.image.region_at(*target).map(|region| region.start);
            dispatch.image.is_backed(*target) && region == home
        });
        match (case, valid) {
            (Some((target, state)), true) => {
                table.targets.push(target);
                table.cells.extend_from_slice(state.logged_loads());
            }
            (Some((_, state)), false) if excluded => {
                table.cells.extend_from_slice(state.logged_loads());
            }
            (None, _) if excluded => {}
            _ => return None,
        }
    }

    table.targets.sort_unstable();
    table.targets.dedup();
    table.cells.sort_unstable();
    table.cells.dedup();
    Some(table)
}

// 32-bit PIC code reads its tables through a register holding the GOT
pub(super) fn with_offset_table(
    dispatch: &Dispatch<'_>,
    table: u64,
    info: &mut InstructionInfoFactory,
) -> Option<JumpTable> {
    let index = match dispatch.bound.index {
        Index::Register(register) => Some(register),
        Index::Cell(_) => None,
    };
    let mut candidates: Vec<usize> = dispatch
        .since_bound
        .iter()
        .chain(std::iter::once(dispatch.jump))
        .flat_map(|instruction| {
            [
                instruction.memory_base(),
                instruction.memory_index(),
                instruction.op1_register(),
            ]
        })
        .filter_map(register_index)
        .filter(|&register| Some(register) != index)
        .filter(|&register| dispatch.state_at_bound.full_register(register) == Value::Unknown)
        .collect();
    candidates.sort_unstable();
    candidates.dedup();
    for register in candidates {
        let mut state = dispatch.state_at_bound.clone();
        state.set_full_register(register, Value::Const(table));
        let seeded = Dispatch {
            state_at_bound: &state,
            ..*dispatch
        };
        if let Some(found) = enumerate_cases(&seeded, info).filter(|found| found.targets.len() > 1)
        {
            return Some(found);
        }
    }
    None
}

fn case_target(
    dispatch: &Dispatch<'_>,
    index: u64,
    info: &mut InstructionInfoFactory,
) -> Option<(u64, MachineState)> {
    let replay = Replay {
        image: dispatch.image,
        reads_tables: true,
        trail: dispatch.since_bound,
    };
    let mut seeded = dispatch.state_at_bound.clone();
    seeded.clear_load_log();
    if let Index::Register(register) = dispatch.bound.index {
        seeded.set_full_register(register, Value::Const(index));
    }

    let mut cell_live = true;
    let mut state = replay.run(seeded, info, |instruction, state, info| {
        let kills_cell = kills_index_cell(dispatch, instruction, info);
        let loaded = loads_index_cell(dispatch, instruction, index, state, cell_live)?;
        cell_live &= !kills_cell;
        Some(loaded)
    })?;

    match operand_value(&mut state, &replay.memory(), dispatch.jump, 0) {
        Value::Const(target) => Some((target, state)),
        _ => None,
    }
}

fn loads_index_cell(
    dispatch: &Dispatch<'_>,
    instruction: &Instruction,
    index: u64,
    state: &mut MachineState,
    cell_live: bool,
) -> Option<bool> {
    let Index::Cell(cell) = dispatch.bound.index else {
        return Some(false);
    };
    let destination = instruction.op0_register();
    let writes_register = instruction.op0_kind() == OpKind::Register && destination.is_gpr();
    let reads_cell = instruction.op1_kind() == OpKind::Memory && compared_cell(instruction) == cell;
    let plain_load = matches!(
        instruction.mnemonic(),
        Mnemonic::Mov | Mnemonic::Movsxd | Mnemonic::Movzx
    );
    if !(writes_register && reads_cell && plain_load) {
        return Some(false);
    }
    if !cell_live {
        return None;
    }
    state.set_register(destination.full_register(), Value::Const(index));
    Some(true)
}

fn kills_index_cell(
    dispatch: &Dispatch<'_>,
    instruction: &Instruction,
    info: &mut InstructionInfoFactory,
) -> bool {
    let Index::Cell(cell) = dispatch.bound.index else {
        return false;
    };
    let stores_cell =
        instruction.op0_kind() == OpKind::Memory && compared_cell(instruction) == cell;
    stores_cell || moves_address(&cell, instruction, info)
}

fn moves_address(
    cell: &Cell,
    instruction: &Instruction,
    info: &mut InstructionInfoFactory,
) -> bool {
    let used = info.info_options(instruction, InstructionInfoOptions::NO_MEMORY_USAGE);
    used.used_registers().iter().any(|used| {
        let writes = matches!(
            used.access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        );
        let register = used.register().full_register();
        writes && (register == cell.base.full_register() || register == cell.index.full_register())
    })
}
