use iced_x86::{
    Instruction, InstructionInfoFactory, InstructionInfoOptions, Mnemonic, OpAccess, OpKind,
};

use crate::analysis::decoder::InstructionDecoding;
use crate::analysis::flow::machine_state::{Cell, Index, IndexBound, MachineState, Value};
use crate::analysis::flow::value_tracking::{Memory, compared_cell, operand_value, track};
use crate::loader::Image;

const MOST_CASES: u64 = 4096;
const LONGEST_DISPATCH: usize = 64;

pub(super) struct JumpTable {
    pub(super) targets: Vec<u64>,
    pub(super) cells: Vec<(u64, u8)>,
}

pub(super) struct Dispatch<'a> {
    pub(super) image: &'a Image,
    pub(super) bound: IndexBound,
    pub(super) state_at_bound: &'a MachineState,
    pub(super) since_bound: &'a [u64],
    pub(super) jump: &'a Instruction,
}

pub(super) fn enumerate_cases(
    dispatch: &Dispatch<'_>,
    decoding: &mut InstructionDecoding<'_>,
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

    for index in 0..=dispatch.bound.largest {
        let (target, state) = case_target(dispatch, decoding, index, info)?;
        let same_region = dispatch.image.region_at(target).map(|region| region.start) == home;
        if !dispatch.image.is_backed(target) || !same_region {
            return None;
        }

        table.targets.push(target);
        table.cells.extend_from_slice(state.logged_loads());
    }

    table.targets.sort_unstable();
    table.targets.dedup();
    table.cells.sort_unstable();
    table.cells.dedup();
    Some(table)
}

fn case_target(
    dispatch: &Dispatch<'_>,
    decoding: &mut InstructionDecoding<'_>,
    index: u64,
    info: &mut InstructionInfoFactory,
) -> Option<(u64, MachineState)> {
    let memory = Memory {
        image: dispatch.image,
        reads_tables: true,
    };
    let mut state = dispatch.state_at_bound.clone();
    state.clear_load_log();
    if let Index::Register(register) = dispatch.bound.index {
        state.set_full_register(register, Value::Const(index));
    }

    let mut cell_live = true;
    for &address in dispatch.since_bound {
        let instruction = decoding.decode(state.mode, address)?;
        let kills_cell = kills_index_cell(dispatch, &instruction, info);
        if !loads_index_cell(dispatch, &instruction, index, &mut state, cell_live)? {
            track(&mut state, &memory, &instruction, info);
        }
        cell_live &= !kills_cell;
    }

    match operand_value(&mut state, &memory, dispatch.jump, 0) {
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
