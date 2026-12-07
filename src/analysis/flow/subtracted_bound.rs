use iced_x86::{ConditionCode, Instruction, Mnemonic, OpKind, Register};

use crate::analysis::flow::machine_state::{Index, register_index};
use crate::analysis::flow::value_tracking::compared_cell;

pub(super) const LOOK_BACK: usize = 12;
const COPY_DISTANCE: usize = 4;

fn is_move(instruction: &Instruction) -> bool {
    instruction.mnemonic() == Mnemonic::Mov
}

fn is_immediate(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32
            | OpKind::Immediate32to64
    )
}

fn width_mask(bytes: usize) -> u64 {
    match bytes {
        8 => u64::MAX,
        _ => (1u64 << (bytes * 8)) - 1,
    }
}

fn copy_before(before: &[Instruction], source: Register, bytes: usize) -> Option<Register> {
    let mut written: Vec<Register> = Vec::new();
    for instruction in before.iter().rev().take(COPY_DISTANCE) {
        let into_register = instruction.op0_kind() == OpKind::Register;
        let target = instruction.op0_register().full_register();
        let from = instruction.op1_register().full_register();
        let copies = is_move(instruction)
            && into_register
            && instruction.op1_kind() == OpKind::Register
            && instruction.op0_register().size() == bytes;
        let other = if target == source { from } else { target };
        let linked = target == source || from == source;
        if copies && linked && other != source && !written.contains(&other) {
            return Some(other);
        }
        if into_register && (target == source || !is_move(instruction)) {
            return None;
        }
        written.push(target);
    }
    None
}

// clang -O0 bounds a switch with sub and spills a copy of the index
pub(super) fn subtracted_bound(
    recent: &[Instruction],
    condition: ConditionCode,
) -> Option<(Index, u64)> {
    let (_, before) = recent.split_last()?;
    let setter = before
        .iter()
        .rposition(|instruction| !is_move(instruction))?;
    let subtract = &before[setter];
    let valid = subtract.mnemonic() == Mnemonic::Sub
        && subtract.op0_kind() == OpKind::Register
        && is_immediate(subtract.op1_kind());
    if !valid {
        return None;
    }
    let bytes = subtract.op0_register().size();
    let operand = subtract.immediate(1) & width_mask(bytes);
    let largest = match condition {
        ConditionCode::a => operand,
        ConditionCode::ae => operand.checked_sub(1)?,
        _ => return None,
    };
    let source = subtract.op0_register().full_register();
    let alias = copy_before(&before[..setter], source, bytes)?;
    let spilled = before[setter + 1..].iter().rev().find(|instruction| {
        instruction.op0_kind() == OpKind::Memory
            && instruction.op1_kind() == OpKind::Register
            && instruction.op1_register().full_register() == alias
    });
    let killed = before[setter + 1..].iter().any(|instruction| {
        instruction.op0_kind() == OpKind::Register
            && instruction.op0_register().full_register() == alias
    });
    match (spilled, killed) {
        (Some(store), _) => Some((Index::Cell(compared_cell(store)), largest)),
        (None, false) => Some((Index::Register(register_index(alias)?), largest)),
        (None, true) => None,
    }
}
