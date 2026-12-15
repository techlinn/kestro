use iced_x86::{FlowControl, Instruction, InstructionInfoFactory, OpAccess, OpKind, Register};

use crate::analysis::emulator::Halt;
use crate::analysis::emulator::machine::{Machine, slot};

#[derive(Default, Clone)]
pub(super) struct Unknown {
    registers: u16,
    from: String,
    imported: bool,
    pub(super) addressed: bool,
}

impl Unknown {
    pub(super) fn set(&mut self, indexes: &[usize], from: &str) {
        for &index in indexes {
            self.registers |= 1 << index;
        }
        from.clone_into(&mut self.from);
        self.imported = false;
    }

    pub(super) fn clear(&mut self, index: usize) {
        self.registers &= !(1 << index);
    }

    pub(super) fn halt(&self) -> Halt {
        if self.imported {
            return Halt::Imported(self.from.clone());
        }
        Halt::Unknown(self.from.clone())
    }

    fn holds(&self, register: Register) -> bool {
        slot(register).is_some_and(|(index, _)| self.registers & (1 << index) != 0)
    }
}

pub(super) fn loaded(machine: &mut Machine<'_>, instruction: &Instruction, from: &str) {
    if instruction.op0_kind() != OpKind::Register {
        return;
    }
    if let Some((index, _)) = slot(instruction.op0_register()) {
        machine.unknown.set(&[index], from);
        machine.unknown.imported = true;
    }
}

fn reads(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn jumps_through(unknown: &Unknown, instruction: &Instruction) -> bool {
    let indirect = matches!(
        instruction.flow_control(),
        FlowControl::IndirectBranch | FlowControl::IndirectCall
    );
    indirect
        && instruction.op0_kind() == OpKind::Register
        && unknown.holds(instruction.op0_register())
}

pub(super) fn carried(machine: &mut Machine<'_>, instruction: &Instruction) -> Option<()> {
    machine.unknown.addressed = false;
    if machine.unknown.registers == 0 {
        return Some(());
    }
    let mut factory = InstructionInfoFactory::new();
    let info = factory.info(instruction);
    let unknown = &machine.unknown;
    let address = info
        .used_memory()
        .iter()
        .any(|memory| unknown.holds(memory.base()) || unknown.holds(memory.index()));
    let operands: Vec<Register> = (0..instruction.op_count())
        .filter(|&operand| instruction.op_kind(operand) == OpKind::Register)
        .map(|operand| instruction.op_register(operand))
        .collect();
    let addressing = |register: Register| {
        info.used_memory().iter().any(|memory| {
            memory.base().full_register() == register.full_register()
                || memory.index().full_register() == register.full_register()
        }) && !operands.contains(&register)
    };
    let tainted = info.used_registers().iter().any(|used| {
        reads(used.access()) && unknown.holds(used.register()) && !addressing(used.register())
    });
    if jumps_through(unknown, instruction) {
        machine.halt = Some(unknown.halt());
        return None;
    }
    machine.unknown.addressed = address;
    let written: Vec<(usize, bool)> = info
        .used_registers()
        .iter()
        .filter(|used| !matches!(used.access(), OpAccess::Read | OpAccess::CondRead))
        .filter_map(|used| {
            let whole = used.access() == OpAccess::Write && used.register().size() >= 4;
            slot(used.register()).map(|(index, _)| (index, whole))
        })
        .collect();
    for (index, whole) in written {
        if tainted {
            machine.unknown.registers |= 1 << index;
        } else if whole {
            machine.unknown.clear(index);
        }
    }
    Some(())
}
