use iced_x86::{ConditionCode, Instruction, InstructionInfoFactory, Mnemonic, OpKind};

use crate::analysis::flow::machine_state::{MachineState, Value, low_mask};
use crate::analysis::flow::replay::Replay;
use crate::analysis::flow::{Flow, Run};

const LOW_BITS: u32 = 3;
const LONGEST_SLICE: usize = 24;
const MOST_INPUTS: usize = 2;

fn closed_under_low_bits(instruction: &Instruction) -> bool {
    match instruction.mnemonic() {
        Mnemonic::Shl => instruction.op1_kind() != OpKind::Register,
        Mnemonic::Mov
        | Mnemonic::Movzx
        | Mnemonic::Lea
        | Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::Imul
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Xor
        | Mnemonic::Not
        | Mnemonic::Neg
        | Mnemonic::Inc
        | Mnemonic::Dec
        | Mnemonic::Test
        | Mnemonic::Cmp
        | Mnemonic::Push
        | Mnemonic::Pop
        | Mnemonic::Nop => true,
        _ => false,
    }
}

fn is_load(instruction: &Instruction) -> bool {
    matches!(instruction.mnemonic(), Mnemonic::Mov | Mnemonic::Movzx)
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Memory
}

fn seeded(value: u64) -> Value {
    Value::Known {
        known: low_mask(LOW_BITS),
        ones: value & low_mask(LOW_BITS),
    }
}

impl Flow<'_> {
    pub(super) fn low_bits_verdict(&mut self, condition: ConditionCode, run: &Run) -> Option<bool> {
        let instructions = self.closed_slice_of(run, LONGEST_SLICE)?;
        let multiplies = instructions
            .iter()
            .any(|instruction| instruction.mnemonic() == Mnemonic::Imul);
        let loads: Vec<u64> = instructions
            .iter()
            .filter(|instruction| is_load(instruction))
            .map(Instruction::ip)
            .collect();
        let registers = self.free_inputs(&instructions);
        let inputs = registers.len() + loads.len();
        if !multiplies || inputs == 0 || inputs > MOST_INPUTS {
            return None;
        }
        let mut verdict = None;
        for assignment in 0..1u64 << (LOW_BITS * u32::try_from(inputs).ok()?) {
            let holds = self
                .replay_low_bits(&instructions, &registers, &loads, assignment, run)?
                .condition(condition)?;
            if verdict.is_some_and(|earlier| earlier != holds) {
                return None;
            }
            verdict = Some(holds);
        }
        verdict
    }

    pub(super) fn closed_slice_of(
        &mut self,
        run: &Run,
        longest: usize,
    ) -> Option<Vec<Instruction>> {
        let end = self.trail.len().checked_sub(1)?;
        let first = end.saturating_sub(longest).max(run.head);
        let mut instructions = self.trail_instructions(first, end, run.mode);
        let closed = instructions
            .iter()
            .rev()
            .take_while(|instruction| closed_under_low_bits(instruction))
            .count();
        Some(instructions.split_off(instructions.len() - closed))
    }

    pub(super) fn free_inputs(&mut self, instructions: &[Instruction]) -> Vec<usize> {
        let (mut read, mut written) = (0u16, 0u16);
        for instruction in instructions {
            let (reads, writes) = self.register_use(instruction);
            read |= reads & !written;
            written |= writes;
        }
        let stack_pointer = 1u16 << 4;
        (0..16)
            .filter(|&index| (read & !stack_pointer) & (1 << index) != 0)
            .collect()
    }

    fn replay_low_bits(
        &mut self,
        slice: &[Instruction],
        registers: &[usize],
        loads: &[u64],
        assignment: u64,
        run: &Run,
    ) -> Option<MachineState> {
        let mut state = MachineState::at_join(run.mode);
        for (position, &index) in registers.iter().enumerate() {
            let shift = LOW_BITS * u32::try_from(position).ok()?;
            state.set_full_register(index, seeded(assignment >> shift));
        }
        let first_load = registers.len();
        let replay = Replay {
            image: self.image,
            reads_tables: false,
            trail: slice,
        };
        let mut info = InstructionInfoFactory::new();
        replay.run(state, &mut info, |instruction, state, _| {
            let position = loads.iter().position(|&load| load == instruction.ip());
            let Some(position) = position else {
                return Some(false);
            };
            let shift = LOW_BITS * u32::try_from(first_load + position).ok()?;
            state.set_register(instruction.op0_register(), seeded(assignment >> shift));
            Some(true)
        })
    }
}
