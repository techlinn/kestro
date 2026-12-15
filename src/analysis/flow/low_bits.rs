use iced_x86::{
    ConditionCode, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpKind, Register,
    RflagsBits,
};

use crate::analysis::flow::machine_state::{MachineState, Value, low_mask};
use crate::analysis::flow::replay::Replay;
use crate::analysis::flow::value_tracking::memory_address;
use crate::analysis::flow::{Flow, Run};
use crate::analysis::hashing::FastSet;

const MOST_BITS: u32 = 3;
const MOST_CASES: u32 = 9;
const LONGEST_WINDOW: usize = 32;
const MOST_INPUTS: usize = 3;
const STATUS: u32 =
    RflagsBits::OF | RflagsBits::SF | RflagsBits::ZF | RflagsBits::PF | RflagsBits::CF;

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

fn keeps_low_bits(instruction: &Instruction) -> bool {
    let extends = matches!(instruction.mnemonic(), Mnemonic::Movsx | Mnemonic::Movsxd);
    extends || closed_under_low_bits(instruction)
}

fn leaves_frame(instruction: &Instruction) -> bool {
    matches!(
        instruction.flow_control(),
        FlowControl::Call
            | FlowControl::IndirectCall
            | FlowControl::Interrupt
            | FlowControl::Return
            | FlowControl::Exception
            | FlowControl::XbeginXabortXend
    )
}

fn is_load(instruction: &Instruction) -> bool {
    matches!(
        instruction.mnemonic(),
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd
    ) && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Memory
}

fn writes_memory(instruction: &Instruction) -> bool {
    let explicit = instruction.op_count() > 0
        && instruction.op0_kind() == OpKind::Memory
        && !matches!(instruction.mnemonic(), Mnemonic::Cmp | Mnemonic::Test);
    let string = matches!(
        instruction.op0_kind(),
        OpKind::MemoryESDI | OpKind::MemoryESEDI | OpKind::MemoryESRDI
    );
    explicit || string
}

fn untracked_store(state: &MachineState, instruction: &Instruction) -> bool {
    if !writes_memory(instruction) {
        return false;
    }
    let string = instruction.op0_kind() != OpKind::Memory;
    string || !matches!(memory_address(state, instruction), Value::StackAddress(_))
}

fn uses_stack_pointer(instruction: &Instruction) -> bool {
    let memory = (0..instruction.op_count()).any(|at| instruction.op_kind(at) == OpKind::Memory);
    let based = memory && instruction.memory_base().full_register() == Register::RSP;
    based || instruction.stack_pointer_increment() != 0
}

fn framed(window: &[Instruction], run: &Run) -> MachineState {
    let mut state = MachineState::at_join(run.mode);
    let frame = if window.iter().any(uses_stack_pointer) {
        4
    } else {
        5
    };
    state.set_full_register(frame, Value::StackAddress(0));
    state
}

fn bit(register: Register) -> u16 {
    if register.is_gpr() {
        1 << register.full_register().number()
    } else {
        0
    }
}

fn has_memory(instruction: &Instruction) -> bool {
    let memory = (0..instruction.op_count()).any(|at| instruction.op_kind(at) == OpKind::Memory);
    memory && instruction.mnemonic() != Mnemonic::Lea
}

fn address_only(instruction: &Instruction) -> u16 {
    let memory = (0..instruction.op_count()).any(|at| instruction.op_kind(at) == OpKind::Memory);
    if !memory || instruction.mnemonic() == Mnemonic::Lea {
        return 0;
    }
    let operands = (0..instruction.op_count())
        .filter(|&at| instruction.op_kind(at) == OpKind::Register)
        .fold(0, |found, at| found | bit(instruction.op_register(at)));
    (bit(instruction.memory_base()) | bit(instruction.memory_index())) & !operands
}

fn fully_written(instruction: &Instruction) -> u16 {
    let register = instruction.op0_register();
    if instruction.op_count() == 0 || instruction.op0_kind() != OpKind::Register {
        return 0;
    }
    if register.size() >= 4 {
        bit(register)
    } else {
        0
    }
}

#[derive(Default)]
struct Inputs {
    registers: Vec<usize>,
    loads: Vec<usize>,
}

impl Inputs {
    fn count(&self) -> usize {
        self.registers.len() + self.loads.len()
    }
}

enum Cases {
    Constant(bool),
    Varies,
    Open,
}

impl Flow<'_> {
    pub(super) fn low_bits_verdict(&mut self, condition: ConditionCode, run: &Run) -> Option<bool> {
        let window = self.frame_window(run)?;
        let stack = self.stack_operands(&window, run)?;
        let inputs = self.condition_inputs(&window, &stack);
        let count = u32::try_from(inputs.count()).ok()?;
        if count == 0 || inputs.count() > MOST_INPUTS {
            return None;
        }
        let widest = MOST_BITS.min(MOST_CASES / count);
        let probe = self.replay_low_bits(&window, &inputs, (0, widest), run)?;
        probe.condition(condition)?;
        for bits in (1..=MOST_BITS).take_while(|bits| bits * count <= MOST_CASES) {
            match self.low_bit_cases(&window, &inputs, bits, condition, run)? {
                Cases::Constant(holds) => return Some(holds),
                Cases::Varies => return None,
                Cases::Open => {}
            }
        }
        None
    }

    fn frame_window(&mut self, run: &Run) -> Option<Vec<Instruction>> {
        let end = self.trail.len().checked_sub(1)?;
        let first = end.saturating_sub(LONGEST_WINDOW).max(run.head);
        let mut instructions = self.trail_instructions(first, end, run.mode);
        let kept = instructions
            .iter()
            .rev()
            .take_while(|instruction| !leaves_frame(instruction))
            .count();
        Some(instructions.split_off(instructions.len() - kept))
    }

    fn condition_inputs(&mut self, window: &[Instruction], on_stack: &[bool]) -> Inputs {
        let (mut needed, mut flags, mut stack) = (0u16, true, false);
        let mut inputs = Inputs::default();
        for (at, instruction) in window.iter().enumerate().rev() {
            let (reads, writes) = self.register_use(instruction);
            let modified = instruction.rflags_modified();
            let feeds = writes & needed != 0 || flags && modified != 0;
            let slot = on_stack.get(at).copied().unwrap_or(false);
            let stores = slot && instruction.op0_kind() == OpKind::Memory;
            if !(feeds || stack && stores) {
                continue;
            }
            let sole = writes != 0 && writes == fully_written(instruction);
            let fresh = sole && !(flags && modified != 0);
            let opaque = has_memory(instruction) && !stores || !keeps_low_bits(instruction);
            let source = is_load(instruction) || fresh && opaque;
            needed &= !fully_written(instruction);
            flags = flags && modified & STATUS != STATUS || instruction.rflags_read() != 0;
            stack |= slot && !stores;
            if source && !slot {
                inputs.loads.push(at);
                continue;
            }
            needed |= reads & !address_only(instruction);
        }
        inputs.registers = (0..16)
            .filter(|&index| index != 4 && needed & (1 << index) != 0)
            .collect();
        inputs
    }

    fn low_bit_cases(
        &mut self,
        window: &[Instruction],
        inputs: &Inputs,
        bits: u32,
        condition: ConditionCode,
        run: &Run,
    ) -> Option<Cases> {
        let count = u32::try_from(inputs.count()).ok()?;
        let mut verdict = None;
        for assignment in 0..1u64 << (bits * count) {
            let state = self.replay_low_bits(window, inputs, (assignment, bits), run)?;
            let Some(holds) = state.condition(condition) else {
                return Some(Cases::Open);
            };
            if verdict.is_some_and(|earlier| earlier != holds) {
                return Some(Cases::Varies);
            }
            verdict = Some(holds);
        }
        verdict.map(Cases::Constant)
    }

    fn stack_operands(&mut self, window: &[Instruction], run: &Run) -> Option<Vec<bool>> {
        let mut found = Vec::with_capacity(window.len());
        let mut written = FastSet::default();
        let replay = Replay {
            image: self.image,
            reads_tables: false,
            trail: window,
        };
        let mut info = InstructionInfoFactory::new();
        replay.run(framed(window, run), &mut info, |instruction, state, _| {
            let address = memory_address(state, instruction);
            let slot = match address {
                Value::StackAddress(offset) if has_memory(instruction) => Some(offset),
                _ => None,
            };
            let backed =
                slot.is_some_and(|offset| !is_load(instruction) || written.contains(&offset));
            found.push(backed);
            if untracked_store(state, instruction) {
                state.clobber_stack(i64::MIN, i64::MAX);
                written.clear();
            }
            if writes_memory(instruction) {
                written.extend(slot);
            }
            Some(false)
        })?;
        Some(found)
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
        window: &[Instruction],
        inputs: &Inputs,
        (assignment, bits): (u64, u32),
        run: &Run,
    ) -> Option<MachineState> {
        let seeded = |position: usize| -> Option<Value> {
            let shift = bits * u32::try_from(position).ok()?;
            let ones = (assignment >> shift) & low_mask(bits);
            Some(Value::Known {
                known: low_mask(bits),
                ones,
            })
        };
        let mut state = framed(window, run);
        for (position, &index) in inputs.registers.iter().enumerate() {
            state.set_full_register(index, seeded(position)?);
        }
        let first_load = inputs.registers.len();
        let replay = Replay {
            image: self.image,
            reads_tables: false,
            trail: window,
        };
        let mut info = InstructionInfoFactory::new();
        let mut step = 0;
        replay.run(state, &mut info, |instruction, state, _| {
            let at = step;
            step += 1;
            if untracked_store(state, instruction) {
                state.clobber_stack(i64::MIN, i64::MAX);
            }
            let position = inputs.loads.iter().position(|&load| load == at);
            let Some(position) = position else {
                return Some(false);
            };
            state.set_register(instruction.op0_register(), seeded(first_load + position)?);
            Some(true)
        })
    }
}
