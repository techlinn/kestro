use iced_x86::{ConditionCode, Instruction, InstructionInfoFactory, Mnemonic, OpKind, Register};

use crate::analysis::flow::machine_state::{MachineState, Value, low_mask, register_index};
use crate::analysis::flow::replay::Replay;
use crate::analysis::flow::value_tracking::{Memory, operand_value};
use crate::analysis::flow::{Flow, Run};

const LONGEST_SLICE: usize = 32;
const MOST_INPUTS: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Constant(u64),
    Bitwise,
    Linear,
}

fn bitwise_ready(shape: Shape) -> bool {
    matches!(shape, Shape::Bitwise | Shape::Constant(0 | u64::MAX))
}

fn combined(mnemonic: Mnemonic, left: Shape, right: Shape) -> Option<Shape> {
    match mnemonic {
        Mnemonic::And | Mnemonic::Or | Mnemonic::Xor => {
            (bitwise_ready(left) && bitwise_ready(right)).then_some(Shape::Bitwise)
        }
        Mnemonic::Add | Mnemonic::Sub => Some(Shape::Linear),
        Mnemonic::Imul => {
            let scaled = matches!(left, Shape::Constant(_)) || matches!(right, Shape::Constant(_));
            scaled.then_some(Shape::Linear)
        }
        _ => None,
    }
}

struct Shapes {
    registers: [Shape; 16],
    stack: Vec<Shape>,
}

impl Shapes {
    fn of(&self, instruction: &Instruction, operand: u32) -> Option<Shape> {
        match instruction.op_kind(operand) {
            OpKind::Register => {
                Some(self.registers[register_index(instruction.op_register(operand))?])
            }
            OpKind::Immediate8
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32
            | OpKind::Immediate32to64
            | OpKind::Immediate64 => Some(Shape::Constant(instruction.immediate(operand))),
            _ => None,
        }
    }

    fn set(&mut self, register: Register, shape: Shape) -> Option<()> {
        self.registers[register_index(register)?] = shape;
        Some(())
    }

    fn step(&mut self, instruction: &Instruction, input: bool) -> Option<()> {
        let mnemonic = instruction.mnemonic();
        let target = instruction.op0_register();
        match mnemonic {
            Mnemonic::Mov | Mnemonic::Movzx if input => self.set(target, Shape::Bitwise),
            Mnemonic::Mov => {
                let shape = self.of(instruction, 1)?;
                self.set(target, shape)
            }
            Mnemonic::Not
            | Mnemonic::Neg
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Lea
            | Mnemonic::Shl => {
                let shape = if mnemonic == Mnemonic::Not && bitwise_ready(self.of(instruction, 0)?)
                {
                    Shape::Bitwise
                } else {
                    Shape::Linear
                };
                self.set(target, shape)
            }
            Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Nop => Some(()),
            Mnemonic::Push => {
                self.stack.push(self.of(instruction, 0)?);
                Some(())
            }
            Mnemonic::Pop => {
                let shape = self.stack.pop()?;
                self.set(target, shape)
            }
            _ => self.binary(instruction),
        }
    }

    fn binary(&mut self, instruction: &Instruction) -> Option<()> {
        let last = instruction.op_count().checked_sub(1)?;
        let left = self.of(instruction, last.saturating_sub(1))?;
        let right = self.of(instruction, last)?;
        let same = instruction.op_kind(0) == OpKind::Register
            && instruction.op_kind(1) == OpKind::Register
            && instruction.op0_register() == instruction.op1_register();
        let shape = if same && matches!(instruction.mnemonic(), Mnemonic::Xor | Mnemonic::Sub) {
            Shape::Constant(0)
        } else {
            combined(instruction.mnemonic(), left, right)?
        };
        self.set(instruction.op0_register(), shape)
    }
}

struct Corners<'a> {
    slice: &'a [Instruction],
    registers: &'a [usize],
    loads: &'a [u64],
    setter: &'a Instruction,
}

fn is_load(instruction: &Instruction) -> bool {
    matches!(instruction.mnemonic(), Mnemonic::Mov | Mnemonic::Movzx)
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Memory
}

impl Flow<'_> {
    pub(super) fn linear_mba_verdict(
        &mut self,
        condition: ConditionCode,
        run: &Run,
    ) -> Option<bool> {
        let instructions = self.closed_slice_of(run, LONGEST_SLICE)?;
        let mixes = instructions.iter().any(|i| {
            matches!(i.mnemonic(), Mnemonic::And | Mnemonic::Or | Mnemonic::Xor)
                && i.op1_kind() == OpKind::Register
                && i.op0_register() != i.op1_register()
        }) && instructions.iter().any(|i| {
            matches!(
                i.mnemonic(),
                Mnemonic::Add | Mnemonic::Sub | Mnemonic::Lea | Mnemonic::Imul
            )
        });
        if !mixes {
            return None;
        }
        let registers = self.free_inputs(&instructions);
        let loads: Vec<u64> = instructions
            .iter()
            .filter(|i| is_load(i))
            .map(Instruction::ip)
            .collect();
        let inputs = registers.len() + loads.len();
        let mut shapes = Shapes {
            registers: [Shape::Linear; 16],
            stack: Vec::new(),
        };
        for &index in &registers {
            shapes.registers[index] = Shape::Bitwise;
        }
        for instruction in &instructions {
            shapes.step(instruction, is_load(instruction))?;
        }
        let setter = instructions
            .iter()
            .rposition(|i| i.rflags_modified() != 0)?;
        if inputs == 0 || inputs > MOST_INPUTS {
            return None;
        }
        let corners = Corners {
            slice: &instructions,
            registers: &registers,
            loads: &loads,
            setter: &instructions[setter],
        };
        self.corner_verdict(&corners, condition, run)
    }

    fn corner_verdict(
        &mut self,
        corners: &Corners<'_>,
        condition: ConditionCode,
        run: &Run,
    ) -> Option<bool> {
        let setter = corners.setter;
        let bits = u32::try_from(setter.op0_register().size() * 8).ok()?;
        let mask = low_mask(bits);
        let inputs = corners.registers.len() + corners.loads.len();
        let (mut operands, mut difference, mut outcome) = (None, None, None);
        let (mut fixed, mut steady, mut agree) = (true, true, true);
        for corner in 0..1u64 << inputs {
            let (left, right, state) = self.replay_corner(corners, corner, run)?;
            let (Value::Const(a), Value::Const(b)) = (left, right) else {
                return None;
            };
            let gap = a.wrapping_sub(b) & mask;
            let holds = state.condition(condition);
            fixed &= operands.is_none_or(|earlier| earlier == (a, b));
            steady &= difference.is_none_or(|earlier| earlier == gap);
            agree &= outcome.is_none_or(|earlier| earlier == holds);
            (operands, difference, outcome) = (Some((a, b)), Some(gap), Some(holds));
        }
        let compares = matches!(setter.mnemonic(), Mnemonic::Cmp | Mnemonic::Sub);
        match condition {
            ConditionCode::e | ConditionCode::ne if compares && steady => {
                Some((difference? == 0) == (condition == ConditionCode::e))
            }
            _ if fixed && agree => outcome?,
            _ => None,
        }
    }

    fn replay_corner(
        &mut self,
        corners: &Corners<'_>,
        corner: u64,
        run: &Run,
    ) -> Option<(Value, Value, MachineState)> {
        let (slice, registers, loads) = (corners.slice, corners.registers, corners.loads);
        let setter = corners.setter.ip();
        let mut state = MachineState::at_join(run.mode);
        for (position, &index) in registers.iter().enumerate() {
            state.set_full_register(index, Value::Const(corner >> position & 1));
        }
        let memory = Memory {
            image: self.image,
            reads_tables: false,
        };
        let mut operands = (Value::Unknown, Value::Unknown);
        let replay = Replay {
            image: self.image,
            reads_tables: false,
            trail: slice,
        };
        let mut info = InstructionInfoFactory::new();
        let state = replay.run(state, &mut info, |instruction, state, _| {
            if instruction.ip() == setter {
                let last = instruction.op_count().saturating_sub(1);
                operands = (
                    operand_value(state, &memory, instruction, 0),
                    operand_value(state, &memory, instruction, last),
                );
            }
            let position = loads.iter().position(|&load| load == instruction.ip());
            let Some(position) = position else {
                return Some(false);
            };
            let bit = corner >> (registers.len() + position) & 1;
            state.set_register(instruction.op0_register(), Value::Const(bit));
            Some(true)
        })?;
        Some((operands.0, operands.1, state))
    }
}
