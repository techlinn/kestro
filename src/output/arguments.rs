use std::collections::VecDeque;
use std::sync::OnceLock;

use iced_x86::{
    FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};

use crate::analysis::{Disassembly, FastMap, Label, Line, LineKind, ReferenceIndex};
use crate::loader::{Bitness, FileFormat, bare_import};

const TABLE: &str = include_str!("prototypes.txt");
const HELD: usize = 32;
const SCANNED: usize = 24;
const SHADOW_SPACE: u64 = 0x20;
const WINDOWS_REGISTERS: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];
const SYSTEM_V_REGISTERS: [Register; 6] = [
    Register::RDI,
    Register::RSI,
    Register::RDX,
    Register::RCX,
    Register::R8,
    Register::R9,
];
const VECTORS: [Register; 8] = [
    Register::ZMM0,
    Register::ZMM1,
    Register::ZMM2,
    Register::ZMM3,
    Register::ZMM4,
    Register::ZMM5,
    Register::ZMM6,
    Register::ZMM7,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Convention {
    Windows,
    SystemV,
    Stack,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Register(Register),
    Stack(u64),
}

struct Slot {
    place: Place,
    name: &'static str,
    set: bool,
}

#[derive(Default)]
struct Layout {
    integers: usize,
    vectors: usize,
    offset: u64,
}

pub(super) struct Held<'d> {
    pub(super) line: Line<'d>,
    pub(super) argument: Option<&'static str>,
}

pub(super) struct ArgumentWindow<'d> {
    held: VecDeque<Held<'d>>,
    convention: Convention,
    info: InstructionInfoFactory,
}

fn table() -> &'static FastMap<&'static str, &'static str> {
    static PARSED: OnceLock<FastMap<&'static str, &'static str>> = OnceLock::new();
    PARSED.get_or_init(|| {
        TABLE
            .lines()
            .map(|line| line.split_once(' ').unwrap_or((line, "")))
            .collect()
    })
}

fn parameters(raw: &str) -> Option<&'static str> {
    let name = bare_import(raw);
    let name = name.strip_prefix("__imp_").unwrap_or(name);
    let found = table()
        .get(name)
        .or_else(|| table().get(name.strip_prefix('_')?));
    found.copied().filter(|parameters| !parameters.is_empty())
}

fn called<'d>(disassembly: &Disassembly<'d>, instruction: &Instruction) -> Option<&'d str> {
    if !matches!(
        instruction.flow_control(),
        FlowControl::Call | FlowControl::IndirectCall
    ) {
        return None;
    }
    if matches!(
        instruction.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    ) {
        return match disassembly.label(instruction.near_branch_target())? {
            Label::Name(name) | Label::Symbol(name) => Some(name),
            Label::Function(_) | Label::Derived(_) => None,
        };
    }
    let fixed = instruction.op0_kind() == OpKind::Memory
        && instruction.memory_index() == Register::None
        && (instruction.is_ip_rel_memory_operand() || instruction.memory_base() == Register::None);
    fixed
        .then(|| disassembly.import(instruction.memory_displacement64()))
        .flatten()
}

impl Layout {
    fn place(&mut self, class: &str, index: usize, convention: Convention) -> Option<Place> {
        let vector = matches!(class, "f" | "d");
        match convention {
            Convention::Windows => Some(match (vector, index) {
                (_, 4..) => Place::Stack(SHADOW_SPACE + 8 * u64::try_from(index - 4).ok()?),
                (true, _) => Place::Register(*VECTORS.get(index)?),
                (false, _) => Place::Register(*WINDOWS_REGISTERS.get(index)?),
            }),
            Convention::SystemV | Convention::Stack if class == "x" => None,
            Convention::SystemV if vector => {
                self.vectors += 1;
                VECTORS.get(self.vectors - 1).copied().map(Place::Register)
            }
            Convention::SystemV => {
                self.integers += 1;
                let beyond = self
                    .integers
                    .checked_sub(7)
                    .and_then(|slot| u64::try_from(slot).ok());
                SYSTEM_V_REGISTERS
                    .get(self.integers - 1)
                    .map(|&register| Place::Register(register))
                    .or_else(|| beyond.map(|slot| Place::Stack(8 * slot)))
            }
            Convention::Stack => {
                let at = self.offset;
                self.offset += if matches!(class, "q" | "d") { 8 } else { 4 };
                Some(Place::Stack(at))
            }
        }
    }
}

fn slots(parameters: &'static str, convention: Convention) -> Vec<Slot> {
    let mut layout = Layout::default();
    let mut slots = Vec::new();
    for (index, parameter) in parameters.split(' ').enumerate() {
        let Some((class, name)) = parameter.split_once(':') else {
            break;
        };
        let Some(place) = layout.place(class, index, convention) else {
            break;
        };
        slots.push(Slot {
            place,
            name,
            set: name == "_",
        });
    }
    slots
}

fn stack_pointer(register: Register) -> bool {
    matches!(register, Register::RSP | Register::ESP)
}

fn stack_store(instruction: &Instruction) -> Option<u64> {
    let plain = instruction.op0_kind() == OpKind::Memory
        && stack_pointer(instruction.memory_base())
        && instruction.memory_index() == Register::None
        && instruction.op_count() == 2;
    plain.then(|| instruction.memory_displacement64())
}

impl<'d> ArgumentWindow<'d> {
    pub(super) fn new(disassembly: &Disassembly<'_>) -> Self {
        let program = disassembly.program();
        let convention = match (program.image.bitness, program.format) {
            (Bitness::Bits32, _) => Convention::Stack,
            (Bitness::Bits64, FileFormat::Pe) => Convention::Windows,
            (Bitness::Bits64, _) => Convention::SystemV,
        };
        ArgumentWindow {
            held: VecDeque::with_capacity(HELD + 1),
            convention,
            info: InstructionInfoFactory::new(),
        }
    }

    pub(super) fn push(
        &mut self,
        line: &Line<'d>,
        disassembly: &Disassembly<'_>,
        xrefs: &ReferenceIndex<'_>,
    ) {
        self.held.push_back(Held {
            line: line.clone(),
            argument: None,
        });
        let found = line
            .instruction
            .and_then(|instruction| called(disassembly, &instruction))
            .and_then(parameters);
        if let Some(parameters) = found {
            let mut wanted = slots(parameters, self.convention);
            self.mark(&mut wanted, xrefs);
        }
    }

    pub(super) fn ready(&mut self) -> Option<Held<'d>> {
        if self.held.len() > HELD {
            return self.held.pop_front();
        }
        None
    }

    pub(super) fn rest(&mut self) -> Option<Held<'d>> {
        self.held.pop_front()
    }

    fn mark(&mut self, wanted: &mut [Slot], xrefs: &ReferenceIndex<'_>) {
        let mut pushed = Some(0u64);
        for held in self.held.iter_mut().rev().skip(1).take(SCANNED) {
            let Some(instruction) = held
                .line
                .instruction
                .filter(|_| held.line.kind == LineKind::Code)
            else {
                return;
            };
            if instruction.flow_control() != FlowControl::Next {
                return;
            }
            let width = if self.convention == Convention::Stack {
                4
            } else {
                8
            };
            let place = setter(&mut self.info, (&instruction, width), &mut pushed, wanted);
            if let Some(slot) = place {
                slot.set = true;
                held.argument = Some(slot.name);
            }
            if wanted.iter().all(|slot| slot.set)
                || xrefs.sources(held.line.address).next().is_some()
            {
                return;
            }
        }
    }
}

fn setter<'w>(
    info: &mut InstructionInfoFactory,
    (instruction, width): (&Instruction, u64),
    pushed: &mut Option<u64>,
    wanted: &'w mut [Slot],
) -> Option<&'w mut Slot> {
    let stored = match (instruction.mnemonic(), *pushed) {
        (Mnemonic::Push, Some(depth)) => {
            *pushed = Some(depth + width);
            Some(depth)
        }
        (_, Some(depth)) => stack_store(instruction).map(|offset| offset + depth),
        (_, None) => None,
    };
    let written: Vec<Register> = info
        .info(instruction)
        .used_registers()
        .iter()
        .filter(|used| {
            matches!(
                used.access(),
                OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite
            )
        })
        .map(|used| used.register().full_register())
        .collect();
    if stored.is_none() && written.iter().any(|&register| stack_pointer(register)) {
        *pushed = None;
    }
    wanted.iter_mut().find(|slot| {
        !slot.set
            && match slot.place {
                Place::Stack(offset) => stored == Some(offset),
                Place::Register(register) => written.contains(&register),
            }
    })
}
