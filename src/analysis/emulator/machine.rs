use iced_x86::{ConditionCode, Instruction, OpKind, Register};

use crate::analysis::emulator::Halt;
use crate::analysis::emulator::memory::{Memory, stack_top};
use crate::analysis::emulator::runtime::RuntimeState;
use crate::analysis::emulator::unknown::Unknown;
use crate::analysis::emulator::x87::Fpu;
use crate::loader::{Bitness, Image};

pub(super) const CARRY: u16 = 0x1;
pub(super) const PARITY: u16 = 0x4;
pub(super) const ZERO: u16 = 0x40;
pub(super) const SIGN: u16 = 0x80;
pub(super) const OVERFLOW: u16 = 0x800;
pub(super) const SHADOW_SPACE: u64 = 0x20;

// the return address pushed before the entry point; reaching it ends the run
pub(super) const OUTSIDE: u64 = 0xdead_0000;

pub(super) fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

pub(super) fn slot(register: Register) -> Option<(usize, u32)> {
    let full = register.full_register();
    let index = (full as usize).checked_sub(Register::RAX as usize)?;
    let shift = u32::from(matches!(
        register,
        Register::AH | Register::CH | Register::DH | Register::BH
    )) * 8;
    (index < 16).then_some((index, shift))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Convention {
    System,
    Library,
}

#[derive(Clone)]
pub(super) struct Machine<'a> {
    pub(super) mode: Bitness,
    pub(super) registers: [u64; 16],
    pub(super) flags: u16,
    pub(super) mxcsr: u32,
    pub(super) backwards: bool,
    pub(super) ip: u64,
    pub(super) x87_ip: u64,
    pub(super) fpu: Fpu,
    pub(super) memory: Memory<'a>,
    pub(super) halt: Option<Halt>,
    pub(super) thread_block: Option<u64>,
    pub(super) cycles: u64,
    pub(super) vectors: [u128; 16],
    pub(super) raised: Option<u64>,
    pub(super) dispatching: Option<u64>,
    pub(super) entries: std::collections::BTreeSet<u64>,
    pub(super) files: Vec<Vec<u8>>,
    pub(super) offsets: Vec<u64>,
    pub(super) source: Option<std::path::PathBuf>,
    pub(super) convention: Convention,
    pub(super) system_v: bool,
    pub(super) windows: bool,
    pub(super) program_break: u64,
    pub(super) signals: Vec<(u64, u64)>,
    pub(super) unknown: Unknown,
    pub(super) runtime: RuntimeState,
}

impl<'a> Machine<'a> {
    pub(super) fn new(image: &'a Image, mode: Bitness, start: u64, back: u64) -> Option<Self> {
        let mut machine = Machine {
            mode,
            registers: [0; 16],
            flags: 0,
            mxcsr: 0x1f80,
            backwards: false,
            ip: start,
            x87_ip: 0,
            fpu: Fpu::thread(),
            memory: Memory::new(image, mode),
            halt: None,
            thread_block: None,
            cycles: 0,
            vectors: [0; 16],
            raised: None,
            dispatching: None,
            entries: std::collections::BTreeSet::new(),
            files: Vec::new(),
            offsets: Vec::new(),
            source: None,
            convention: Convention::System,
            system_v: false,
            windows: false,
            program_break: 0,
            signals: Vec::new(),
            unknown: Unknown::default(),
            runtime: RuntimeState::default(),
        };
        machine.registers[4] = stack_top(mode);
        machine.push(back)?;
        Some(machine)
    }

    pub(super) fn call_with(&mut self, start: u64, arguments: &[u64], back: u64) -> Option<()> {
        self.registers = [0; 16];
        self.registers[4] = stack_top(self.mode);
        self.flags = 0;
        self.backwards = false;
        self.ip = start;
        if self.mode == Bitness::Bits64 {
            let registers = [Register::RCX, Register::RDX, Register::R8, Register::R9];
            for (register, &value) in registers.into_iter().zip(arguments) {
                self.set(register, value)?;
            }
            self.registers[4] -= SHADOW_SPACE;
        } else {
            for &value in arguments.iter().rev() {
                self.push(value)?;
            }
        }
        self.push(back)
    }

    pub(super) fn width(&self) -> u32 {
        self.mode.bits()
    }

    pub(super) fn word(&self) -> usize {
        self.mode.pointer_bytes()
    }

    pub(super) fn get(&self, register: Register) -> Option<u64> {
        let (index, shift) = slot(register)?;
        let bits = u32::try_from(register.size() * 8).ok()?;
        Some((self.registers[index] >> shift) & mask(bits))
    }

    pub(super) fn set(&mut self, register: Register, value: u64) -> Option<()> {
        let (index, shift) = slot(register)?;
        let bits = u32::try_from(register.size() * 8).ok()?;
        let old = self.registers[index];
        self.registers[index] = match bits {
            64 => value,
            32 => value & mask(32),
            _ => (old & !(mask(bits) << shift)) | ((value & mask(bits)) << shift),
        };
        Some(())
    }

    pub(super) fn address(&self, instruction: &Instruction, operand: u32) -> Option<u64> {
        let segment = instruction.memory_segment();
        let wide = self.mode == Bitness::Bits64;
        let thread = match segment {
            Register::FS => wide == self.system_v,
            Register::GS => wide != self.system_v,
            _ => false,
        };
        let base = match segment {
            _ if instruction.mnemonic() == iced_x86::Mnemonic::Lea => 0,
            Register::FS | Register::GS if thread => self.thread_block?,
            Register::FS | Register::GS => return None,
            _ => 0,
        };
        let address = instruction.virtual_address(operand, 0, |register, _, _| {
            if register.is_segment_register() {
                return Some(0);
            }
            self.get(register)
        })?;
        let address = address.wrapping_add(base);
        Some(address & mask(self.width()))
    }

    pub(super) fn operand_bits(instruction: &Instruction, operand: u32) -> u32 {
        let bytes = match instruction.op_kind(operand) {
            OpKind::Register => instruction.op_register(operand).size(),
            OpKind::Memory => instruction.memory_size().size(),
            _ => instruction
                .op0_register()
                .size()
                .max(instruction.memory_size().size()),
        };
        u32::try_from(bytes * 8).unwrap_or(64).clamp(8, 64)
    }

    pub(super) fn read(&self, instruction: &Instruction, operand: u32) -> Option<u64> {
        let bits = Self::operand_bits(instruction, operand);
        match instruction.op_kind(operand) {
            OpKind::Register => self.get(instruction.op_register(operand)),
            OpKind::Memory => {
                let address = self.address(instruction, operand)?;
                let len = usize::try_from(bits / 8).ok()?;
                self.memory.read(address, len)
            }
            _ => Some(instruction.immediate(operand)),
        }
    }

    pub(super) fn write(
        &mut self,
        instruction: &Instruction,
        operand: u32,
        value: u64,
    ) -> Option<()> {
        match instruction.op_kind(operand) {
            OpKind::Register => self.set(instruction.op_register(operand), value),
            OpKind::Memory => {
                let address = self.address(instruction, operand)?;
                let bits = Self::operand_bits(instruction, operand);
                let len = usize::try_from(bits / 8).ok()?;
                self.memory.write(address, len, value, instruction.ip())
            }
            _ => None,
        }
    }

    pub(super) fn push(&mut self, value: u64) -> Option<()> {
        self.push_bytes(value, self.word())
    }

    pub(super) fn push_bytes(&mut self, value: u64, word: usize) -> Option<()> {
        let top = self.registers[4].wrapping_sub(u64::try_from(word).ok()?) & mask(self.width());
        self.registers[4] = top;
        self.memory.write(top, word, value, self.ip)
    }

    pub(super) fn pop(&mut self) -> Option<u64> {
        self.pop_bytes(self.word())
    }

    pub(super) fn pop_bytes(&mut self, word: usize) -> Option<u64> {
        let top = self.registers[4];
        let value = self.memory.read(top, word)?;
        self.registers[4] = top.wrapping_add(u64::try_from(word).ok()?) & mask(self.width());
        Some(value)
    }

    pub(super) fn flag(&self, bit: u16) -> bool {
        self.flags & bit != 0
    }

    pub(super) fn holds(&self, condition: ConditionCode) -> bool {
        let (carry, zero) = (self.flag(CARRY), self.flag(ZERO));
        let less = self.flag(SIGN) != self.flag(OVERFLOW);
        match condition {
            ConditionCode::o => self.flag(OVERFLOW),
            ConditionCode::no => !self.flag(OVERFLOW),
            ConditionCode::b => carry,
            ConditionCode::ae => !carry,
            ConditionCode::e => zero,
            ConditionCode::ne => !zero,
            ConditionCode::be => carry || zero,
            ConditionCode::a => !carry && !zero,
            ConditionCode::s => self.flag(SIGN),
            ConditionCode::ns => !self.flag(SIGN),
            ConditionCode::p => self.flag(PARITY),
            ConditionCode::np => !self.flag(PARITY),
            ConditionCode::l => less,
            ConditionCode::ge => !less,
            ConditionCode::le => less || zero,
            ConditionCode::g => !less && !zero,
            ConditionCode::None => true,
        }
    }

    pub(super) fn set_result_flags(&mut self, result: u64, bits: u32, carry: bool, overflow: bool) {
        let value = result & mask(bits);
        let mut flags = 0;
        flags |= if carry { CARRY } else { 0 };
        flags |= if overflow { OVERFLOW } else { 0 };
        flags |= if value == 0 { ZERO } else { 0 };
        flags |= if value >> (bits - 1) & 1 == 1 {
            SIGN
        } else {
            0
        };
        flags |= if (value & 0xff).count_ones().is_multiple_of(2) {
            PARITY
        } else {
            0
        };
        self.flags = flags;
    }
}
