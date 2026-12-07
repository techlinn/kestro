use iced_x86::Register;

use crate::analysis::emulator::Halt;
use crate::analysis::emulator::machine::{Machine, mask};
use crate::loader::bare_import;
use crate::loader::{Bitness, Program};

const LONGEST_NAME: u64 = 256;
const TOKEN_STEP: u64 = 0x10;

fn token_bases(mode: Bitness) -> (u64, u64) {
    match mode {
        Bitness::Bits32 => (0xfd00_0000, 0xfe00_0000),
        Bitness::Bits64 => (0x7ffd_0000_0000, 0x7ffe_0000_0000),
    }
}

fn short_name(name: &str) -> &str {
    bare_import(name)
}

pub(crate) struct ModelledCalls<'p> {
    imports: Vec<(u64, &'p str)>,
}

impl<'p> ModelledCalls<'p> {
    pub(crate) fn new(program: &'p Program) -> Self {
        let imports = program
            .imports
            .iter()
            .map(|import| (import.slot, import.name.as_str()))
            .collect();
        ModelledCalls { imports }
    }
}

pub(super) struct Loader {
    mode: Bitness,
    modules: Vec<String>,
    pub(super) procedures: Vec<String>,
}

impl Loader {
    pub(super) fn new(machine: &mut Machine<'_>, calls: &ModelledCalls<'_>) -> Option<Self> {
        let mut loader = Loader {
            mode: machine.mode,
            modules: Vec::new(),
            procedures: Vec::new(),
        };
        let word = machine.word();
        for &(slot, name) in &calls.imports {
            let token = loader.procedure_token(name);
            machine.memory.write(slot, word, token, slot)?;
        }
        Some(loader)
    }

    fn procedure_token(&mut self, name: &str) -> u64 {
        let index = self
            .procedures
            .iter()
            .position(|known| known == name)
            .unwrap_or_else(|| {
                self.procedures.push(name.to_string());
                self.procedures.len() - 1
            });
        token_bases(self.mode).1 + u64::try_from(index).unwrap_or(0) * TOKEN_STEP
    }

    fn module_token(&mut self, name: &str) -> u64 {
        let name = name.to_ascii_lowercase();
        let index = self
            .modules
            .iter()
            .position(|known| *known == name)
            .unwrap_or_else(|| {
                self.modules.push(name);
                self.modules.len() - 1
            });
        token_bases(self.mode).0 + u64::try_from(index).unwrap_or(0) * 0x1_0000
    }

    pub(super) fn procedure(&self, token: u64) -> Option<&str> {
        let offset = token.checked_sub(token_bases(self.mode).1)?;
        if !offset.is_multiple_of(TOKEN_STEP) {
            return None;
        }
        let index = usize::try_from(offset / TOKEN_STEP).ok()?;
        self.procedures.get(index).map(String::as_str)
    }

    fn module_name(&self, token: u64) -> &str {
        let offset = token.wrapping_sub(token_bases(self.mode).0) / 0x1_0000;
        usize::try_from(offset)
            .ok()
            .and_then(|index| self.modules.get(index))
            .map_or("?", String::as_str)
    }

    pub(super) fn call(&mut self, machine: &mut Machine<'_>, target: u64) -> Option<()> {
        let Some(procedure) = self.procedure(target).map(str::to_string) else {
            machine.halt = Some(Halt::Outside(target));
            return None;
        };
        let name = short_name(&procedure).to_string();
        let back = machine.pop()?;
        let Some((result, arguments)) = self.model(machine, &name) else {
            machine.halt = Some(Halt::Unmodelled(procedure));
            return None;
        };
        if machine.mode == Bitness::Bits32 {
            machine.registers[4] = machine.registers[4].wrapping_add(arguments * 4) & mask(32);
        }
        machine.registers[0] = result;
        machine.ip = back;
        Some(())
    }

    fn model(&mut self, machine: &mut Machine<'_>, name: &str) -> Option<(u64, u64)> {
        let wide = name.ends_with('W');
        match name.trim_end_matches(['A', 'W']) {
            "LoadLibrary" | "GetModuleHandle" => {
                let module = text(machine, argument(machine, 0)?, wide)?;
                Some((self.module_token(&module), 1))
            }
            "LoadLibraryEx" => {
                let module = text(machine, argument(machine, 0)?, wide)?;
                Some((self.module_token(&module), 3))
            }
            "GetProcAddress" => self.procedure_address(machine),
            "VirtualProtect" => {
                let old = argument(machine, 3)?;
                if old != 0 {
                    machine.memory.write(old, 4, 0x40, machine.ip)?;
                }
                Some((1, 4))
            }
            "VirtualAlloc" => Some((machine.memory.allocate(argument(machine, 1)?)?, 4)),
            "VirtualFree" => Some((1, 3)),
            _ => None,
        }
    }

    fn procedure_address(&mut self, machine: &mut Machine<'_>) -> Option<(u64, u64)> {
        let module = self.module_name(argument(machine, 0)?).to_string();
        let pointer = argument(machine, 1)?;
        let function = if pointer < 0x1_0000 {
            format!("#{pointer}")
        } else {
            text(machine, pointer, false)?
        };
        Some((self.procedure_token(&format!("{module}!{function}")), 2))
    }
}

pub(super) fn system_call(machine: &mut Machine<'_>) -> Option<()> {
    if machine.mode != Bitness::Bits64 {
        return None;
    }
    let result = match machine.registers[0] {
        9 => machine.memory.allocate(machine.get(Register::RSI)?)?,
        10 | 11 => 0,
        number => {
            machine.halt = Some(Halt::Unmodelled(format!("system call {number}")));
            return None;
        }
    };
    machine.registers[0] = result;
    Some(())
}

fn argument(machine: &Machine<'_>, index: u64) -> Option<u64> {
    match machine.mode {
        Bitness::Bits32 => machine
            .memory
            .read(machine.registers[4].wrapping_add(index * 4), 4),
        Bitness::Bits64 => {
            let register = [Register::RCX, Register::RDX, Register::R8, Register::R9];
            machine.get(*register.get(usize::try_from(index).ok()?)?)
        }
    }
}

fn text(machine: &Machine<'_>, address: u64, wide: bool) -> Option<String> {
    let step = if wide { 2 } else { 1 };
    let mut name = String::new();
    for index in 0..LONGEST_NAME {
        let unit = machine
            .memory
            .read(address + index * step, usize::from(wide) + 1)?;
        if unit == 0 {
            return Some(name);
        }
        name.push(char::from_u32(u32::try_from(unit).ok()?)?);
    }
    None
}
