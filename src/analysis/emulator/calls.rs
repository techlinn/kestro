use iced_x86::Register;

use crate::analysis::emulator::Halt;
use crate::analysis::emulator::apis::{Cleanup, Returns, exports, lookup, module_key};
use crate::analysis::emulator::machine::{Machine, mask};
use crate::analysis::emulator::memory::stack_window;
use crate::analysis::emulator::models::{Outcome, model};
use crate::analysis::emulator::process::{Module, environment, module_image};
use crate::analysis::hashing::FastMap;
use crate::loader::bare_import;
use crate::loader::{Bitness, FileFormat, Program};

const LONGEST_NAME: u64 = 256;
const TOKEN_STEP: u64 = 0x10;
const MODULE_SPAN: u64 = 0x10_0000;
const MOST_MODULES: usize = 15;
const ENVIRONMENT: u64 = 0x4000;
// Windows puts the TEB in its own 64 KiB slot below the main stack
const ENVIRONMENT_GAP: u64 = 0x1_0000;
const SYSTEM_MODULES: [&str; 3] = ["ntdll.dll", "kernel32.dll", "kernelbase.dll"];
const SCRATCH: u64 = 0x10_0000;
const PROCESS_ATTACH: u64 = 1;
const TOKEN_SPAN: u64 = 0x10_0000;
const SCRATCH_CELL: u64 = 0x1000;
// descriptors 0 to 2 are the standard streams
const FIRST_FILE: u64 = 3;
const LARGEST_FILE: usize = 0x800_0000;

fn token_bases(mode: Bitness) -> (u64, u64) {
    match mode {
        Bitness::Bits32 => (0xfd00_0000, 0xfe00_0000),
        Bitness::Bits64 => (0x7ffd_0000_0000, 0x7ffe_0000_0000),
    }
}

pub(crate) struct ModelledCalls<'p> {
    imports: Vec<(u64, &'p str)>,
    windows: bool,
    image: (u64, u64),
}

impl ModelledCalls<'_> {
    pub(super) fn entry_arguments(&self) -> Vec<u64> {
        if self.windows {
            vec![self.image.0, PROCESS_ATTACH, 0]
        } else {
            Vec::new()
        }
    }
}

impl<'p> ModelledCalls<'p> {
    pub(crate) fn new(program: &'p Program) -> Self {
        let imports = program
            .imports
            .iter()
            .map(|import| (import.slot, import.name.as_str()))
            .collect();
        let base = program.image.base;
        ModelledCalls {
            imports,
            windows: program.format == FileFormat::Pe,
            image: (base, program.image.mapped_end().saturating_sub(base)),
        }
    }
}

pub(super) struct Loader {
    mode: Bitness,
    modules: Vec<Module>,
    procedures: Vec<String>,
    index: FastMap<String, usize>,
    pub(super) image_base: u64,
    pub(super) ticks: u64,
    pub(super) slots: FastMap<u64, u64>,
    pub(super) threads: Vec<(u64, u64)>,
    scratch: Option<u64>,
}

impl Loader {
    pub(super) fn new(machine: &mut Machine<'_>, calls: &ModelledCalls<'_>) -> Option<Self> {
        let mut loader = Loader {
            mode: machine.mode,
            modules: Vec::new(),
            procedures: Vec::new(),
            index: FastMap::default(),
            image_base: calls.image.0,
            ticks: 0x0001_0000,
            slots: FastMap::default(),
            threads: Vec::new(),
            scratch: None,
        };
        let tokens = token_bases(loader.mode).1;
        for page in (tokens..tokens + TOKEN_SPAN).step_by(0x1000) {
            machine.memory.fresh.insert(page);
        }
        let word = machine.word();
        for &(slot, name) in &calls.imports {
            let token = loader.procedure_token(name);
            machine.memory.write(slot, word, token, slot)?;
        }
        if calls.windows {
            loader.windows_process(machine, calls.image)?;
            loader.runtime_data(machine, &calls.imports)?;
        }
        Some(loader)
    }

    fn runtime_data(&mut self, machine: &mut Machine<'_>, imports: &[(u64, &str)]) -> Option<()> {
        let word = machine.word();
        let block = machine.memory.allocate(0x1000)?;
        machine.memory.place(block, b"program.exe\0")?;
        let wide: Vec<u8> = "program.exe\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        machine.memory.place(block + 0x40, &wide)?;
        let ip = machine.ip;
        machine.memory.write(block + 0x80, word, block, ip)?;
        machine.memory.write(block + 0xa0, word, block + 0x40, ip)?;
        for &(_, name) in imports {
            let value = match bare_import(name) {
                "_acmdln" => block,
                "_wcmdln" => block + 0x40,
                "__argc" => 1,
                "__argv" => block + 0x80,
                "__wargv" => block + 0xa0,
                "_environ" | "_wenviron" | "__initenv" | "__winitenv" => block + 0xc0,
                _ => continue,
            };
            let token = self.procedure_token(name);
            machine.memory.write(token, word, value, ip)?;
        }
        Some(())
    }

    fn windows_process(&mut self, machine: &mut Machine<'_>, image: (u64, u64)) -> Option<()> {
        for name in SYSTEM_MODULES {
            self.module_token(machine, name)?;
        }
        let mut listed = vec![Module {
            name: "program.exe".to_string(),
            base: image.0,
            size: image.1,
        }];
        listed.extend(self.modules.iter().map(|module| Module {
            name: module.name.clone(),
            base: module.base,
            size: module.size,
        }));
        let at = stack_window(machine.mode).0 - ENVIRONMENT_GAP;
        machine.memory.reserve(at, ENVIRONMENT);
        machine.thread_block = Some(environment(machine, &listed, at)?);
        Some(())
    }

    pub(super) fn module_at(&self, address: u64) -> Option<(u64, u64)> {
        self.modules
            .iter()
            .find(|module| address >= module.base && address - module.base < module.size)
            .map(|module| (module.base, module.size))
    }

    pub(super) fn module_bases(&self) -> impl Iterator<Item = u64> + '_ {
        self.modules.iter().map(|module| module.base)
    }

    pub(super) fn procedure_token(&mut self, name: &str) -> u64 {
        let index = if let Some(&index) = self.index.get(name) {
            index
        } else {
            self.procedures.push(name.to_string());
            self.index
                .insert(name.to_string(), self.procedures.len() - 1);
            self.procedures.len() - 1
        };
        token_bases(self.mode).1 + u64::try_from(index).unwrap_or(0) * TOKEN_STEP
    }

    pub(super) fn module_token(&mut self, machine: &mut Machine<'_>, name: &str) -> Option<u64> {
        let key = module_key(name);
        if let Some(module) = self
            .modules
            .iter()
            .find(|module| module_key(&module.name) == key)
        {
            return Some(module.base);
        }
        if self.modules.len() >= MOST_MODULES {
            return None;
        }
        let index = u64::try_from(self.modules.len()).ok()?;
        let mut module = Module {
            name: format!("{key}.dll"),
            base: token_bases(self.mode).0 + index * MODULE_SPAN,
            size: 0,
        };
        let names = exports(&key);
        let targets: Vec<u64> = names
            .iter()
            .map(|export| self.procedure_token(&format!("{key}.dll!{export}")))
            .collect();
        let image = module_image(self.mode, &module, &names, &targets);
        machine.memory.place(module.base, &image)?;
        module.size = u64::try_from(image.len()).ok()?;
        self.modules.push(module);
        Some(self.modules.last()?.base)
    }

    fn scratch_cell(&mut self, machine: &mut Machine<'_>, token: u64) -> Option<u64> {
        let base = if let Some(base) = self.scratch {
            base
        } else {
            let base = machine.memory.allocate(SCRATCH)?;
            self.scratch = Some(base);
            base
        };
        let cell = (token / TOKEN_STEP) % (SCRATCH / SCRATCH_CELL);
        Some(base + cell * SCRATCH_CELL)
    }

    pub(super) fn procedure(&self, token: u64) -> Option<&str> {
        let offset = token.checked_sub(token_bases(self.mode).1)?;
        if !offset.is_multiple_of(TOKEN_STEP) {
            return None;
        }
        let index = usize::try_from(offset / TOKEN_STEP).ok()?;
        self.procedures.get(index).map(String::as_str)
    }

    pub(super) fn module_name(&self, token: u64) -> &str {
        self.modules
            .iter()
            .find(|module| (module.base..module.base + MODULE_SPAN).contains(&token))
            .map_or("?", |module| module.name.as_str())
    }

    pub(super) fn call(&mut self, machine: &mut Machine<'_>, target: u64) -> Option<()> {
        let Some(procedure) = self.procedure(target).map(str::to_string) else {
            machine.halt = Some(Halt::Outside(target));
            return None;
        };
        let back = machine.pop()?;
        let api = lookup(&procedure);
        let cleanup = match (machine.mode, api) {
            (Bitness::Bits64, _) => Cleanup::Caller,
            (Bitness::Bits32, Some(api)) => api.cleanup,
            (Bitness::Bits32, None) => {
                machine.halt = Some(Halt::Unmodelled(procedure));
                return None;
            }
        };
        let result = match model(self, machine, bare_import(&procedure)) {
            Some(Outcome::Value(value)) => value,
            Some(Outcome::Exit) => {
                machine.halt = Some(Halt::Exited(procedure));
                return None;
            }
            None => match api.map(|api| api.returns) {
                Some(Returns::Pointer) => self.scratch_cell(machine, target)?,
                Some(Returns::Status | Returns::Nothing) => 0,
                _ => 1,
            },
        };
        if let Cleanup::Callee(bytes) = cleanup {
            machine.registers[4] = machine.registers[4].wrapping_add(bytes) & mask(32);
        }
        machine.registers[0] = result;
        machine.ip = back;
        Some(())
    }
}

pub(super) fn system_call(machine: &mut Machine<'_>) -> Option<()> {
    if machine.mode != Bitness::Bits64 {
        return None;
    }
    let number = machine.registers[0];
    let named = file_index(machine, machine.get(Register::RDI)?).is_some();
    let result = match number {
        1 if named => write_file(machine)?,
        3 if named => 0,
        9 => map(machine)?,
        10 | 11 => 0,
        319 => {
            let descriptor = FIRST_FILE.checked_add(u64::try_from(machine.files.len()).ok()?)?;
            machine.files.push(Vec::new());
            descriptor
        }
        _ => {
            machine.halt = Some(Halt::Unmodelled(format!("system call {number}")));
            return None;
        }
    };
    machine.registers[0] = result;
    Some(())
}

fn file_index(machine: &Machine<'_>, descriptor: u64) -> Option<usize> {
    let index = usize::try_from(descriptor.checked_sub(FIRST_FILE)?).ok()?;
    (index < machine.files.len()).then_some(index)
}

fn write_file(machine: &mut Machine<'_>) -> Option<u64> {
    let index = file_index(machine, machine.get(Register::RDI)?)?;
    let (buffer, count) = (machine.get(Register::RSI)?, machine.get(Register::RDX)?);
    let total = machine.files.get(index)?.len();
    if total.checked_add(usize::try_from(count).ok()?)? > LARGEST_FILE {
        return None;
    }
    let bytes = (0..count)
        .map(|offset| machine.memory.byte(buffer.wrapping_add(offset)))
        .collect::<Option<Vec<u8>>>()?;
    machine.files.get_mut(index)?.extend(bytes);
    Some(count)
}

fn map(machine: &mut Machine<'_>) -> Option<u64> {
    let size = machine.get(Register::RSI)?;
    let start = machine.memory.allocate(size)?;
    let Some(index) = file_index(machine, machine.get(Register::R8)?) else {
        return Some(start);
    };
    let offset = usize::try_from(machine.get(Register::R9)?).ok()?;
    let bytes: Vec<u8> = machine
        .files
        .get(index)?
        .iter()
        .skip(offset)
        .take(usize::try_from(size).ok()?)
        .copied()
        .collect();
    machine.memory.fill(start, &bytes, machine.ip)?;
    Some(start)
}

pub(super) fn argument(machine: &Machine<'_>, index: u64) -> Option<u64> {
    match machine.mode {
        Bitness::Bits32 => machine
            .memory
            .read(machine.registers[4].wrapping_add(index * 4), 4),
        Bitness::Bits64 => {
            let register = [Register::RCX, Register::RDX, Register::R8, Register::R9];
            match register.get(usize::try_from(index).ok()?) {
                Some(&register) => machine.get(register),
                None => machine
                    .memory
                    .read(machine.registers[4].wrapping_add(0x20 + (index - 4) * 8), 8),
            }
        }
    }
}

pub(super) fn text(machine: &Machine<'_>, address: u64, wide: bool) -> Option<String> {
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
