use iced_x86::Register;

use crate::analysis::emulator::Halt;
use crate::analysis::emulator::apis::{Api, Cleanup, Returns, exports, lookup, module_key};
use crate::analysis::emulator::linux::{STACK_SPAN, thread_storage};
use crate::analysis::emulator::machine::{Machine, SHADOW_SPACE, mask};
use crate::analysis::emulator::models::FILE_TIME;
use crate::analysis::emulator::models::{Outcome, model};
use crate::analysis::emulator::process::{Module, module_image};
use crate::analysis::emulator::windows::{LoaderLists, add_module, environment};
use crate::analysis::hashing::FastMap;
use crate::loader::bare_import;
use crate::loader::{Bitness, FileFormat, Program};

const LONGEST_NAME: u64 = 256;
const TOKEN_STEP: u64 = 0x10;
const MODULE_SPAN: u64 = 0x10_0000;
const MOST_MODULES: usize = 15;
const ENVIRONMENT: u64 = 0x8000;
// Windows puts the TEB in its own 64 KiB slot below the main stack
const ENVIRONMENT_GAP: u64 = 0x1_0000;
const SYSTEM_MODULES: [&str; 3] = ["ntdll.dll", "kernel32.dll", "kernelbase.dll"];
const SCRATCH: u64 = 0x10_0000;
const PROCESS_ATTACH: u64 = 1;
const TOKEN_SPAN: u64 = 0x10_0000;
const MICROSOFT: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];
const SYSTEM_V: [Register; 6] = [
    Register::RDI,
    Register::RSI,
    Register::RDX,
    Register::RCX,
    Register::R8,
    Register::R9,
];
const SCRATCH_CELL: u64 = 0x1000;
pub(super) const ARGUMENT_COUNT: u64 = 0xe0;
pub(super) const ARGUMENTS: u64 = 0xe8;
pub(super) const WIDE_ARGUMENTS: u64 = 0xf0;
pub(super) const VARIABLES: u64 = 0xf8;

fn token_bases(mode: Bitness) -> (u64, u64) {
    match mode {
        Bitness::Bits32 => (0xfd00_0000, 0xfe00_0000),
        Bitness::Bits64 => (0x7ffd_0000_0000, 0x7ffe_0000_0000),
    }
}

pub(crate) struct ModelledCalls<'p> {
    imports: Vec<(u64, &'p str)>,
    weak: &'p [u64],
    copied: &'p [(u64, u64, String)],
    windows: bool,
    linux: bool,
    image: (u64, u64),
    pub(super) entry: Option<u64>,
    source: Option<&'p std::path::Path>,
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
            weak: &program.weak_imports,
            copied: &program.copied,
            windows: program.format == FileFormat::Pe,
            linux: program.format == FileFormat::Elf,
            image: (base, program.image.mapped_end().saturating_sub(base)),
            entry: program.entry,
            source: program.source.as_deref(),
        }
    }
}

#[derive(Clone)]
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
    lists: Option<LoaderLists>,
    imported: Vec<String>,
    pub(super) runtime: u64,
    pub(super) initializers: Vec<u64>,
    pub(super) checked: bool,
    pub(super) frame: Option<(u64, u64)>,
    pub(super) assumed: bool,
    copied: Vec<(u64, u64, String)>,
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
            lists: None,
            imported: imported_modules(&calls.imports),
            runtime: 0,
            initializers: Vec::new(),
            checked: false,
            frame: None,
            assumed: false,
            copied: Vec::new(),
        };
        machine.system_v = calls.linux;
        machine.source = calls.source.map(std::path::Path::to_path_buf);
        machine.windows = calls.windows;
        machine.memory.guard_null(calls.linux || calls.windows);
        let tokens = token_bases(loader.mode).1;
        machine.memory.imported = (tokens, tokens + TOKEN_SPAN);
        for page in (tokens..tokens + TOKEN_SPAN).step_by(0x1000) {
            machine.memory.fresh.insert(page);
        }
        let word = machine.word();
        for &(slot, name) in &calls.imports {
            let token = loader.procedure_token(name);
            let value = if calls.weak.contains(&slot) { 0 } else { token };
            machine.memory.write(slot, word, value, slot)?;
        }
        for (cell, size, name) in calls.copied {
            machine
                .memory
                .filled
                .push((*cell, cell.saturating_add(*size)));
            loader
                .copied
                .push((*cell, cell.saturating_add(*size), name.clone()));
        }
        machine.memory.filled.sort_unstable();
        if machine.system_v {
            machine.memory.widen_stack(STACK_SPAN);
            thread_storage(machine)?;
        }
        if calls.windows {
            loader.windows_process(machine, calls.image, calls.entry.unwrap_or(0))?;
            loader.runtime_data(machine, &calls.imports)?;
        }
        machine.memory.settle_filled();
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
        let (count, lines) = (1, (block, block + 0x40));
        machine.memory.write(block + ARGUMENT_COUNT, 4, count, ip)?;
        let cells = [(ARGUMENTS, 0x80), (WIDE_ARGUMENTS, 0xa0), (VARIABLES, 0xc0)];
        for (cell, target) in cells {
            machine
                .memory
                .write(block + cell, word, block + target, ip)?;
        }
        self.runtime = block;
        for &(_, name) in imports {
            let value = match bare_import(name) {
                "_acmdln" => lines.0,
                "_wcmdln" => lines.1,
                "__argc" => count,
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

    fn windows_process(
        &mut self,
        machine: &mut Machine<'_>,
        image: (u64, u64),
        entry: u64,
    ) -> Option<()> {
        for name in SYSTEM_MODULES {
            self.module_token(machine, name)?;
        }
        let program = Module {
            name: "program.exe".to_string(),
            base: image.0,
            size: image.1,
        };
        let mut listed = vec![(program, entry)];
        listed.extend(self.modules.iter().map(|module| {
            let copy = Module {
                name: module.name.clone(),
                base: module.base,
                size: module.size,
            };
            (copy, 0)
        }));
        let at = machine.memory.stack_window().0 - ENVIRONMENT_GAP;
        machine.memory.reserve(at, ENVIRONMENT);
        let (teb, lists) = environment(machine, &listed, at, (self.ticks, FILE_TIME))?;
        machine.thread_block = Some(teb);
        self.lists = Some(lists);
        Some(())
    }

    fn chain(&mut self, machine: &mut Machine<'_>, back: u64, target: u64) -> Option<()> {
        let (_, stack) = *self.frame.get_or_insert((back, machine.registers[4]));
        let shadow = machine.mode == Bitness::Bits64 && !machine.system_v;
        machine.registers[4] = if shadow { stack - SHADOW_SPACE } else { stack };
        let next = self.procedure_token("kestro!initializers");
        machine.push(next)?;
        machine.ip = target;
        Some(())
    }

    fn enter(&mut self, machine: &mut Machine<'_>, target: u64, arguments: &[u64]) -> Option<()> {
        let exit = self.procedure_token("libc.so.6!exit");
        let word = u64::try_from(machine.word()).ok()?;
        if machine.mode == Bitness::Bits64 {
            for (&register, &value) in SYSTEM_V.iter().zip(arguments) {
                machine.set(register, value)?;
            }
            machine.registers[4] &= !0xf;
        } else {
            let used = word * u64::try_from(arguments.len()).ok()?;
            machine.registers[4] = ((machine.registers[4] - used) & !0xf) + used;
            for &value in arguments.iter().rev() {
                machine.push(value)?;
            }
        }
        machine.push(exit)?;
        machine.ip = target;
        Some(())
    }

    pub(super) fn is_loaded(&self, name: &str) -> bool {
        let key = module_key(name);
        self.modules
            .iter()
            .any(|module| module_key(&module.name) == key)
            || self.imported.contains(&key)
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
        if let Some(lists) = self.lists.as_mut() {
            add_module(machine, lists, &module, 0)?;
        }
        self.modules.push(module);
        Some(self.modules.last()?.base)
    }

    fn default_result(
        &mut self,
        machine: &mut Machine<'_>,
        target: u64,
        api: Option<&Api>,
        procedure: &str,
    ) -> Option<u64> {
        self.assumed = true;
        match api.map(|api| api.returns) {
            Some(Returns::Pointer) => self.scratch_cell(machine, target),
            Some(Returns::Status | Returns::Nothing) => Some(0),
            Some(Returns::Truth) => Some(1),
            Some(Returns::Number) | None => {
                machine.unknown.set(volatile(machine), procedure);
                Some(1)
            }
        }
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

    pub(super) fn import_at(&self, address: u64) -> Option<&str> {
        self.copied
            .iter()
            .find(|(start, end, _)| (*start..*end).contains(&address))
            .map(|(_, _, name)| name.as_str())
            .or_else(|| self.procedure(address - address % TOKEN_STEP))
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
        machine.unknown.clear(0);
        machine.unknown.clear(2);
        let api = lookup(&procedure);
        let cleanup = match (machine.mode, api) {
            (Bitness::Bits64, _) => Cleanup::Caller,
            (Bitness::Bits32, Some(api)) => api.cleanup,
            (Bitness::Bits32, None) if machine.system_v || caller_cleans(&procedure) => {
                Cleanup::Caller
            }
            (Bitness::Bits32, None) => {
                machine.halt = Some(Halt::Unmodelled(procedure));
                return None;
            }
        };
        let result = match model(self, machine, bare_import(&procedure)) {
            Some(Outcome::Value(value)) => value,
            Some(Outcome::Chain(target)) => return self.chain(machine, back, target),
            Some(Outcome::Resume(value)) => {
                let (back, stack) = self.frame.take()?;
                machine.registers[4] = stack;
                machine.registers[0] = value;
                machine.ip = back;
                return Some(());
            }
            Some(Outcome::Pair(low, high)) => {
                machine.registers[2] = high;
                low
            }
            Some(Outcome::Enter(target, arguments)) => {
                return self.enter(machine, target, &arguments);
            }
            Some(Outcome::Exit) => {
                machine.halt = Some(Halt::Exited(procedure));
                return None;
            }
            None => self.default_result(machine, target, api, &procedure)?,
        };
        if let Cleanup::Callee(bytes) = cleanup {
            machine.registers[4] = machine.registers[4].wrapping_add(bytes) & mask(32);
        }
        machine.registers[0] = result;
        machine.ip = back;
        Some(())
    }
}

fn caller_cleans(procedure: &str) -> bool {
    let module = procedure
        .split_once('!')
        .map_or("", |(module, _)| module)
        .to_ascii_lowercase();
    [
        "kestro",
        "api-ms-win-crt-",
        "ucrtbase",
        "msvcrt",
        "msvcr",
        "vcruntime",
    ]
    .iter()
    .any(|prefix| module.starts_with(prefix))
}

fn imported_modules(imports: &[(u64, &str)]) -> Vec<String> {
    let mut modules: Vec<String> = imports
        .iter()
        .filter_map(|(_, name)| name.split_once('!'))
        .map(|(module, _)| module_key(module))
        .collect();
    modules.sort_unstable();
    modules.dedup();
    modules
}

pub(super) fn argument(machine: &Machine<'_>, index: u64) -> Option<u64> {
    if machine.mode == Bitness::Bits32 {
        return machine
            .memory
            .read(machine.registers[4].wrapping_add(index * 4), 4);
    }
    let (registers, stacked) = if machine.system_v {
        (&SYSTEM_V[..], 0)
    } else {
        (&MICROSOFT[..], 0x20)
    };
    if let Some(&register) = registers.get(usize::try_from(index).ok()?) {
        return machine.get(register);
    }
    let skipped = u64::try_from(registers.len()).ok()?;
    let at = stacked + (index - skipped) * 8;
    machine
        .memory
        .read(machine.registers[4].wrapping_add(at), 8)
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

fn volatile(machine: &Machine<'_>) -> &'static [usize] {
    match (machine.mode, machine.system_v) {
        (Bitness::Bits64, true) => &[0, 1, 2, 6, 7, 8, 9, 10, 11],
        (Bitness::Bits64, false) => &[0, 1, 2, 8, 9, 10, 11],
        _ => &[0, 1, 2],
    }
}
