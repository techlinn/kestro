mod apis;
mod calls;
mod exceptions;
mod execute;
mod extended;
mod files;
mod floating;
mod format;
mod handler;
mod linux;
mod machine;
mod memory;
mod models;
mod packed;
mod process;
mod queries;
mod runtime;
mod runtime_calls;
mod unknown;
mod vector;
mod windows;
mod x87;

use std::collections::BTreeSet;

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::analysis::emulator::calls::Loader;
use crate::analysis::emulator::exceptions::{ACCESS_VIOLATION, HANDLER_RETURN, raise, resume};
use crate::analysis::emulator::execute::{Flow, execute};
use crate::analysis::emulator::linux::system_call;
use crate::analysis::emulator::machine::{Machine, OUTSIDE, mask};
use crate::loader::{Bitness, Image};

pub(crate) use calls::ModelledCalls;
pub(crate) use handler::{HandlerKind, handler_resume};

const BUDGET: u64 = 20_000_000;
const STARTUP_BUDGET: u64 = 2_000_000;
const MOST_WALKED: usize = 500_000;
const HELPER_BUDGET: u64 = 64;
const LONGEST_SKIP: u64 = 256;
const TRAIL: usize = 32;
const LONGEST_INSTRUCTION: u64 = 15;
const PAGE: u64 = 0x1000;
const NULL_PAGE: u64 = 0x1_0000;
const TRAIL_LEN: u64 = 32;

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Halt {
    Returned,
    Budget,
    Undecodable,
    Unsupported(String),
    Unmodelled(String),
    Floating(String),
    Outside(u64),
    Exited(String),
    Segment,
    Exception(u64),
    Repeats(u64),
    Memory(Option<u64>),
    Signal(&'static str),
    Unknown(String),
    Imported(String),
}

pub(crate) struct EmulatedRun {
    pub(crate) start: u64,
    pub(crate) executed: u64,
    pub(crate) stopped_at: u64,
    pub(crate) halt: Halt,
    pub(crate) trail: Vec<u64>,
}

#[derive(Default)]
pub(crate) struct Emulation {
    pub(crate) layers: Vec<Layer>,
    pub(crate) runs: Vec<EmulatedRun>,
}

pub(crate) struct Layer {
    pub(crate) start: u64,
    pub(crate) bytes: Vec<u8>,
    pub(crate) starts: Vec<u64>,
    pub(crate) entries: Vec<u64>,
    pub(crate) executed: Vec<u64>,
    pub(crate) cells: Vec<(u64, String)>,
    pub(crate) names: Vec<(u64, String)>,
    pub(crate) writer: u64,
    pub(crate) mode: Bitness,
}

impl Layer {
    pub(crate) fn instruction(&self, address: u64) -> Option<Instruction> {
        let offset = usize::try_from(address.checked_sub(self.start)?).ok()?;
        let bytes = self.bytes.get(offset..)?;
        let mut decoder =
            Decoder::try_with_ip(self.mode.bits(), bytes, address, DecoderOptions::NONE).ok()?;
        let instruction = decoder.decode();
        (!instruction.is_invalid()).then_some(instruction)
    }

    pub(crate) fn name(&self, address: u64) -> Option<&str> {
        let index = self
            .names
            .binary_search_by_key(&address, |name| name.0)
            .ok()?;
        Some(self.names[index].1.as_str())
    }
}

pub(crate) fn emulate(image: &Image, starts: &[u64], calls: &ModelledCalls<'_>) -> Emulation {
    let mode = image.bitness;
    let Some((&last, before)) = starts.split_last() else {
        return Emulation::default();
    };
    let Some(mut machine) = Machine::new(image, mode, last, OUTSIDE) else {
        return Emulation::default();
    };
    let Some(mut loader) = Loader::new(&mut machine, calls) else {
        return Emulation::default();
    };
    let mut executed = BTreeSet::new();
    let mut runs = Vec::new();
    let arguments = calls.entry_arguments();
    for &start in before {
        if begin(&mut machine, calls, start, &arguments).is_some() {
            runs.push(run(
                &mut machine,
                &mut loader,
                &mut executed,
                STARTUP_BUDGET,
            ));
        }
    }
    if begin(&mut machine, calls, last, &arguments).is_none() {
        return Emulation::default();
    }
    runs.push(run(&mut machine, &mut loader, &mut executed, BUDGET));
    let mut started = 0;
    while let Some(&(start, parameter)) = loader.threads.get(started) {
        started += 1;
        if machine.call_with(start, &[parameter], OUTSIDE).is_some() {
            runs.push(run(
                &mut machine,
                &mut loader,
                &mut executed,
                STARTUP_BUDGET,
            ));
        }
    }
    let walked = walk(&machine, &executed);
    Emulation {
        layers: layers(&machine, &loader, &walked, &executed),
        runs,
    }
}

fn begin(
    machine: &mut Machine<'_>,
    calls: &ModelledCalls<'_>,
    start: u64,
    arguments: &[u64],
) -> Option<()> {
    if machine.system_v && calls.entry == Some(start) {
        return linux::start(machine, start);
    }
    machine.call_with(start, arguments, OUTSIDE)
}

fn run(
    machine: &mut Machine<'_>,
    loader: &mut Loader,
    executed: &mut BTreeSet<u64>,
    budget: u64,
) -> EmulatedRun {
    let start = machine.ip;
    let mut count = 0;
    let mut trail = [0u64; TRAIL];
    let (stopped_at, halt) = loop {
        let at = machine.ip;
        if at == OUTSIDE {
            break (at, Halt::Returned);
        }
        if count == budget {
            break (at, Halt::Budget);
        }
        if at == HANDLER_RETURN && resume(machine).is_none() {
            break (at, Halt::Exception(0));
        }
        if at == HANDLER_RETURN {
            continue;
        }
        machine.memory.fault.set(None);
        machine.memory.read_import.set(None);
        if step(machine, loader, executed).is_none() {
            let fault = machine.memory.fault.take();
            break (at, machine.halt.take().unwrap_or(Halt::Memory(fault)));
        }
        trail[usize::try_from(count % TRAIL_LEN).unwrap_or(0)] = at;
        count += 1;
    };
    let kept = count.min(TRAIL_LEN);
    let trail = (count - kept..count)
        .filter_map(|index| trail.get(usize::try_from(index % TRAIL_LEN).ok()?).copied())
        .collect();
    EmulatedRun {
        start,
        executed: count,
        stopped_at,
        halt,
        trail,
    }
}

pub(crate) fn return_site(image: &Image, callee: u64, back: u64) -> Option<u64> {
    let mut machine = Machine::new(image, image.bitness, callee, back)?;
    let word = u64::try_from(machine.word()).ok()?;
    let returned = machine.registers[4].wrapping_add(word);
    for _ in 0..HELPER_BUDGET {
        let (instruction, _) = decode_at(&machine, machine.ip)?;
        let next = instruction.next_ip() & mask(machine.width());
        let target = match execute(&mut machine, &instruction)? {
            Flow::Next => next,
            Flow::Jump(target) => target,
            Flow::Call(_) => return None,
        };
        if machine.registers[4] == returned {
            let skip = target.wrapping_sub(back);
            return (skip != 0 && skip <= LONGEST_SKIP).then_some(target);
        }
        machine.ip = target;
    }
    None
}

fn system_trap(machine: &Machine<'_>, instruction: &Instruction) -> bool {
    let gate = instruction.mnemonic() == Mnemonic::Int
        && instruction.immediate8() == 0x80
        && !machine.windows
        && machine.mode == Bitness::Bits32;
    instruction.mnemonic() == Mnemonic::Syscall || gate
}

fn known_code(machine: &Machine<'_>, target: u64) -> bool {
    let image = machine.memory.image();
    let page = target & !0xfff;
    let (low, high) = machine.memory.stack_window();
    if !image.executable_stack && (low..high).contains(&target) {
        return false;
    }
    machine.memory.is_dirty(target)
        || machine.memory.fresh.contains(&page)
        || image.is_backed(target) && image.is_executable(target)
}

fn decode_at(machine: &Machine<'_>, address: u64) -> Option<(Instruction, Vec<u8>)> {
    let bytes = machine.memory.fetch(address);
    let mut decoder =
        Decoder::try_with_ip(machine.width(), &bytes, address, DecoderOptions::NONE).ok()?;
    let instruction = decoder.decode();
    (!instruction.is_invalid()).then_some((instruction, bytes))
}

fn rewritten(machine: &Machine<'_>, address: u64) -> Option<Instruction> {
    if !machine.memory.is_dirty(address) {
        return None;
    }
    let (instruction, bytes) = decode_at(machine, address)?;
    let len = instruction.len();
    let original = machine.memory.image().bytes_at(address, len);
    (original != bytes.get(..len)).then_some(instruction)
}

fn imported_read(machine: &Machine<'_>, loader: &Loader) -> Option<String> {
    let address = machine.memory.read_import.take()?;
    loader.import_at(address).map(str::to_string)
}

fn follow(machine: &mut Machine<'_>, loader: &mut Loader, flow: Flow, next: u64) -> Option<()> {
    match flow {
        Flow::Next => machine.ip = next,
        Flow::Jump(target) if loader.procedure(target).is_some() => loader.call(machine, target)?,
        Flow::Jump(target) if target == OUTSIDE || known_code(machine, target) => {
            machine.ip = target;
        }
        Flow::Jump(target) => loader.call(machine, target)?,
        Flow::Call(target) => {
            machine.push(next)?;
            if loader.procedure(target).is_none() && known_code(machine, target) {
                machine.ip = target;
            } else {
                loader.call(machine, target)?;
            }
        }
    }
    Some(())
}

fn step(
    machine: &mut Machine<'_>,
    loader: &mut Loader,
    executed: &mut BTreeSet<u64>,
) -> Option<()> {
    if loader.procedure(machine.ip).is_some() {
        return loader.call(machine, machine.ip);
    }
    if machine.memory.header_jump(machine.ip) {
        machine.memory.fault.set(Some(machine.ip));
        return exception(machine, false);
    }
    let Some((instruction, _)) = decode_at(machine, machine.ip) else {
        machine.halt = Some(Halt::Undecodable);
        return None;
    };
    let inside = rewritten(machine, machine.ip).is_some();
    if inside {
        executed.insert(machine.ip);
    }
    let segment = matches!(instruction.memory_segment(), Register::FS | Register::GS);
    let next = instruction.next_ip() & mask(machine.width());
    unknown::carried(machine, &instruction)?;
    machine.memory.read_import.set(None);
    let flow = match execute(machine, &instruction) {
        Some(flow) => flow,
        None if system_trap(machine, &instruction) => {
            system_call(machine)?;
            Flow::Next
        }
        None => return fault(machine, segment),
    };
    if let Some(name) = imported_read(machine, loader) {
        unknown::loaded(machine, &instruction, &name);
    }
    let calls = matches!(flow, Flow::Call(_));
    follow(machine, loader, flow, next)?;
    let entering = machine.ip != next && (calls || !inside);
    if entering && rewritten(machine, machine.ip).is_some() {
        machine.entries.insert(machine.ip);
    }
    Some(())
}

fn fault(machine: &mut Machine<'_>, segment: bool) -> Option<()> {
    let handled = exception(machine, segment);
    if handled.is_none() && machine.unknown.addressed {
        machine.halt = Some(machine.unknown.halt());
    }
    handled
}

fn exception(machine: &mut Machine<'_>, segment: bool) -> Option<()> {
    let null_page = machine
        .memory
        .fault
        .get()
        .is_some_and(|address| address < NULL_PAGE);
    let code = machine
        .raised
        .take()
        .or_else(|| null_page.then_some(ACCESS_VIOLATION));
    if let Some(code) = code {
        let at = machine.ip;
        if machine.system_v {
            return linux::deliver(machine, code);
        }
        if raise(machine, code, at).is_some() {
            machine.memory.fault.set(None);
            return Some(());
        }
        machine.halt = Some(Halt::Exception(code));
    }
    if machine.halt.is_none() && segment {
        machine.halt = Some(Halt::Segment);
    }
    None
}

fn successors(instruction: &Instruction) -> Vec<u64> {
    let next = instruction.next_ip();
    let direct = matches!(
        instruction.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    );
    let target = instruction.near_branch_target();
    match instruction.flow_control() {
        FlowControl::Next | FlowControl::IndirectCall | FlowControl::XbeginXabortXend => {
            vec![next]
        }
        FlowControl::ConditionalBranch => vec![next, target],
        FlowControl::Call if direct => vec![next, target],
        FlowControl::UnconditionalBranch if direct => vec![target],
        _ => Vec::new(),
    }
}

fn walk(machine: &Machine<'_>, executed: &BTreeSet<u64>) -> BTreeSet<u64> {
    let mut seen = BTreeSet::new();
    let mut work: Vec<u64> = executed.iter().copied().collect();
    while let Some(address) = work.pop() {
        if seen.len() >= MOST_WALKED || seen.contains(&address) {
            continue;
        }
        let Some(instruction) = rewritten(machine, address) else {
            continue;
        };
        seen.insert(address);
        work.extend(successors(&instruction));
    }
    seen
}

fn changed(machine: &Machine<'_>, address: u64) -> bool {
    let original = machine
        .memory
        .image()
        .bytes_at(address, 1)
        .map_or(0, |bytes| bytes[0]);
    machine
        .memory
        .byte(address)
        .is_some_and(|byte| byte != original)
}

fn dirty_span(machine: &Machine<'_>, address: u64) -> (u64, u64) {
    let mut first = address & !(PAGE - 1);
    while first >= PAGE && machine.memory.is_dirty(first - PAGE) {
        first -= PAGE;
    }
    let mut end = (address & !(PAGE - 1)) + PAGE;
    while machine.memory.is_dirty(end) {
        end += PAGE;
    }
    (first, end)
}

fn trimmed(machine: &Machine<'_>, (first, end): (u64, u64), floor: u64) -> Option<(u64, u64)> {
    let counts = |&address: &u64| address >= floor && changed(machine, address);
    let low = (first..end).find(counts)?;
    let high = (first..end).rev().find(counts)?;
    Some((low, high + 1))
}

fn written_regions(machine: &Machine<'_>, executed: &BTreeSet<u64>) -> Vec<(u64, u64)> {
    let image = machine.memory.image();
    let headers_end = image
        .regions()
        .iter()
        .filter(|region| region.start == image.base && !region.code)
        .map(|region| region.end)
        .max();
    let mut regions: Vec<(u64, u64)> = Vec::new();
    for &address in executed {
        if regions.last().is_some_and(|&(_, end)| address < end) {
            continue;
        }
        let floor = headers_end.filter(|&end| address >= end).unwrap_or(0);
        let span = dirty_span(machine, address);
        let (low, high) = trimmed(machine, span, floor).unwrap_or((address, address + 1));
        let ran: Vec<u64> = executed.range(span.0..span.1).copied().collect();
        let first_run = ran.first().copied().unwrap_or(address);
        let last_run = ran.last().copied().unwrap_or(address);
        regions.push((low.min(first_run), high.max(last_run + LONGEST_INSTRUCTION)));
    }
    regions
}

fn called_cell(machine: &Machine<'_>, loader: &Loader, address: u64) -> Option<(u64, String)> {
    let (instruction, _) = decode_at(machine, address)?;
    let transfer = matches!(instruction.mnemonic(), Mnemonic::Call | Mnemonic::Jmp);
    let fixed = instruction.op0_kind() == OpKind::Memory
        && (instruction.is_ip_rel_memory_operand()
            || instruction.memory_base() == Register::None
                && instruction.memory_index() == Register::None);
    if !transfer || !fixed {
        return None;
    }
    let slot = instruction.memory_displacement64();
    let token = machine.memory.read(slot, machine.word())?;
    loader.procedure(token).map(|name| (slot, name.to_string()))
}

fn layers(
    machine: &Machine<'_>,
    loader: &Loader,
    walked: &BTreeSet<u64>,
    executed: &BTreeSet<u64>,
) -> Vec<Layer> {
    written_regions(machine, executed)
        .into_iter()
        .filter_map(|(start, end)| {
            let starts: Vec<u64> = walked.range(start..end).copied().collect();
            let bytes = (start..end)
                .map_while(|address| machine.memory.byte(address))
                .collect();
            let writer = *machine.memory.dirty.get(&(start & !0xfff))?;
            let called: Vec<(u64, (u64, String))> = starts
                .iter()
                .filter_map(|&at| Some((at, called_cell(machine, loader, at)?)))
                .collect();
            let names = called
                .iter()
                .map(|(at, (_, name))| (*at, name.clone()))
                .collect();
            let mut cells: Vec<(u64, String)> = called.into_iter().map(|(_, cell)| cell).collect();
            cells.sort_unstable();
            cells.dedup();
            let entries = machine.entries.range(start..end).copied().collect();
            Some(Layer {
                start,
                bytes,
                starts,
                entries,
                executed: executed.range(start..end).copied().collect(),
                cells,
                names,
                writer,
                mode: machine.mode,
            })
        })
        .collect()
}
