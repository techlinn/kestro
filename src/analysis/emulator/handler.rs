use iced_x86::Register;

use crate::analysis::emulator::decode_at;
use crate::analysis::emulator::execute::{Flow, execute};
use crate::analysis::emulator::machine::{Machine, OUTSIDE, mask};
use crate::loader::{Bitness, Image};

const HANDLER_BUDGET: u64 = 4096;
const STRUCTURES: u64 = 0x2000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandlerKind {
    Frame,
    Vectored,
    Other,
}

struct Layout {
    record: u64,
    context: u64,
    pointers: u64,
    frame: u64,
}

fn context_ip(mode: Bitness) -> u64 {
    match mode {
        Bitness::Bits32 => 0xb8,
        Bitness::Bits64 => 0xf8,
    }
}

fn record_address(mode: Bitness) -> u64 {
    match mode {
        Bitness::Bits32 => 0x0c,
        Bitness::Bits64 => 0x10,
    }
}

fn build(machine: &mut Machine<'_>, fault: u64, code: u64) -> Option<Layout> {
    let base = machine.memory.allocate(STRUCTURES)?;
    let layout = Layout {
        record: base,
        context: base + 0x100,
        pointers: base + 0x800,
        frame: base + 0x900,
    };
    let word = machine.word();
    let mode = machine.mode;
    machine.memory.write(layout.record, 4, code, fault)?;
    machine
        .memory
        .write(layout.record + record_address(mode), word, fault, fault)?;
    machine
        .memory
        .write(layout.context + context_ip(mode), word, fault, fault)?;
    machine
        .memory
        .write(layout.pointers, word, layout.record, fault)?;
    let second = layout.pointers + u64::try_from(word).ok()?;
    machine.memory.write(second, word, layout.context, fault)?;
    Some(layout)
}

fn pass_arguments(machine: &mut Machine<'_>, kind: HandlerKind, layout: &Layout) -> Option<()> {
    let arguments = match kind {
        HandlerKind::Vectored => vec![layout.pointers],
        _ => vec![layout.record, layout.frame, layout.context, 0],
    };
    if machine.mode == Bitness::Bits64 {
        let registers = [Register::RCX, Register::RDX, Register::R8, Register::R9];
        for (register, value) in registers.into_iter().zip(&arguments) {
            machine.set(register, *value)?;
        }
        return Some(());
    }
    let back = machine.pop()?;
    for value in arguments.iter().rev() {
        machine.push(*value)?;
    }
    machine.push(back)
}

pub(crate) fn handler_resume(
    image: &Image,
    handler: u64,
    kind: HandlerKind,
    fault: u64,
    code: u64,
) -> Option<u64> {
    if kind == HandlerKind::Other {
        return None;
    }
    let mut machine = Machine::new(image, image.bitness, handler, OUTSIDE)?;
    let layout = build(&mut machine, fault, code)?;
    pass_arguments(&mut machine, kind, &layout)?;
    for _ in 0..HANDLER_BUDGET {
        if machine.ip == OUTSIDE {
            return resumed(&machine, kind, &layout, fault);
        }
        let (instruction, _) = decode_at(&machine, machine.ip)?;
        let next = instruction.next_ip() & mask(machine.width());
        machine.ip = match execute(&mut machine, &instruction)? {
            Flow::Next => next,
            Flow::Jump(target) => target,
            Flow::Call(_) => return None,
        };
    }
    None
}

fn resumed(machine: &Machine<'_>, kind: HandlerKind, layout: &Layout, fault: u64) -> Option<u64> {
    let answer = machine.registers[0] & mask(32);
    let continues = match kind {
        HandlerKind::Vectored => answer == mask(32),
        _ => answer == 0,
    };
    let resume = machine
        .memory
        .read(layout.context + context_ip(machine.mode), machine.word())?;
    (continues && resume != fault).then_some(resume)
}

const DECODER_BUDGET: u64 = 20_000;
const LONGEST_TEXT: u64 = 256;
const SHORTEST_TEXT: usize = 4;

fn text_at(machine: &Machine<'_>, address: u64) -> Option<String> {
    let mut text = String::new();
    for offset in 0..LONGEST_TEXT {
        let byte = machine.memory.byte(address + offset)?;
        if byte == 0 {
            break;
        }
        if !(0x20..0x7f).contains(&byte) {
            return None;
        }
        text.push(char::from(byte));
    }
    (text.len() >= SHORTEST_TEXT).then_some(text)
}

fn changed_text(machine: &Machine<'_>, address: u64) -> Option<String> {
    let text = text_at(machine, address)?;
    let before = machine.memory.image().bytes_at(address, text.len());
    (before != Some(text.as_bytes())).then_some(text)
}

const HASH_BUDGET: u64 = 2000;
const API_NAMES: &str = include_str!("api_names.txt");

pub(crate) fn api_names() -> impl Iterator<Item = &'static str> {
    API_NAMES.lines()
}

fn pass(machine: &mut Machine<'_>, arguments: &[u64], windows: bool) -> Option<()> {
    let registers = if windows {
        [Register::RCX, Register::RDX, Register::R8, Register::R9]
    } else {
        [Register::RDI, Register::RSI, Register::RDX, Register::RCX]
    };
    if machine.mode == Bitness::Bits64 {
        for (register, value) in registers.into_iter().zip(arguments) {
            machine.set(register, *value)?;
        }
        return Some(());
    }
    let back = machine.pop()?;
    for value in arguments.iter().rev() {
        machine.push(*value)?;
    }
    machine.push(back)
}

fn run_to_return(machine: &mut Machine<'_>, budget: u64) -> Option<()> {
    for _ in 0..budget {
        if machine.ip == OUTSIDE {
            return Some(());
        }
        let (instruction, _) = decode_at(machine, machine.ip)?;
        let next = instruction.next_ip() & mask(machine.width());
        machine.ip = match execute(machine, &instruction)? {
            Flow::Next => next,
            Flow::Jump(target) => target,
            Flow::Call(_) => return None,
        };
    }
    None
}

pub(crate) fn decoded_string(
    image: &Image,
    callee: u64,
    arguments: &[u64],
    windows: bool,
) -> Option<String> {
    let mut machine = Machine::new(image, image.bitness, callee, OUTSIDE)?;
    pass(&mut machine, arguments, windows)?;
    run_to_return(&mut machine, DECODER_BUDGET)?;
    let returned = machine.registers[0];
    arguments
        .iter()
        .chain([returned].iter())
        .find_map(|&pointer| changed_text(&machine, pointer))
}

pub(crate) fn hash_of(image: &Image, callee: u64, name: &str, windows: bool) -> Option<u64> {
    let mut machine = Machine::new(image, image.bitness, callee, OUTSIDE)?;
    let buffer = machine.memory.allocate(0x1000)?;
    for (offset, byte) in (0u64..).zip(name.bytes().chain([0])) {
        machine
            .memory
            .write(buffer + offset, 1, u64::from(byte), 0)?;
    }
    let len = u64::try_from(name.len()).ok()?;
    pass(&mut machine, &[buffer, len], windows)?;
    run_to_return(&mut machine, HASH_BUDGET)?;
    Some(machine.registers[0] & mask(32))
}
