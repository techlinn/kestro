use iced_x86::Register;

use crate::analysis::emulator::Halt;
use crate::analysis::emulator::calls::text;
use crate::analysis::emulator::exceptions::{
    BREAKPOINT, DIVIDE_BY_ZERO, ILLEGAL_INSTRUCTION, INTEGER_OVERFLOW, SINGLE_STEP,
};
use crate::analysis::emulator::files::{is_own_path, open_own, read_into, seek, signed, size};
use crate::analysis::emulator::machine::{Convention, Machine, OUTSIDE, mask};
use crate::analysis::emulator::process::ids;
use crate::analysis::linux_system_call;
use crate::loader::Bitness;

const PAGE: u64 = 0x1000;
pub(super) const STACK_SPAN: u64 = 0x80_0000;
const THREAD_GAP: u64 = 0x1_0000;
const LARGEST_TEMPLATE: u64 = 0x10_0000;
const PROGRAM_PATH: &str = "/usr/bin/program";
const ENVIRONMENT: [&str; 3] = [
    "PATH=/usr/local/bin:/usr/bin:/bin",
    "HOME=/root",
    "LANG=C.UTF-8",
];
const USER_ID: u64 = 1000;
const PROCESSORS: u64 = 0xf;
const STACK_GUARD: u64 = 0x5f3a_9c2e_71d4_b800;
const POINTER_GUARD: u64 = 0x2b8e_4f61_a937_0c5d;
// descriptors 0 to 2 are the standard streams
const FIRST_FILE: u64 = 3;
const LARGEST_FILE: usize = 0x800_0000;
const LARGEST_RANDOM: u64 = 0x1_0000;
const NOT_PERMITTED: u64 = 1;
const NO_ENTRY: u64 = 2;
const BAD_FILE: u64 = 9;
const INVALID: u64 = 22;
const NO_TERMINAL: u64 = 25;
const NOT_IMPLEMENTED: u64 = 38;
const REGULAR_FILE: u64 = 0x81ed;
const CHARACTER_DEVICE: u64 = 0x2190;

struct Headers {
    table: u64,
    stride: u64,
    count: u64,
}

#[derive(Clone, Copy, PartialEq)]
enum Call {
    Read,
    Write,
    Close,
    Status(u64),
    Map,
    PagedMap,
    Done,
    Break,
    Control,
    Exit,
    ArchControl,
    ThreadArea,
    Thread,
    Process,
    User,
    Missing,
    Limits,
    Random,
    Name,
    Link(u64),
    Clock,
    MemoryFile,
    Affinity,
    Action,
    Poll,
    Open(u64),
    Truncate,
    Seek,
    PositionalRead,
    WideStatus,
}

fn wide_call(number: u64) -> Option<Call> {
    Some(match number {
        0 => Call::Read,
        1 => Call::Write,
        3 => Call::Close,
        5 => Call::Status(1),
        2 => Call::Open(0),
        77 => Call::Truncate,
        257 => Call::Open(1),
        8 => Call::Seek,
        17 => Call::PositionalRead,
        262 => Call::Status(2),
        9 => Call::Map,
        13 => Call::Action,
        10 | 11 | 14 | 26 | 131 | 202 | 273 => Call::Done,
        12 => Call::Break,
        16 => Call::Control,
        39 => Call::Process,
        60 | 231 => Call::Exit,
        63 => Call::Name,
        89 => Call::Link(0),
        267 => Call::Link(1),
        102 | 104 | 107 | 108 => Call::User,
        158 => Call::ArchControl,
        186 | 218 => Call::Thread,
        228 => Call::Clock,
        302 => Call::Limits,
        204 => Call::Affinity,
        7 | 271 => Call::Poll,
        318 => Call::Random,
        319 => Call::MemoryFile,
        334 => Call::Missing,
        _ => return None,
    })
}

fn narrow_call(number: u64) -> Option<Call> {
    Some(match number {
        1 | 252 => Call::Exit,
        3 => Call::Read,
        4 => Call::Write,
        6 => Call::Close,
        5 => Call::Open(0),
        93 | 194 => Call::Truncate,
        295 => Call::Open(1),
        19 => Call::Seek,
        180 => Call::PositionalRead,
        197 => Call::WideStatus,
        20 => Call::Process,
        45 => Call::Break,
        54 => Call::Control,
        85 => Call::Link(0),
        305 => Call::Link(1),
        174 => Call::Action,
        91 | 125 | 144 | 175 | 186 | 240 | 311 => Call::Done,
        122 => Call::Name,
        192 => Call::PagedMap,
        199..=202 => Call::User,
        224 | 258 => Call::Thread,
        243 => Call::ThreadArea,
        265 => Call::Clock,
        242 => Call::Affinity,
        168 | 309 => Call::Poll,
        340 => Call::Limits,
        355 => Call::Random,
        356 => Call::MemoryFile,
        386 => Call::Missing,
        _ => return None,
    })
}

fn argument(machine: &Machine<'_>, index: usize) -> Option<u64> {
    if machine.convention == Convention::Library {
        return crate::analysis::emulator::calls::argument(machine, u64::try_from(index).ok()?);
    }
    let registers = match machine.mode {
        Bitness::Bits64 => [
            Register::RDI,
            Register::RSI,
            Register::RDX,
            Register::R10,
            Register::R8,
            Register::R9,
        ],
        Bitness::Bits32 => [
            Register::EBX,
            Register::ECX,
            Register::EDX,
            Register::ESI,
            Register::EDI,
            Register::EBP,
        ],
    };
    machine.get(*registers.get(index)?)
}

fn failure(machine: &Machine<'_>, code: u64) -> u64 {
    0u64.wrapping_sub(code) & mask(machine.width())
}

pub(super) fn system_call(machine: &mut Machine<'_>) -> Option<()> {
    let number = machine.registers[0];
    let wide = machine.mode == Bitness::Bits64;
    let call = if machine.windows {
        None
    } else if wide {
        wide_call(number)
    } else {
        narrow_call(number)
    };
    let Some(call) = call else {
        machine.halt = Some(Halt::Unmodelled(format!("system call {number}")));
        return None;
    };
    if call == Call::Exit {
        let name = linux_system_call(number, wide).unwrap_or("exit");
        machine.halt = Some(Halt::Exited(format!("system call {name}")));
        return None;
    }
    let Some(result) = perform(machine, call) else {
        machine.halt = Some(Halt::Unmodelled(format!("system call {number}")));
        return None;
    };
    machine.registers[0] = result;
    Some(())
}

fn library_call(name: &str, wide: bool) -> Option<Call> {
    Some(match name {
        "open" | "open64" | "__open_2" | "__open64_2" => Call::Open(0),
        "openat" | "openat64" => Call::Open(1),
        "read" => Call::Read,
        "pread" | "pread64" => Call::PositionalRead,
        "lseek" => Call::Seek,
        "lseek64" if wide => Call::Seek,
        "fstat" | "fstat64" if wide => Call::Status(1),
        "fstat" | "fstat64" => Call::WideStatus,
        "mmap" | "mmap64" if wide => Call::Map,
        "close" => Call::Close,
        "write" => Call::Write,
        _ => return None,
    })
}

pub(super) fn library(machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    let call = library_call(name, machine.mode == Bitness::Bits64)?;
    machine.convention = Convention::Library;
    let result = perform(machine, call);
    machine.convention = Convention::System;
    let value = result?;
    let errno = 0u64.wrapping_sub(value) & mask(machine.width());
    Some(if (1..4096).contains(&errno) {
        mask(machine.width())
    } else {
        value
    })
}

fn perform(machine: &mut Machine<'_>, call: Call) -> Option<u64> {
    let (process, thread) = ids();
    match call {
        Call::Read if argument(machine, 0)? == 0 => Some(0),
        Call::Read => read_file(machine, None),
        Call::PositionalRead => {
            let offset = argument(machine, 3)?;
            read_file(machine, Some(offset))
        }
        Call::Open(at) => open_file(machine, at),
        Call::Seek => seek_file(machine),
        Call::Truncate => {
            let Some(index) = file_index(machine, 0) else {
                return Some(failure(machine, BAD_FILE));
            };
            let length = usize::try_from(argument(machine, 1)?).ok()?;
            if length > LARGEST_FILE {
                return Some(failure(machine, INVALID));
            }
            machine.files.get_mut(index)?.resize(length, 0);
            Some(0)
        }
        Call::WideStatus => narrow_status(machine),
        Call::Write => write(machine),
        Call::Close => {
            let known = argument(machine, 0)? < FIRST_FILE || file_index(machine, 0).is_some();
            Some(if known { 0 } else { failure(machine, BAD_FILE) })
        }
        Call::Status(at) => status(machine, at),
        Call::Map | Call::PagedMap => map(machine, call == Call::PagedMap),
        Call::Done | Call::Poll => Some(0),
        Call::Break => program_break(machine),
        Call::Control => Some(failure(machine, NO_TERMINAL)),
        Call::Missing => Some(failure(machine, NOT_IMPLEMENTED)),
        Call::Process => Some(process),
        Call::Thread => Some(thread),
        Call::User => Some(USER_ID),
        Call::ArchControl => arch_control(machine),
        Call::ThreadArea => thread_area(machine),
        Call::Limits => limits(machine),
        Call::Random => random(machine),
        Call::Name => name(machine),
        Call::Link(at) => link(machine, at),
        Call::Clock => clock(machine),
        Call::Affinity => affinity(machine),
        Call::Action => {
            let (signal, action) = (argument(machine, 0)?, argument(machine, 1)?);
            record_action(machine, signal, action)?;
            Some(0)
        }
        Call::MemoryFile => {
            let descriptor = FIRST_FILE.checked_add(u64::try_from(machine.files.len()).ok()?)?;
            machine.files.push(Vec::new());
            machine.offsets.push(0);
            Some(descriptor)
        }
        Call::Exit => None,
    }
}

fn put(machine: &mut Machine<'_>, address: u64, value: u64, len: usize) -> Option<()> {
    let ip = machine.ip;
    machine.memory.write(address, len, value, ip)
}

fn file_index(machine: &Machine<'_>, at: usize) -> Option<usize> {
    let descriptor = argument(machine, at)?;
    let index = usize::try_from(descriptor.checked_sub(FIRST_FILE)?).ok()?;
    (index < machine.files.len()).then_some(index)
}

fn write(machine: &mut Machine<'_>) -> Option<u64> {
    let count = argument(machine, 2)?;
    if argument(machine, 0)? < FIRST_FILE && argument(machine, 0)? > 0 {
        return Some(count);
    }
    let Some(index) = file_index(machine, 0) else {
        return Some(failure(machine, BAD_FILE));
    };
    let buffer = argument(machine, 1)?;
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

fn map(machine: &mut Machine<'_>, paged: bool) -> Option<u64> {
    let (wanted, size, flags) = (
        argument(machine, 0)?,
        argument(machine, 1)?,
        argument(machine, 3)?,
    );
    let unit = if paged { PAGE } else { 1 };
    let offset = usize::try_from(argument(machine, 5)?.checked_mul(unit)?).ok()?;
    let fixed = flags & 0x10 != 0;
    if fixed && wanted == 0 && machine.memory.image().base != 0 {
        return Some(failure(machine, NOT_PERMITTED));
    }
    let start = if fixed {
        machine.memory.reserve(wanted, size.max(1));
        wanted
    } else {
        machine.memory.allocate(size)?
    };
    let Some(index) = file_index(machine, 4) else {
        return Some(start);
    };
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

fn program_break(machine: &mut Machine<'_>) -> Option<u64> {
    if machine.program_break == 0 {
        machine.program_break = machine.memory.image().mapped_end().next_multiple_of(PAGE);
    }
    let (wanted, current) = (argument(machine, 0)?, machine.program_break);
    if wanted > current {
        machine.memory.reserve(current, wanted - current);
        machine.program_break = wanted;
    }
    Some(machine.program_break)
}

fn status(machine: &mut Machine<'_>, at: u64) -> Option<u64> {
    let buffer = argument(machine, usize::try_from(at).ok()?)?;
    for offset in (0..144).step_by(8) {
        put(machine, buffer + offset, 0, 8)?;
    }
    let (mode, length) = match file_index(machine, 0) {
        Some(index) => (REGULAR_FILE, size(machine, index)?),
        None => (CHARACTER_DEVICE, 0),
    };
    put(machine, buffer + 24, mode, 4)?;
    put(machine, buffer + 48, length, 8)?;
    Some(0)
}

fn narrow_status(machine: &mut Machine<'_>) -> Option<u64> {
    let buffer = argument(machine, 1)?;
    for offset in (0..96).step_by(4) {
        put(machine, buffer + offset, 0, 4)?;
    }
    let (mode, length) = match file_index(machine, 0) {
        Some(index) => (REGULAR_FILE, size(machine, index)?),
        None => (CHARACTER_DEVICE, 0),
    };
    put(machine, buffer + 16, mode, 4)?;
    put(machine, buffer + 44, length, 8)?;
    Some(0)
}

fn open_file(machine: &mut Machine<'_>, at: u64) -> Option<u64> {
    let path = text(
        machine,
        argument(machine, usize::try_from(at).ok()?)?,
        false,
    )?;
    if !is_own_path(&path, true) {
        return None;
    }
    let Some(index) = open_own(machine) else {
        return Some(failure(machine, NO_ENTRY));
    };
    FIRST_FILE.checked_add(u64::try_from(index).ok()?)
}

fn read_file(machine: &mut Machine<'_>, offset: Option<u64>) -> Option<u64> {
    let Some(index) = file_index(machine, 0) else {
        return Some(failure(machine, BAD_FILE));
    };
    let (buffer, count) = (argument(machine, 1)?, argument(machine, 2)?);
    let Some(offset) = offset else {
        return read_into(machine, index, buffer, count);
    };
    let kept = *machine.offsets.get(index)?;
    *machine.offsets.get_mut(index)? = offset;
    let read = read_into(machine, index, buffer, count);
    *machine.offsets.get_mut(index)? = kept;
    read
}

fn seek_file(machine: &mut Machine<'_>) -> Option<u64> {
    let Some(index) = file_index(machine, 0) else {
        return Some(failure(machine, BAD_FILE));
    };
    let bits = machine.width();
    let distance = signed(argument(machine, 1)?, bits);
    match seek(machine, index, distance, argument(machine, 2)?) {
        Some(position) => Some(position & mask(bits)),
        None => Some(failure(machine, INVALID)),
    }
}

fn arch_control(machine: &mut Machine<'_>) -> Option<u64> {
    let (code, address) = (argument(machine, 0)?, argument(machine, 1)?);
    match code {
        0x1002 => machine.thread_block = Some(address),
        0x1003 => put(machine, address, machine.thread_block.unwrap_or(0), 8)?,
        0x1001 | 0x1004 => {}
        _ => return Some(failure(machine, INVALID)),
    }
    Some(0)
}

fn thread_area(machine: &mut Machine<'_>) -> Option<u64> {
    let descriptor = argument(machine, 0)?;
    let entry = machine.memory.read(descriptor, 4)?;
    if entry == mask(32) {
        put(machine, descriptor, 12, 4)?;
    }
    machine.thread_block = Some(machine.memory.read(descriptor + 4, 4)?);
    Some(0)
}

fn limits(machine: &mut Machine<'_>) -> Option<u64> {
    let old = argument(machine, 3)?;
    if old != 0 {
        put(machine, old, STACK_SPAN, 8)?;
        put(machine, old + 8, u64::MAX, 8)?;
    }
    Some(0)
}

fn random(machine: &mut Machine<'_>) -> Option<u64> {
    let (buffer, len) = (argument(machine, 0)?, argument(machine, 1)?);
    let len = len.min(LARGEST_RANDOM);
    let bytes: Vec<u8> = (0..len)
        .map(|index| u8::try_from((index * 0x9d + 0x5a) & 0xff).unwrap_or(0))
        .collect();
    machine.memory.fill(buffer, &bytes, machine.ip)?;
    Some(len)
}

fn name(machine: &mut Machine<'_>) -> Option<u64> {
    let buffer = argument(machine, 0)?;
    let machine_name = if machine.mode == Bitness::Bits64 {
        "x86_64"
    } else {
        "i686"
    };
    let fields = [
        "Linux",
        "localhost",
        "6.1.0",
        "#1 SMP",
        machine_name,
        "(none)",
    ];
    let mut bytes = vec![0u8; 65 * fields.len()];
    for (slot, field) in bytes.chunks_mut(65).zip(fields) {
        slot.get_mut(..field.len())?
            .copy_from_slice(field.as_bytes());
    }
    machine.memory.fill(buffer, &bytes, machine.ip)?;
    Some(0)
}

fn link(machine: &mut Machine<'_>, at: u64) -> Option<u64> {
    let first = usize::try_from(at).ok()?;
    let path = text(machine, argument(machine, first)?, false)?;
    if path != "/proc/self/exe" {
        return Some(failure(machine, NO_ENTRY));
    }
    let (buffer, size) = (argument(machine, first + 1)?, argument(machine, first + 2)?);
    let len = u64::try_from(PROGRAM_PATH.len()).ok()?.min(size);
    let bytes = PROGRAM_PATH.as_bytes().get(..usize::try_from(len).ok()?)?;
    machine.memory.fill(buffer, bytes, machine.ip)?;
    Some(len)
}

fn affinity(machine: &mut Machine<'_>) -> Option<u64> {
    let (size, set) = (argument(machine, 1)?, argument(machine, 2)?);
    if size < 8 {
        return Some(failure(machine, INVALID));
    }
    put(machine, set, PROCESSORS, 8)?;
    Some(8)
}

fn clock(machine: &mut Machine<'_>) -> Option<u64> {
    let time = argument(machine, 1)?;
    let word = machine.word();
    let wide = u64::try_from(word).ok()?;
    let seconds = 0x6700_0000 + machine.cycles / 1_000_000;
    put(machine, time, seconds, word)?;
    put(
        machine,
        time + wide,
        (machine.cycles % 1_000_000) * 1000,
        word,
    )?;
    Some(0)
}

fn headers(machine: &Machine<'_>) -> Option<Headers> {
    let image = machine.memory.image();
    let base = image.base;
    if image.load(base, 4)? != 0x464c_457f {
        return None;
    }
    let (offset, size, count, word) = match machine.mode {
        Bitness::Bits64 => (0x20, 0x36, 0x38, 8),
        Bitness::Bits32 => (0x1c, 0x2a, 0x2c, 4),
    };
    Some(Headers {
        table: base.checked_add(image.load(base + offset, word)?)?,
        stride: image.load(base + size, 2)?,
        count: image.load(base + count, 2)?,
    })
}

fn segment(machine: &Machine<'_>, headers: &Headers, kind: u64) -> Option<[u64; 4]> {
    let image = machine.memory.image();
    let word = machine.word();
    let fields: [u64; 4] = match machine.mode {
        Bitness::Bits64 => [0x10, 0x20, 0x28, 0x30],
        Bitness::Bits32 => [0x08, 0x10, 0x14, 0x1c],
    };
    (0..headers.count.min(64))
        .map(|index| headers.table + index * headers.stride)
        .find(|&entry| image.load(entry, 4) == Some(kind))
        .and_then(|entry| {
            let mut values = [0u64; 4];
            for (value, field) in values.iter_mut().zip(fields) {
                *value = image.load(entry + field, word)?;
            }
            Some(values)
        })
}

pub(super) fn thread_storage(machine: &mut Machine<'_>) -> Option<()> {
    let block = machine.memory.stack_window().0 - THREAD_GAP;
    let template = headers(machine).and_then(|headers| segment(machine, &headers, 7));
    let [address, filled, size, align] = template.unwrap_or([0; 4]);
    let size = size.min(LARGEST_TEMPLATE);
    let start = block - size.next_multiple_of(align.max(1));
    machine
        .memory
        .reserve(start & !(PAGE - 1), block + PAGE - (start & !(PAGE - 1)));
    let bytes = machine
        .memory
        .image()
        .bytes_at(address, usize::try_from(filled.min(size)).ok()?)
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    machine.memory.place(start, &bytes)?;
    let word = machine.word();
    let (self_at, guard_at) = match machine.mode {
        Bitness::Bits64 => (0x10, 0x28),
        Bitness::Bits32 => (0x08, 0x14),
    };
    let guards = mask(machine.width());
    let pointer = u64::try_from(word).ok()?;
    place(machine, block, block, word)?;
    place(machine, block + self_at, block, word)?;
    place(machine, block + guard_at, STACK_GUARD & guards, word)?;
    place(
        machine,
        block + guard_at + pointer,
        POINTER_GUARD & guards,
        word,
    )?;
    machine.thread_block = Some(block);
    Some(())
}

fn place(machine: &mut Machine<'_>, address: u64, value: u64, len: usize) -> Option<()> {
    machine
        .memory
        .place(address, value.to_le_bytes().get(..len)?)
}

fn place_text(machine: &mut Machine<'_>, at: &mut u64, text: &[u8]) -> Option<u64> {
    let start = *at;
    machine.memory.place(start, text)?;
    *at = start.checked_add(u64::try_from(text.len()).ok()?)?;
    Some(start)
}

pub(super) fn start(machine: &mut Machine<'_>, entry: u64) -> Option<()> {
    let top = machine.memory.stack_window().1 - PAGE;
    let mut at = top - 0x400;
    let path = place_text(machine, &mut at, b"/usr/bin/program\0")?;
    let mut environment = Vec::new();
    for variable in ENVIRONMENT {
        environment.push(place_text(
            machine,
            &mut at,
            format!("{variable}\0").as_bytes(),
        )?);
    }
    let platform: &[u8] = if machine.mode == Bitness::Bits64 {
        b"x86_64\0"
    } else {
        b"i686\0"
    };
    let platform = place_text(machine, &mut at, platform)?;
    let random: Vec<u8> = (0u8..16)
        .map(|index| index.wrapping_mul(0x3b) ^ 0xa5)
        .collect();
    let random = place_text(machine, &mut at, &random)?;
    let mut words = vec![1, path, 0];
    words.extend(&environment);
    words.push(0);
    words.extend(auxiliary(machine, entry, [path, platform, random]));
    let word = machine.word();
    let wide = u64::try_from(word).ok()?;
    let length = u64::try_from(words.len()).ok()? * wide;
    let stack = (top - 0x400 - length) & !0xf;
    for (index, value) in (0u64..).zip(words) {
        place(machine, stack + index * wide, value, word)?;
    }
    machine.registers = [0; 16];
    machine.registers[4] = stack;
    machine.flags = 0;
    machine.ip = entry;
    Some(())
}

fn auxiliary(machine: &Machine<'_>, entry: u64, [path, platform, random]: [u64; 3]) -> Vec<u64> {
    let mut pairs = vec![
        (6, PAGE),
        (7, 0),
        (8, 0),
        (9, entry),
        (11, USER_ID),
        (12, USER_ID),
        (13, USER_ID),
        (14, USER_ID),
        (15, platform),
        (16, 0x178b_fbff),
        (17, 100),
        (23, 0),
        (25, random),
        (31, path),
    ];
    if let Some(headers) = headers(machine) {
        let table = segment(machine, &headers, 6).map_or(headers.table, |found| found[0]);
        pairs.extend([(3, table), (4, headers.stride), (5, headers.count)]);
    }
    pairs.push((0, 0));
    pairs
        .into_iter()
        .flat_map(|(key, value)| [key, value])
        .collect()
}

pub(super) fn record_action(machine: &mut Machine<'_>, signal: u64, action: u64) -> Option<()> {
    if action != 0 {
        let handler = machine.memory.read(action, machine.word())?;
        record_handler(machine, signal, handler);
    }
    Some(())
}

pub(super) fn record_handler(machine: &mut Machine<'_>, signal: u64, handler: u64) -> u64 {
    let old = machine
        .signals
        .iter()
        .position(|&(number, _)| number == signal)
        .map_or(0, |index| machine.signals.remove(index).1);
    machine.signals.push((signal, handler));
    old
}

fn signal_of(code: u64) -> (u64, &'static str) {
    match code {
        ILLEGAL_INSTRUCTION => (4, "SIGILL"),
        BREAKPOINT | SINGLE_STEP => (5, "SIGTRAP"),
        DIVIDE_BY_ZERO | INTEGER_OVERFLOW => (8, "SIGFPE"),
        _ => (11, "SIGSEGV"),
    }
}

pub(super) fn deliver(machine: &mut Machine<'_>, code: u64) -> Option<()> {
    let (signal, name) = signal_of(code);
    let handler = machine
        .signals
        .iter()
        .find(|&&(number, _)| number == signal)
        .map_or(0, |&(_, handler)| handler);
    if handler <= 1 {
        machine.halt = Some(Halt::Signal(name));
        return None;
    }
    if machine.mode == Bitness::Bits64 {
        machine.set(Register::RDI, signal)?;
        machine.registers[4] &= !0xf;
    } else {
        machine.registers[4] &= !0xf;
        machine.push(signal)?;
    }
    machine.push(OUTSIDE)?;
    machine.memory.fault.set(None);
    machine.ip = handler;
    Some(())
}
