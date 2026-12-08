use crate::analysis::emulator::machine::{Machine, mask};
use crate::loader::Bitness;

pub(super) const HANDLER_RETURN: u64 = 0xdead_1000;
pub(super) const DIVIDE_BY_ZERO: u64 = 0xc000_0094;
pub(super) const INTEGER_OVERFLOW: u64 = 0xc000_0095;
pub(super) const BREAKPOINT: u64 = 0x8000_0003;
pub(super) const SINGLE_STEP: u64 = 0x8000_0004;
pub(super) const ILLEGAL_INSTRUCTION: u64 = 0xc000_001d;
pub(super) const ACCESS_VIOLATION: u64 = 0xc000_0005;

const LAST_RECORD: u64 = 0xffff_ffff;
const CONTEXT_FLAGS: u64 = 0x0001_0007;
const CONTEXT_EIP: u64 = 0xb8;
const CONTEXT_ESP: u64 = 0xc4;
const CONTEXT_FLAGS_REGISTER: u64 = 0xc0;
const RECORD_ADDRESS: u64 = 0x0c;
const STRUCTURES: u64 = 0x1000;
const CONTEXT_OFFSET: u64 = 0x100;
const KEPT_FLAGS: u64 = 0x08d5;

// x86 CONTEXT offsets of edi, esi, ebx, edx, ecx, eax and ebp
const REGISTER_SLOTS: [(usize, u64); 7] = [
    (7, 0x9c),
    (6, 0xa0),
    (3, 0xa4),
    (2, 0xa8),
    (1, 0xac),
    (0, 0xb0),
    (5, 0xb4),
];

fn write(machine: &mut Machine<'_>, address: u64, value: u64) -> Option<()> {
    let ip = machine.ip;
    machine.memory.write(address, 4, value & mask(32), ip)
}

pub(super) fn raise(machine: &mut Machine<'_>, code: u64, at: u64) -> Option<()> {
    if machine.mode != Bitness::Bits32 || machine.system_v {
        return None;
    }
    let record = machine.memory.read(machine.thread_block?, 4)?;
    if record == LAST_RECORD || record == 0 {
        return None;
    }
    let handler = machine.memory.read(record + 4, 4)?;
    let exception = machine.memory.allocate(STRUCTURES)?;
    let context = exception + CONTEXT_OFFSET;
    write(machine, exception, code)?;
    write(machine, exception + RECORD_ADDRESS, at)?;
    write(machine, context, CONTEXT_FLAGS)?;
    for (index, offset) in REGISTER_SLOTS {
        write(machine, context + offset, machine.registers[index])?;
    }
    write(machine, context + CONTEXT_EIP, at)?;
    write(machine, context + CONTEXT_ESP, machine.registers[4])?;
    write(
        machine,
        context + CONTEXT_FLAGS_REGISTER,
        u64::from(machine.flags),
    )?;
    for argument in [0, context, record, exception, HANDLER_RETURN] {
        machine.push(argument)?;
    }
    machine.dispatching = Some(context);
    machine.ip = handler;
    Some(())
}

pub(super) fn resume(machine: &mut Machine<'_>) -> Option<()> {
    let context = machine.dispatching.take()?;
    if machine.registers[0] & mask(32) != 0 {
        return None;
    }
    for (index, offset) in REGISTER_SLOTS {
        machine.registers[index] = machine.memory.read(context + offset, 4)?;
    }
    machine.registers[4] = machine.memory.read(context + CONTEXT_ESP, 4)?;
    let flags = machine.memory.read(context + CONTEXT_FLAGS_REGISTER, 4)?;
    machine.flags = u16::try_from(flags & KEPT_FLAGS).ok()?;
    machine.ip = machine.memory.read(context + CONTEXT_EIP, 4)?;
    Some(())
}
