use crate::analysis::emulator::calls::{Loader, argument};
use crate::analysis::emulator::machine::{Machine, mask};
use crate::analysis::emulator::memory::stack_window;
use crate::loader::Bitness;

const PAGE: u64 = 0x1000;
const MOST_READ: u64 = 0x400_0000;
const COMMIT: u64 = 0x1000;
const FREE: u64 = 0x1_0000;
const PRIVATE: u64 = 0x2_0000;
const IMAGE: u64 = 0x100_0000;
const NO_ACCESS: u64 = 0x01;
const READ_ONLY: u64 = 0x02;
const READ_WRITE: u64 = 0x04;
const EXECUTE_READ: u64 = 0x20;
const EXECUTE_READ_WRITE: u64 = 0x40;
const EXECUTE_WRITE_COPY: u64 = 0x80;
const PARTIAL_COPY: u64 = 0x8000_000d;
const INVALID_INFO_CLASS: u64 = 0xc000_0003;
const INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
const INVALID_PARAMETER: u64 = 0xc000_000d;

struct Area {
    base: u64,
    allocation: u64,
    first: u64,
    size: u64,
    state: u64,
    protect: u64,
    kind: u64,
}

pub(super) fn query(loader: &Loader, machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    let own = argument(machine, 0)? == mask(machine.width());
    match name {
        "VirtualQuery" => describe(loader, machine, (0, 1, 2)),
        "VirtualQueryEx" if own => describe(loader, machine, (1, 2, 3)),
        "NtQueryVirtualMemory" | "ZwQueryVirtualMemory" if own => query_status(loader, machine),
        "ReadProcessMemory" if own => read_own(machine).map(u64::from),
        "NtReadVirtualMemory" | "ZwReadVirtualMemory" if own => {
            Some(if read_own(machine)? { 0 } else { PARTIAL_COPY })
        }
        "IsBadReadPtr" => {
            let (start, len) = (argument(machine, 0)?, argument(machine, 1)?);
            Some(u64::from(!readable_span(machine, start, len)))
        }
        _ => None,
    }
}

fn record_size(mode: Bitness) -> u64 {
    match mode {
        Bitness::Bits32 => 28,
        Bitness::Bits64 => 48,
    }
}

fn highest(mode: Bitness) -> u64 {
    match mode {
        Bitness::Bits32 => mask(32),
        Bitness::Bits64 => 0x7fff_ffff_ffff,
    }
}

fn describe(loader: &Loader, machine: &mut Machine<'_>, at: (u64, u64, u64)) -> Option<u64> {
    let address = argument(machine, at.0)?;
    let (buffer, length) = (argument(machine, at.1)?, argument(machine, at.2)?);
    let size = record_size(machine.mode);
    if address > highest(machine.mode) || length < size {
        return Some(0);
    }
    let area = area(loader, machine, address & !(PAGE - 1));
    write_area(machine, buffer, &area)?;
    Some(size)
}

fn query_status(loader: &Loader, machine: &mut Machine<'_>) -> Option<u64> {
    if argument(machine, 2)? != 0 {
        return Some(INVALID_INFO_CLASS);
    }
    let size = record_size(machine.mode);
    if argument(machine, 4)? < size {
        return Some(INFO_LENGTH_MISMATCH);
    }
    if describe(loader, machine, (1, 3, 4))? == 0 {
        return Some(INVALID_PARAMETER);
    }
    let returned = argument(machine, 5)?;
    if returned != 0 {
        let (word, ip) = (machine.word(), machine.ip);
        machine.memory.write(returned, word, size, ip)?;
    }
    Some(0)
}

fn area(loader: &Loader, machine: &Machine<'_>, page: u64) -> Area {
    if let Some(area) = image_area(machine, page) {
        return area;
    }
    if let Some((base, size)) = loader.module_at(page) {
        let end = base.saturating_add(size).next_multiple_of(PAGE);
        return used(page, base, end - page, (EXECUTE_READ, IMAGE));
    }
    let (low, high) = stack_window(machine.mode);
    if (low..high).contains(&page) {
        return used(page, low, high - page, (READ_WRITE, PRIVATE));
    }
    if machine.memory.fresh.contains(&page) {
        let mut end = page + PAGE;
        while machine.memory.fresh.contains(&end) {
            end += PAGE;
        }
        return used(page, page, end - page, (READ_WRITE, PRIVATE));
    }
    free(loader, machine, page)
}

fn used(base: u64, allocation: u64, size: u64, (protect, kind): (u64, u64)) -> Area {
    let first = if kind == IMAGE {
        EXECUTE_WRITE_COPY
    } else {
        protect
    };
    Area {
        base,
        allocation,
        first,
        size,
        state: COMMIT,
        protect,
        kind,
    }
}

fn image_area(machine: &Machine<'_>, page: u64) -> Option<Area> {
    let image = machine.memory.image();
    let region = image.region_at(page);
    if region.is_none() && !image.is_mapped(page) {
        return None;
    }
    let writable = image.is_writable(page);
    let protect = match (region.is_some_and(|region| region.executable), writable) {
        (true, true) => EXECUTE_READ_WRITE,
        (true, false) => EXECUTE_READ,
        (false, true) if region.is_some() => READ_WRITE,
        _ => READ_ONLY,
    };
    let end = region.map_or(page + PAGE, |region| region.end.next_multiple_of(PAGE));
    Some(used(page, image.base, end - page, (protect, IMAGE)))
}

fn free(loader: &Loader, machine: &Machine<'_>, page: u64) -> Area {
    let next = [machine.memory.image().base, stack_window(machine.mode).0]
        .into_iter()
        .chain(loader.module_bases())
        .chain(machine.memory.fresh.iter().copied())
        .filter(|&start| start > page)
        .min()
        .unwrap_or(highest(machine.mode) + 1);
    Area {
        base: page,
        allocation: 0,
        first: 0,
        size: next - page,
        state: FREE,
        protect: NO_ACCESS,
        kind: 0,
    }
}

fn write_area(machine: &mut Machine<'_>, buffer: u64, area: &Area) -> Option<()> {
    let fields: Vec<(u64, usize, u64)> = match machine.mode {
        Bitness::Bits32 => vec![
            (0, 4, area.base),
            (4, 4, area.allocation),
            (8, 4, area.first),
            (12, 4, area.size),
            (16, 4, area.state),
            (20, 4, area.protect),
            (24, 4, area.kind),
        ],
        Bitness::Bits64 => vec![
            (0, 8, area.base),
            (8, 8, area.allocation),
            (16, 4, area.first),
            (20, 4, 0),
            (24, 8, area.size),
            (32, 4, area.state),
            (36, 4, area.protect),
            (40, 8, area.kind),
        ],
    };
    let ip = machine.ip;
    for (offset, len, value) in fields {
        machine
            .memory
            .write(buffer.wrapping_add(offset), len, value, ip)?;
    }
    Some(())
}

fn readable_span(machine: &Machine<'_>, start: u64, len: u64) -> bool {
    if len == 0 {
        return true;
    }
    let Some(last) = start.checked_add(len - 1) else {
        return false;
    };
    len <= MOST_READ
        && (start / PAGE..=last / PAGE).all(|page| machine.memory.readable(page * PAGE))
}

fn read_own(machine: &mut Machine<'_>) -> Option<bool> {
    let (source, target) = (argument(machine, 1)?, argument(machine, 2)?);
    let (len, done_at) = (argument(machine, 3)?, argument(machine, 4)?);
    let whole = readable_span(machine, source, len);
    let ip = machine.ip;
    if whole {
        let bytes: Vec<u8> = (0..len)
            .map(|offset| machine.memory.byte(source.wrapping_add(offset)))
            .collect::<Option<_>>()?;
        machine.memory.fill(target, &bytes, ip)?;
    }
    if done_at != 0 {
        let word = machine.word();
        machine
            .memory
            .write(done_at, word, if whole { len } else { 0 }, ip)?;
    }
    Some(whole)
}
