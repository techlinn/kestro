use std::fs::File;
use std::io::Read;

use crate::analysis::emulator::calls::{argument, text};
use crate::analysis::emulator::machine::{Machine, mask};
use crate::analysis::emulator::windows::IMAGE_PATH;
use crate::loader::Bitness;

const LARGEST_OWN_FILE: u64 = 0x1000_0000;
const FILE_HANDLES: u64 = 0x1000;
const MAPPING_HANDLES: u64 = 0x1800;
const HANDLE_STEP: u64 = 4;
pub(super) const LINUX_PATH: &str = "/usr/bin/program";

pub(super) fn is_own_path(path: &str, linux: bool) -> bool {
    if linux {
        return path == "/proc/self/exe" || path == LINUX_PATH;
    }
    let lower = path.to_ascii_lowercase();
    lower == IMAGE_PATH.to_ascii_lowercase()
        || lower == "program.exe"
        || lower.ends_with("\\program.exe")
}

pub(super) fn open_own(machine: &mut Machine<'_>) -> Option<usize> {
    let path = machine.source.clone()?;
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(LARGEST_OWN_FILE)
        .read_to_end(&mut bytes)
        .ok()?;
    machine.files.push(bytes);
    machine.offsets.push(0);
    machine.files.len().checked_sub(1)
}

pub(super) fn read_into(
    machine: &mut Machine<'_>,
    index: usize,
    buffer: u64,
    count: u64,
) -> Option<u64> {
    let offset = usize::try_from(*machine.offsets.get(index)?).ok()?;
    let wanted = usize::try_from(count).ok()?;
    let bytes: Vec<u8> = machine
        .files
        .get(index)?
        .iter()
        .skip(offset)
        .take(wanted)
        .copied()
        .collect();
    let read = u64::try_from(bytes.len()).ok()?;
    machine.memory.fill(buffer, &bytes, machine.ip)?;
    *machine.offsets.get_mut(index)? += read;
    Some(read)
}

pub(super) fn size(machine: &Machine<'_>, index: usize) -> Option<u64> {
    u64::try_from(machine.files.get(index)?.len()).ok()
}

pub(super) fn seek(
    machine: &mut Machine<'_>,
    index: usize,
    distance: i64,
    origin: u64,
) -> Option<u64> {
    let base = match origin {
        0 => 0,
        1 => *machine.offsets.get(index)?,
        _ => size(machine, index)?,
    };
    let target = base.checked_add_signed(distance)?;
    *machine.offsets.get_mut(index)? = target;
    Some(target)
}

pub(super) fn signed(value: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    i64::from_ne_bytes((value << shift).to_ne_bytes()) >> shift
}

fn handle_index(handle: u64, first: u64) -> Option<usize> {
    let offset = handle.checked_sub(first)?;
    if offset >= MAPPING_HANDLES - FILE_HANDLES || !offset.is_multiple_of(HANDLE_STEP) {
        return None;
    }
    usize::try_from(offset / HANDLE_STEP).ok()
}

fn handle_of(index: usize, first: u64) -> Option<u64> {
    first.checked_add(u64::try_from(index).ok()?.checked_mul(HANDLE_STEP)?)
}

fn store(machine: &mut Machine<'_>, address: u64, value: u64, len: usize) -> Option<()> {
    if address == 0 {
        return Some(());
    }
    let ip = machine.ip;
    machine.memory.write(address, len, value, ip)
}

fn open_handle(machine: &mut Machine<'_>, wide: bool) -> Option<u64> {
    let path = text(machine, argument(machine, 0)?, wide)?;
    if !is_own_path(&path, false) {
        return None;
    }
    match open_own(machine) {
        Some(index) => handle_of(index, FILE_HANDLES),
        None => Some(mask(machine.width())),
    }
}

fn read_handle(machine: &mut Machine<'_>, index: usize) -> Option<u64> {
    let (buffer, count, done) = (
        argument(machine, 1)?,
        argument(machine, 2)?,
        argument(machine, 3)?,
    );
    let read = read_into(machine, index, buffer, count & mask(32))?;
    store(machine, done, read, 4)?;
    Some(1)
}

fn move_pointer(machine: &mut Machine<'_>, index: usize, extended: bool) -> Option<u64> {
    let wide = machine.mode == Bitness::Bits64;
    if extended {
        let (distance, next, method) = if wide {
            (argument(machine, 1)?, 2, argument(machine, 3)?)
        } else {
            (
                argument(machine, 1)? & mask(32) | argument(machine, 2)? << 32,
                3,
                argument(machine, 4)?,
            )
        };
        let position = seek(machine, index, signed(distance, 64), method)?;
        store(machine, argument(machine, next)?, position, 8)?;
        return Some(1);
    }
    let (low, high_at, method) = (
        argument(machine, 1)?,
        argument(machine, 2)?,
        argument(machine, 3)?,
    );
    let distance = if high_at == 0 {
        signed(low, 32)
    } else {
        signed(low & mask(32) | machine.memory.read(high_at, 4)? << 32, 64)
    };
    let position = seek(machine, index, distance, method)?;
    store(machine, high_at, position >> 32, 4)?;
    Some(position & mask(32))
}

fn map_view(machine: &mut Machine<'_>, index: usize) -> Option<u64> {
    let offset = argument(machine, 2)? << 32 | argument(machine, 3)? & mask(32);
    let length = size(machine, index)?;
    let wanted = match argument(machine, 4)? {
        0 => length.saturating_sub(offset),
        count => count,
    };
    let start = machine.memory.allocate(wanted.max(1))?;
    let bytes: Vec<u8> = machine
        .files
        .get(index)?
        .iter()
        .skip(usize::try_from(offset).ok()?)
        .take(usize::try_from(wanted).ok()?)
        .copied()
        .collect();
    machine.memory.fill(start, &bytes, machine.ip)?;
    Some(start)
}

pub(super) fn own_file_calls(machine: &mut Machine<'_>, name: &str, wide: bool) -> Option<u64> {
    if matches!(name, "CreateFile") {
        return open_handle(machine, wide);
    }
    let handle = argument(machine, 0)?;
    if let Some(index) = handle_index(handle, MAPPING_HANDLES) {
        return (name == "MapViewOfFile" || name == "MapViewOfFileEx")
            .then(|| map_view(machine, index))?;
    }
    let index = handle_index(handle, FILE_HANDLES)?;
    match name {
        "ReadFile" => read_handle(machine, index),
        "SetFilePointer" => move_pointer(machine, index, false),
        "SetFilePointerEx" => move_pointer(machine, index, true),
        "GetFileSize" => {
            let length = size(machine, index)?;
            store(machine, argument(machine, 1)?, length >> 32, 4)?;
            Some(length & mask(32))
        }
        "GetFileSizeEx" => {
            let length = size(machine, index)?;
            store(machine, argument(machine, 1)?, length, 8).map(|()| 1)
        }
        "CreateFileMapping" => handle_of(index, MAPPING_HANDLES),
        "CloseHandle" => Some(1),
        _ => None,
    }
}
