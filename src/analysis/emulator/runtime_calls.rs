use crate::analysis::emulator::calls::{Loader, argument};
use crate::analysis::emulator::machine::{Machine, mask};
use crate::analysis::emulator::models::units;
use crate::analysis::emulator::process::ids;

const SYNC_HANDLES: u64 = 0x2000;
const HANDLE_STEP: u64 = 4;
const MOST_NAMED: usize = 64;
const LOCALE_SIZE: u64 = 0x100;
// PF_ features that every CPU running 64-bit Windows 10 has
const BASELINE_FEATURES: [u64; 9] = [2, 3, 6, 8, 9, 10, 12, 14, 23];

pub(super) fn runtime_call(
    loader: &mut Loader,
    machine: &mut Machine<'_>,
    name: &str,
) -> Option<u64> {
    locks(machine, name)
        .or_else(|| handles(machine, name))
        .or_else(|| settings(machine, name))
        .or_else(|| runtime_data(loader, machine, name))
}

fn locks(machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    match name {
        "InitializeCriticalSection"
        | "InitializeCriticalSectionEx"
        | "InitializeCriticalSectionAndSpinCount" => {
            let section = argument(machine, 0)?;
            let word = machine.word();
            let step = u64::try_from(word).ok()?;
            let ip = machine.ip;
            machine
                .memory
                .write(section, word, mask(machine.width()), ip)?;
            machine.memory.write(section + step, 4, mask(32), ip)?;
            machine.memory.write(section + step + 4, 4, 0, ip)?;
            machine.memory.write(section + step + 8, word, 0, ip)?;
            machine.memory.write(section + 2 * step + 8, word, 0, ip)?;
            machine.memory.write(section + 3 * step + 8, word, 0, ip)?;
            Some(1)
        }
        "EnterCriticalSection"
        | "LeaveCriticalSection"
        | "DeleteCriticalSection"
        | "InitializeSRWLock"
        | "AcquireSRWLockExclusive"
        | "AcquireSRWLockShared"
        | "ReleaseSRWLockExclusive"
        | "ReleaseSRWLockShared"
        | "InitializeConditionVariable"
        | "WakeAllConditionVariable"
        | "WakeConditionVariable" => Some(0),
        "TryEnterCriticalSection" | "TryAcquireSRWLockExclusive" | "TryAcquireSRWLockShared" => {
            Some(1)
        }
        _ => None,
    }
}

fn handles(machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    let base = name.trim_end_matches(['A', 'W']);
    let named = match base {
        "CreateMutex" | "OpenMutex" | "OpenEvent" => Some(2),
        "CreateMutexEx" | "CreateEventEx" => Some(1),
        "CreateEvent" | "CreateSemaphore" => Some(3),
        _ => None,
    };
    if let Some(index) = named {
        return sync_handle(machine, name, base.starts_with("Open"), index);
    }
    match base {
        "DuplicateHandle" => {
            let source = argument(machine, 1)?;
            let ip = machine.ip;
            let word = machine.word();
            machine
                .memory
                .write(argument(machine, 3)?, word, source, ip)?;
            Some(1)
        }
        "ReleaseMutex" | "CloseHandle" | "SetEvent" | "ResetEvent" | "FreeLibrary"
        | "ReleaseSemaphore" => Some(1),
        _ => None,
    }
}

fn sync_handle(machine: &mut Machine<'_>, name: &str, opens: bool, index: u64) -> Option<u64> {
    let wide = name.ends_with('W');
    let text = argument(machine, index)?;
    let text = if text == 0 {
        Vec::new()
    } else {
        units(machine, text, wide)?
    };
    let known = !text.is_empty() && machine.runtime.named.contains(&text);
    if opens && !known {
        return Some(0);
    }
    if !known && !text.is_empty() && machine.runtime.named.len() < MOST_NAMED {
        machine.runtime.named.push(text);
    }
    machine.runtime.handles += 1;
    Some(SYNC_HANDLES + machine.runtime.handles * HANDLE_STEP)
}

fn settings(machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    let (_, thread) = ids();
    Some(match name {
        "_set_fmode"
        | "_set_invalid_parameter_handler"
        | "atexit"
        | "setvbuf"
        | "fflush"
        | "_setmode"
        | "GetErrorMode"
        | "SetErrorMode"
        | "GetThreadPriority" => 0,
        "ptrace" => {
            let request = argument(machine, 0)? & mask(32) == 0;
            let again = request && machine.runtime.trace_requests > 0;
            machine.runtime.trace_requests += u32::from(request);
            if again { mask(machine.width()) } else { 0 }
        }
        "SetConsoleTextAttribute"
        | "SetConsoleTitleA"
        | "SetConsoleTitleW"
        | "SetConsoleOutputCP"
        | "SetConsoleCP"
        | "SetConsoleMode"
        | "FlushConsoleInputBuffer" => 1,
        "gettid" => thread,
        "IsProcessorFeaturePresent" => {
            u64::from(BASELINE_FEATURES.contains(&(argument(machine, 0)? & mask(32))))
        }
        _ => return None,
    })
}

fn runtime_data(loader: &mut Loader, machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    match name {
        "_errno" | "__errno_location" | "__error" | "__doserrno" => {
            if machine.runtime.errno == 0 {
                machine.runtime.errno = machine.memory.allocate(16)?;
            }
            Some(machine.runtime.errno)
        }
        "localeconv" => locale(machine),
        "RtlPcToFileHeader" => file_header(loader, machine),
        "_aligned_malloc" => {
            let (size, alignment) = (
                argument(machine, 0)?,
                argument(machine, 1)?.max(16).checked_next_power_of_two()?,
            );
            let start = machine.memory.allocate(size.checked_add(alignment)?)?;
            Some(start.checked_add(alignment - 1)? & !(alignment - 1))
        }
        "_aligned_free" | "_lock" | "_unlock" | "getenv" => Some(0),
        "InitializeSListHead" => {
            let ip = machine.ip;
            let size = machine.word() * 2;
            machine
                .memory
                .fill(argument(machine, 0)?, &vec![0; size], ip)?;
            Some(0)
        }
        "_onexit" | "__dllonexit" => argument(machine, 0),
        "__p__commode" | "__p__fmode" => {
            if machine.runtime.modes == 0 {
                machine.runtime.modes = machine.memory.allocate(32)?;
            }
            Some(machine.runtime.modes + 16 * u64::from(name == "__p__fmode"))
        }
        _ => None,
    }
}

fn file_header(loader: &Loader, machine: &mut Machine<'_>) -> Option<u64> {
    let at = argument(machine, 0)?;
    let base = loader
        .module_at(at)
        .map(|(base, _)| base)
        .or_else(|| {
            machine
                .memory
                .image()
                .is_backed(at)
                .then_some(loader.image_base)
        })
        .unwrap_or(0);
    let ip = machine.ip;
    let word = machine.word();
    machine
        .memory
        .write(argument(machine, 1)?, word, base, ip)?;
    Some(base)
}

fn locale(machine: &mut Machine<'_>) -> Option<u64> {
    if machine.runtime.locale != 0 {
        return Some(machine.runtime.locale);
    }
    let block = machine.memory.allocate(LOCALE_SIZE)?;
    let word = machine.word();
    let step = u64::try_from(word).ok()?;
    let ip = machine.ip;
    let text = block + LOCALE_SIZE - 16;
    machine.memory.fill(text, b".\0\0", ip)?;
    machine.memory.write(block, word, text, ip)?;
    for field in 1..10 {
        machine
            .memory
            .write(block + field * step, word, text + 1, ip)?;
    }
    machine.runtime.locale = block;
    Some(block)
}
