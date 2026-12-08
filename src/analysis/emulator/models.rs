use crate::analysis::emulator::calls::{Loader, argument, text};
use crate::analysis::emulator::linux::{record_action, record_handler};
use crate::analysis::emulator::machine::{Machine, mask};
use crate::analysis::emulator::process::{ids, process_heap};
use crate::analysis::emulator::queries::query;
use crate::analysis::emulator::windows::{
    BUILD, COMMAND_LINE, IMAGE_PATH, MAJOR, MINOR, PLATFORM, PROCESSORS,
};
use crate::loader::{Bitness, ordinal_name};

const MOST_COPIED: u64 = 0x400_0000;
const NO_MORE_ITEMS: u64 = 259;
pub(super) const FILE_TIME: u64 = 0x01db_0000_0000_0000;
const COUNTER_FREQUENCY: u64 = 10_000_000;
const TICK_STEP: u64 = 16;

pub(super) enum Outcome {
    Value(u64),
    Exit,
    Enter(u64, Vec<u64>),
}

pub(super) fn model(loader: &mut Loader, machine: &mut Machine<'_>, name: &str) -> Option<Outcome> {
    if name == "__libc_start_main" {
        return start_main(machine);
    }
    if let Some(value) = signals(machine, name) {
        return Some(Outcome::Value(value));
    }
    let wide = name.ends_with('W');
    let base = name.trim_end_matches(['A', 'W']);
    let value = modules(loader, machine, base, wide)
        .or_else(|| memory(machine, base))
        .or_else(|| query(loader, machine, base))
        .or_else(|| system(machine, base))
        .or_else(|| copies(machine, base))
        .or_else(|| time(loader, machine, base))
        .or_else(|| process(loader, machine, base, wide));
    if let Some(value) = value.or_else(|| enumeration(base)) {
        return Some(Outcome::Value(value));
    }
    exits(base).then_some(Outcome::Exit)
}

fn signals(machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    let (signal, second) = (argument(machine, 0)?, argument(machine, 1)?);
    match name {
        "signal" | "bsd_signal" | "sysv_signal" | "__sysv_signal" => {
            Some(record_handler(machine, signal, second))
        }
        "sigaction" | "__sigaction" => {
            record_action(machine, signal, second)?;
            Some(0)
        }
        _ => None,
    }
}

fn store(machine: &mut Machine<'_>, address: u64, value: u64, len: usize) -> Option<()> {
    let ip = machine.ip;
    machine.memory.write(address, len, value, ip)
}

fn version_record(machine: &mut Machine<'_>, record: u64) -> Option<()> {
    store(machine, record + 4, MAJOR, 4)?;
    store(machine, record + 8, MINOR, 4)?;
    store(machine, record + 12, BUILD, 4)?;
    store(machine, record + 16, PLATFORM, 4)
}

fn system_info(machine: &mut Machine<'_>, record: u64) -> Option<()> {
    let word = machine.word();
    let wide = u64::try_from(word).ok()?;
    let (kind, processor, highest) = match machine.mode {
        Bitness::Bits64 => (9, 8664, 0x7fff_fffe_ffff),
        Bitness::Bits32 => (0, 586, 0x7ffe_ffff),
    };
    store(machine, record, kind, 4)?;
    store(machine, record + 4, 0x1000, 4)?;
    store(machine, record + 8, 0x1_0000, word)?;
    store(machine, record + 8 + wide, highest, word)?;
    store(machine, record + 8 + 2 * wide, (1 << PROCESSORS) - 1, word)?;
    let rest = record + 8 + 3 * wide;
    store(machine, rest, PROCESSORS, 4)?;
    store(machine, rest + 4, processor, 4)?;
    store(machine, rest + 8, 0x1_0000, 4)?;
    store(machine, rest + 12, 6, 2)?;
    store(machine, rest + 14, 0x9e0a, 2)
}

fn system(machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    let first = argument(machine, 0)?;
    match name {
        "GetVersion" => Some(BUILD << 16 | MINOR << 8 | MAJOR),
        "GetVersionEx" => version_record(machine, first).map(|()| 1),
        "RtlGetVersion" => version_record(machine, first).map(|()| 0),
        "GetSystemInfo" | "GetNativeSystemInfo" => system_info(machine, first).map(|()| 0),
        "IsWow64Process" => store(machine, argument(machine, 1)?, 0, 4).map(|()| 1),
        "RtlGetNtVersionNumbers" => {
            let (minor, build) = (argument(machine, 1)?, argument(machine, 2)?);
            store(machine, first, MAJOR, 4)?;
            store(machine, minor, MINOR, 4)?;
            store(machine, build, BUILD | 0xf000_0000, 4).map(|()| 0)
        }
        _ => None,
    }
}

fn start_main(machine: &Machine<'_>) -> Option<Outcome> {
    let (main, count, vector) = (
        argument(machine, 0)?,
        argument(machine, 1)?,
        argument(machine, 2)?,
    );
    let word = u64::try_from(machine.word()).ok()?;
    let environment = vector.checked_add(count.checked_add(1)?.checked_mul(word)?)?;
    Some(Outcome::Enter(main, vec![count, vector, environment]))
}

fn enumeration(name: &str) -> Option<u64> {
    if name.starts_with("RegEnum") {
        return Some(NO_MORE_ITEMS);
    }
    let walks = name.ends_with("Next") || name.ends_with("First");
    let listing = name.contains("32") || name.starts_with("Find") || name.starts_with("Heap");
    (walks && listing).then_some(0)
}

fn exits(name: &str) -> bool {
    matches!(
        name,
        "ExitProcess"
            | "ExitThread"
            | "RtlExitUserProcess"
            | "RtlExitUserThread"
            | "NtTerminateProcess"
            | "exit"
            | "_exit"
            | "abort"
    )
}

fn modules(loader: &mut Loader, machine: &mut Machine<'_>, name: &str, wide: bool) -> Option<u64> {
    match name {
        "LoadLibrary" | "LoadLibraryEx" | "GetModuleHandle" | "GetModuleHandleEx" => {
            let pointer = argument(machine, 0)?;
            if pointer == 0 {
                return Some(loader.image_base);
            }
            let module = text(machine, pointer, wide)?;
            loader.module_token(machine, &module)
        }
        "GetProcAddress" | "LdrGetProcedureAddress" => procedure_address(loader, machine),
        "GetModuleFileName" => {
            let buffer = argument(machine, 1)?;
            put_text(machine, buffer, IMAGE_PATH, wide)?;
            u64::try_from(IMAGE_PATH.len()).ok()
        }
        _ => None,
    }
}

fn procedure_address(loader: &mut Loader, machine: &mut Machine<'_>) -> Option<u64> {
    let module = loader.module_name(argument(machine, 0)?).to_string();
    let pointer = argument(machine, 1)?;
    let function = if pointer < 0x1_0000 {
        ordinal_name(&module, pointer)
    } else {
        text(machine, pointer, false)?
    };
    Some(loader.procedure_token(&format!("{module}!{function}")))
}

fn memory(machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    let size_at = match name {
        "VirtualAlloc" | "LocalAlloc" | "GlobalAlloc" => 1,
        "VirtualAllocEx" | "HeapAlloc" | "RtlAllocateHeap" => 2,
        "HeapReAlloc" | "RtlReAllocateHeap" => return reallocate(machine, 2, 3),
        "realloc" => return reallocate(machine, 0, 1),
        "malloc" => 0,
        "calloc" => return allocate_items(machine),
        "NtAllocateVirtualMemory" | "ZwAllocateVirtualMemory" => return allocate_in_place(machine),
        "VirtualProtect" | "VirtualProtectEx" => return old_protection(machine, name),
        "GetProcessHeap" | "HeapCreate" | "RtlCreateHeap" => return Some(process_heap()),
        "VirtualFree"
        | "HeapFree"
        | "RtlFreeHeap"
        | "free"
        | "NtProtectVirtualMemory"
        | "NtFreeVirtualMemory" => {
            return Some(u64::from(!name.starts_with("Nt")));
        }
        "LocalFree" | "GlobalFree" => return Some(0),
        _ => return None,
    };
    let size = argument(machine, size_at)?;
    machine.memory.allocate(size.max(1))
}

fn reallocate(machine: &mut Machine<'_>, old_at: u64, size_at: u64) -> Option<u64> {
    let (old, size) = (argument(machine, old_at)?, argument(machine, size_at)?);
    let start = machine.memory.allocate(size.max(1))?;
    if old != 0 {
        copy(machine, start, old, size)?;
    }
    Some(start)
}

fn allocate_items(machine: &mut Machine<'_>) -> Option<u64> {
    let size = argument(machine, 0)?.checked_mul(argument(machine, 1)?)?;
    machine.memory.allocate(size.max(1))
}

fn allocate_in_place(machine: &mut Machine<'_>) -> Option<u64> {
    let word = machine.word();
    let (base_at, size_at) = (argument(machine, 1)?, argument(machine, 3)?);
    let size = machine.memory.read(size_at, word)?;
    let start = machine.memory.allocate(size.max(1))?;
    let ip = machine.ip;
    machine.memory.write(base_at, word, start, ip)?;
    Some(0)
}

fn old_protection(machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    let old = argument(machine, if name.ends_with("Ex") { 4 } else { 3 })?;
    if old != 0 {
        let ip = machine.ip;
        machine.memory.write(old, 4, 0x40, ip)?;
    }
    Some(1)
}

fn copies(machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    let (target, value) = (argument(machine, 0)?, argument(machine, 1)?);
    let (len, source) = match name {
        "memcpy" | "memmove" | "RtlMoveMemory" | "RtlCopyMemory" => {
            (argument(machine, 2)?, Some(value))
        }
        "memset" => (argument(machine, 2)?, None),
        "RtlFillMemory" => return fill(machine, target, value, argument(machine, 2)?),
        "RtlZeroMemory" => return fill(machine, target, value, 0),
        _ => return None,
    };
    match source {
        Some(source) => copy(machine, target, source, len),
        None => fill(machine, target, len, value),
    }
}

fn copy(machine: &mut Machine<'_>, target: u64, source: u64, len: u64) -> Option<u64> {
    if len > MOST_COPIED {
        return None;
    }
    let ip = machine.ip;
    let bytes: Vec<u8> = (0..len)
        .map(|offset| machine.memory.byte(source.wrapping_add(offset)))
        .collect::<Option<_>>()?;
    for (offset, byte) in (0u64..).zip(bytes) {
        machine
            .memory
            .write(target.wrapping_add(offset), 1, u64::from(byte), ip)?;
    }
    Some(target)
}

fn fill(machine: &mut Machine<'_>, target: u64, len: u64, value: u64) -> Option<u64> {
    if len > MOST_COPIED {
        return None;
    }
    let ip = machine.ip;
    for offset in 0..len {
        machine
            .memory
            .write(target.wrapping_add(offset), 1, value & 0xff, ip)?;
    }
    Some(target)
}

fn time(loader: &mut Loader, machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    loader.ticks += TICK_STEP;
    let ip = machine.ip;
    match name {
        "GetSystemTimeAsFileTime" | "GetSystemTimePreciseAsFileTime" => {
            let at = argument(machine, 0)?;
            machine.memory.write(at, 8, FILE_TIME + loader.ticks, ip)?;
            Some(0)
        }
        "QueryPerformanceCounter" | "QueryPerformanceFrequency" => {
            let at = argument(machine, 0)?;
            let value = if name.ends_with("Frequency") {
                COUNTER_FREQUENCY
            } else {
                loader.ticks * 1000
            };
            machine.memory.write(at, 8, value, ip)?;
            Some(1)
        }
        "GetTickCount" | "GetTickCount64" | "timeGetTime" => Some(loader.ticks),
        "Sleep"
        | "SleepEx"
        | "NtDelayExecution"
        | "WaitForSingleObject"
        | "WaitForSingleObjectEx"
        | "WaitForMultipleObjects" => Some(0),
        _ => None,
    }
}

fn process(loader: &mut Loader, machine: &mut Machine<'_>, name: &str, wide: bool) -> Option<u64> {
    let (process_id, thread_id) = ids();
    let all = mask(machine.width());
    match name {
        "GetCurrentProcess" => Some(all),
        "GetCurrentThread" => Some(all - 1),
        "GetCurrentProcessId" => Some(process_id),
        "GetCurrentThreadId" => Some(thread_id),
        "IsDebuggerPresent" | "GetLastError" | "SetLastError" | "SetUnhandledExceptionFilter" => {
            Some(0)
        }
        "CheckRemoteDebuggerPresent" => {
            let ip = machine.ip;
            machine.memory.write(argument(machine, 1)?, 4, 0, ip)?;
            Some(1)
        }
        "EncodePointer" | "DecodePointer" => argument(machine, 0),
        "InterlockedIncrement"
        | "InterlockedDecrement"
        | "InterlockedExchange"
        | "InterlockedExchangeAdd"
        | "InterlockedCompareExchange" => interlocked(machine, name),
        "CreateThread" => {
            let start = (argument(machine, 2)?, argument(machine, 3)?);
            loader.threads.push(start);
            Some(0x200 + u64::try_from(loader.threads.len()).ok()? * 4)
        }
        "GetStartupInfo" => {
            let at = argument(machine, 0)?;
            let size = if machine.width() == 64 { 104 } else { 68 };
            fill(machine, at, size, 0)?;
            let ip = machine.ip;
            machine.memory.write(at, 4, size, ip)?;
            Some(0)
        }
        "GetCommandLine" => {
            let at = machine.memory.allocate(0x100)?;
            put_text(machine, at, COMMAND_LINE, wide)?;
            Some(at)
        }
        _ => slots(loader, machine, name).or_else(|| strings(machine, name, wide)),
    }
}

fn interlocked(machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    let at = argument(machine, 0)?;
    let old = machine.memory.read(at, 4)?;
    let value = argument(machine, 1).unwrap_or(0);
    let new = match name {
        "InterlockedIncrement" => old.wrapping_add(1) & mask(32),
        "InterlockedDecrement" => old.wrapping_sub(1) & mask(32),
        "InterlockedExchange" => value,
        "InterlockedExchangeAdd" => old.wrapping_add(value) & mask(32),
        _ if old == argument(machine, 2)? => value,
        _ => old,
    };
    let ip = machine.ip;
    machine.memory.write(at, 4, new, ip)?;
    Some(if name.ends_with("crement") { new } else { old })
}

fn slots(loader: &mut Loader, machine: &Machine<'_>, name: &str) -> Option<u64> {
    let kind = name.get(..3)?;
    if kind != "Fls" && kind != "Tls" {
        return None;
    }
    match name.get(3..)? {
        "Alloc" => {
            let next = u64::try_from(loader.slots.len()).ok()? + 1;
            loader.slots.insert(next, 0);
            Some(next)
        }
        "SetValue" => {
            loader
                .slots
                .insert(argument(machine, 0)?, argument(machine, 1)?);
            Some(1)
        }
        "GetValue" => Some(*loader.slots.get(&argument(machine, 0)?).unwrap_or(&0)),
        "Free" => Some(1),
        _ => None,
    }
}

fn strings(machine: &Machine<'_>, name: &str, wide: bool) -> Option<u64> {
    let wide = wide || name == "wcslen";
    match name {
        "lstrlen" | "strlen" | "wcslen" => {
            let found = text(machine, argument(machine, 0)?, wide)?;
            u64::try_from(found.chars().count()).ok()
        }
        _ => None,
    }
}

fn put_text(machine: &mut Machine<'_>, at: u64, value: &str, wide: bool) -> Option<()> {
    let ip = machine.ip;
    let units: Vec<u16> = value.encode_utf16().chain([0]).collect();
    let width = if wide { 2 } else { 1 };
    for (index, unit) in (0u64..).zip(units) {
        machine.memory.write(
            at + index * width,
            usize::try_from(width).ok()?,
            u64::from(unit),
            ip,
        )?;
    }
    Some(())
}
