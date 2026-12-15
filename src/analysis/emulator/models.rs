use crate::analysis::emulator::calls::{
    ARGUMENT_COUNT, ARGUMENTS, Loader, VARIABLES, WIDE_ARGUMENTS, argument, text,
};
use crate::analysis::emulator::files::own_file_calls;
use crate::analysis::emulator::format::print;
use crate::analysis::emulator::linux::library;
use crate::analysis::emulator::linux::{record_action, record_handler};
use crate::analysis::emulator::machine::{Machine, mask};
use crate::analysis::emulator::process::{ids, process_heap};
use crate::analysis::emulator::queries::query;
use crate::analysis::emulator::runtime_calls::runtime_call;
use crate::analysis::emulator::windows::{
    BUILD, IMAGE_PATH, MAJOR, MINOR, PLATFORM, PROCESSORS, command_line,
};
use crate::loader::{Bitness, ordinal_name};

const MOST_COPIED: u64 = 0x400_0000;
const NO_MORE_ITEMS: u64 = 259;
pub(super) const FILE_TIME: u64 = 0x01db_0000_0000_0000;
const FROM_ADDRESS: u64 = 4;
const MOST_INITIALIZERS: u64 = 4096;
const LONGEST_STRING: u64 = 0x8000;
const COUNTER_FREQUENCY: u64 = 10_000_000;
const TICK_STEP: u64 = 16;

pub(super) enum Outcome {
    Value(u64),
    Chain(u64),
    Resume(u64),
    Pair(u64, u64),
    Exit,
    Enter(u64, Vec<u64>),
}

pub(super) fn model(loader: &mut Loader, machine: &mut Machine<'_>, name: &str) -> Option<Outcome> {
    let name = ["__isoc23_", "__isoc99_"]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
        .unwrap_or(name);
    if name == "__libc_start_main" {
        return start_main(machine);
    }
    if let Some(value) = runtime_call(loader, machine, name) {
        return Some(Outcome::Value(value));
    }
    if let Some(outcome) = initializers(loader, machine, name) {
        return Some(outcome);
    }
    if let Some(value) = runtime_startup(loader, machine, name) {
        return Some(Outcome::Value(value));
    }
    if let Some(value) = long_arithmetic(machine, name) {
        return Some(Outcome::Pair(value & 0xffff_ffff, value >> 32));
    }
    if let Some(value) = signals(machine, name) {
        return Some(Outcome::Value(value));
    }
    let wide = name.ends_with('W');
    let trimmed = name.trim_end_matches(['A', 'W']);
    if let Some(value) = own_file_calls(machine, trimmed, wide) {
        return Some(Outcome::Value(value));
    }
    if machine.system_v
        && let Some(value) = library(machine, name)
    {
        return Some(Outcome::Value(value));
    }
    let base = name.trim_end_matches(['A', 'W']);
    let value = modules(loader, machine, base, wide)
        .or_else(|| memory(machine, base))
        .or_else(|| query(loader, machine, base))
        .or_else(|| system(machine, base))
        .or_else(|| print(machine, base, wide))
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

fn next_initializer(loader: &mut Loader) -> Outcome {
    match (loader.initializers.pop(), loader.frame.is_some()) {
        (Some(target), _) => Outcome::Chain(target),
        (None, true) => Outcome::Resume(0),
        (None, false) => Outcome::Value(0),
    }
}

fn initializers(loader: &mut Loader, machine: &Machine<'_>, name: &str) -> Option<Outcome> {
    match name {
        "_initterm" | "_initterm_e" => {
            let (begin, end) = (argument(machine, 0)?, argument(machine, 1)?);
            let word = machine.word();
            let step = u64::try_from(word).ok()?;
            let count = (end.checked_sub(begin)? / step).min(MOST_INITIALIZERS);
            let mut pointers: Vec<u64> = (0..count)
                .filter_map(|index| machine.memory.read(begin + index * step, word))
                .filter(|&pointer| pointer != 0)
                .collect();
            pointers.reverse();
            loader.initializers = pointers;
            loader.checked = name == "_initterm_e";
            Some(next_initializer(loader))
        }
        "initializers" => {
            let result = machine.registers[0] & mask(32);
            if loader.checked && result != 0 {
                loader.initializers.clear();
                return Some(Outcome::Resume(result));
            }
            Some(next_initializer(loader))
        }
        _ => None,
    }
}

fn runtime_startup(loader: &Loader, machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    let block = loader.runtime;
    match name {
        "__p___argc" => Some(block + ARGUMENT_COUNT),
        "__p___argv" => Some(block + ARGUMENTS),
        "__p___wargv" => Some(block + WIDE_ARGUMENTS),
        "__p__environ" | "__p___initenv" | "__p__wenviron" | "__p___winitenv" => {
            Some(block + VARIABLES)
        }
        "_get_initial_narrow_environment" | "_get_initial_wide_environment" => Some(block + 0xc0),
        "__getmainargs" | "__wgetmainargs" => {
            let vector = if name == "__wgetmainargs" { 0xa0 } else { 0x80 };
            let word = machine.word();
            let count = machine.memory.read(block + ARGUMENT_COUNT, 4)?;
            store(machine, argument(machine, 0)?, count, 4)?;
            store(machine, argument(machine, 1)?, block + vector, word)?;
            store(machine, argument(machine, 2)?, block + 0xc0, word)?;
            Some(0)
        }
        "_configure_narrow_argv"
        | "_configure_wide_argv"
        | "_initialize_narrow_environment"
        | "_initialize_wide_environment"
        | "_set_app_type"
        | "__set_app_type"
        | "_set_new_mode"
        | "_crt_atexit"
        | "_initialize_onexit_table"
        | "_register_onexit_function"
        | "_controlfp_s"
        | "_configthreadlocale"
        | "__setusermatherr" => Some(0),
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
        "LoadLibrary" | "LoadLibraryEx" => {
            let pointer = argument(machine, 0)?;
            if pointer == 0 {
                return Some(loader.image_base);
            }
            let module = text(machine, pointer, wide)?;
            loader.module_token(machine, &module)
        }
        "GetModuleHandle" => loaded_module(loader, machine, argument(machine, 0)?, wide),
        "GetModuleHandleEx" => {
            let (flags, pointer, out) = (
                argument(machine, 0)?,
                argument(machine, 1)?,
                argument(machine, 2)?,
            );
            let handle = if flags & FROM_ADDRESS != 0 {
                loader
                    .module_at(pointer)
                    .map_or(loader.image_base, |(base, _)| base)
            } else {
                loaded_module(loader, machine, pointer, wide)?
            };
            store(machine, out, handle, machine.word())?;
            Some(u64::from(handle != 0))
        }
        "GetProcAddress" | "LdrGetProcedureAddress" => procedure_address(loader, machine),
        "GetSystemDirectory" => directory(machine, "C:\\Windows\\System32", (0, 1), wide),
        "GetWindowsDirectory" | "GetSystemWindowsDirectory" => {
            directory(machine, "C:\\Windows", (0, 1), wide)
        }
        "GetTempPath" => directory(machine, "C:\\Windows\\Temp\\", (1, 0), wide),
        "GetSystemWow64Directory" => Some(0),
        "GetModuleFileName" => {
            let buffer = argument(machine, 1)?;
            put_text(machine, buffer, IMAGE_PATH, wide)?;
            u64::try_from(IMAGE_PATH.len()).ok()
        }
        _ => None,
    }
}

fn directory(
    machine: &mut Machine<'_>,
    path: &str,
    (buffer_at, size_at): (u64, u64),
    wide: bool,
) -> Option<u64> {
    let (buffer, size) = (argument(machine, buffer_at)?, argument(machine, size_at)?);
    let length = u64::try_from(path.len()).ok()?;
    if size <= length {
        return Some(length + 1);
    }
    put_text(machine, buffer, path, wide)?;
    Some(length)
}

fn loaded_module(
    loader: &mut Loader,
    machine: &mut Machine<'_>,
    pointer: u64,
    wide: bool,
) -> Option<u64> {
    if pointer == 0 {
        return Some(loader.image_base);
    }
    let module = text(machine, pointer, wide)?;
    if !loader.is_loaded(&module) {
        return Some(0);
    }
    loader.module_token(machine, &module)
}

fn long_arithmetic(machine: &Machine<'_>, name: &str) -> Option<u64> {
    let joined = |low: u64, high: u64| low & 0xffff_ffff | high << 32;
    let pair = || -> Option<(u64, u64)> {
        let first = joined(argument(machine, 0)?, argument(machine, 1)?);
        let second = joined(argument(machine, 2)?, argument(machine, 3)?);
        Some((first, second))
    };
    let value = joined(machine.registers[0], machine.registers[2]);
    let count = u32::try_from(machine.registers[1] & 0xff).ok()?;
    let signed = |raw: u64| i64::from_ne_bytes(raw.to_ne_bytes());
    let raw = |value: i64| u64::from_ne_bytes(value.to_ne_bytes());
    Some(match name {
        "_allmul" => pair().map(|(a, b)| a.wrapping_mul(b))?,
        "_aulldiv" => pair().and_then(|(a, b)| a.checked_div(b))?,
        "_aullrem" => pair().and_then(|(a, b)| a.checked_rem(b))?,
        "_alldiv" => raw(pair().and_then(|(a, b)| signed(a).checked_div(signed(b)))?),
        "_allrem" => raw(pair().and_then(|(a, b)| signed(a).checked_rem(signed(b)))?),
        "_allshl" => value.checked_shl(count).unwrap_or(0),
        "_aullshr" => value.checked_shr(count).unwrap_or(0),
        "_allshr" => raw(signed(value) >> count.min(63)),
        _ => return None,
    })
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

fn operator_memory(machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    let creates = ["_Znw", "_Zna", "??2@", "??_U@"];
    let deletes = ["_Zdl", "_Zda", "??3@", "??_V@"];
    if deletes.iter().any(|prefix| name.starts_with(prefix)) {
        return Some(0);
    }
    if !creates.iter().any(|prefix| name.starts_with(prefix)) {
        return None;
    }
    let size = argument(machine, 0)?;
    machine.memory.allocate(size.max(1))
}

fn memory(machine: &mut Machine<'_>, name: &str) -> Option<u64> {
    if let Some(value) = operator_memory(machine, name) {
        return Some(value);
    }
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
        "GetCommandLine" => command_line_copy(machine, wide),
        _ => slots(loader, machine, name)
            .or_else(|| strings(machine, name, wide))
            .or_else(|| string_edits(machine, name, wide)),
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
            let found = units(machine, argument(machine, 0)?, wide)?;
            u64::try_from(found.len()).ok()
        }
        _ => None,
    }
}

pub(super) fn units(machine: &Machine<'_>, address: u64, wide: bool) -> Option<Vec<u16>> {
    let width = if wide { 2 } else { 1 };
    let mut found = Vec::new();
    for index in 0..LONGEST_STRING {
        let unit = machine
            .memory
            .read(address.wrapping_add(index * width), usize::from(wide) + 1)?;
        if unit == 0 {
            return Some(found);
        }
        found.push(u16::try_from(unit).ok()?);
    }
    None
}

fn put_units(machine: &mut Machine<'_>, address: u64, text: &[u16], wide: bool) -> Option<()> {
    let ip = machine.ip;
    let width = if wide { 2 } else { 1 };
    for (index, &unit) in (0u64..).zip(text.iter().chain([&0])) {
        let at = address.wrapping_add(index * width);
        machine
            .memory
            .write(at, usize::from(wide) + 1, u64::from(unit), ip)?;
    }
    Some(())
}

fn folded(text: Vec<u16>, fold: bool) -> Vec<u16> {
    if !fold {
        return text;
    }
    text.into_iter()
        .map(|unit| match u8::try_from(unit) {
            Ok(byte) => u16::from(byte.to_ascii_lowercase()),
            Err(_) => unit,
        })
        .collect()
}

fn compare_bytes(machine: &Machine<'_>, name: &str, target: u64, source: u64) -> Option<u64> {
    let count = argument(machine, 2)?.min(LONGEST_STRING);
    let read = |at: u64| -> Option<Vec<u16>> {
        (0..count)
            .map(|index| {
                let byte = machine.memory.read(at.wrapping_add(index), 1)?;
                u16::try_from(byte).ok()
            })
            .collect()
    };
    let ended = |mut text: Vec<u16>| {
        if name == "strncmp" {
            let end = text
                .iter()
                .position(|&unit| unit == 0)
                .map_or(text.len(), |at| at + 1);
            text.truncate(end);
        }
        text
    };
    let (left, right) = (ended(read(target)?), ended(read(source)?));
    Some(match left.cmp(&right) {
        std::cmp::Ordering::Less => mask(32),
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    })
}

fn string_edits(machine: &mut Machine<'_>, name: &str, wide: bool) -> Option<u64> {
    let wide = wide || name.starts_with("wcs") || name.starts_with("_wcs");
    let (target, source) = (argument(machine, 0)?, argument(machine, 1)?);
    match name {
        "lstrcat" | "strcat" | "wcscat" => {
            let mut text = units(machine, target, wide)?;
            text.extend(units(machine, source, wide)?);
            put_units(machine, target, &text, wide).map(|()| target)
        }
        "lstrcpy" | "strcpy" | "wcscpy" => {
            let text = units(machine, source, wide)?;
            put_units(machine, target, &text, wide).map(|()| target)
        }
        "lstrcpyn" => {
            let kept = usize::try_from(argument(machine, 2)?).ok()?;
            let mut text = units(machine, source, wide)?;
            text.truncate(kept.checked_sub(1)?);
            put_units(machine, target, &text, wide).map(|()| target)
        }
        "memcmp" | "bcmp" | "strncmp" => compare_bytes(machine, name, target, source),
        "lstrcmp" | "strcmp" | "wcscmp" | "lstrcmpi" | "_stricmp" | "_wcsicmp" | "stricmp" => {
            let fold = name.ends_with('i') || name.ends_with("icmp");
            let left = folded(units(machine, target, wide)?, fold);
            let right = folded(units(machine, source, wide)?, fold);
            Some(match left.cmp(&right) {
                std::cmp::Ordering::Less => mask(32),
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            })
        }
        _ => None,
    }
}

fn command_line_copy(machine: &mut Machine<'_>, wide: bool) -> Option<u64> {
    let cached = machine.runtime.command_lines[usize::from(wide)];
    if cached != 0 {
        return Some(cached);
    }
    let line = command_line();
    let width = 1 + u64::from(wide);
    let size = u64::try_from(line.len() + 1).ok()? * width;
    let at = machine.memory.allocate(size.max(0x100))?;
    let ip = machine.ip;
    for (index, &byte) in (0u64..).zip(&line) {
        let len = usize::try_from(width).ok()?;
        machine
            .memory
            .write(at + index * width, len, u64::from(byte), ip)?;
    }
    let end = u64::try_from(line.len()).ok()? * width;
    machine
        .memory
        .write(at + end, usize::try_from(width).ok()?, 0, ip)?;
    machine.runtime.command_lines[usize::from(wide)] = at;
    Some(at)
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
