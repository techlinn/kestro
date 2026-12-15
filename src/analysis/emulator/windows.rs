use crate::analysis::emulator::machine::Machine;
use crate::analysis::emulator::process::{Module, ids, process_heap};
use crate::loader::Bitness;

pub(super) const MAJOR: u64 = 10;
pub(super) const MINOR: u64 = 0;
pub(super) const BUILD: u64 = 19045;
pub(super) const PLATFORM: u64 = 2;
pub(super) const PROCESSORS: u64 = 4;
pub(super) const IMAGE_PATH: &str = "C:\\Windows\\program.exe";
pub(super) const COMMAND_LINE: &str = "program.exe";
const SYSTEM_DIRECTORY: &str = "C:\\Windows\\System32\\";
const CURRENT_DIRECTORY: &str = "C:\\Windows\\";
const DESKTOP: &str = "WinSta0\\Default";
const VARIABLES: [&str; 11] = [
    "ALLUSERSPROFILE=C:\\ProgramData",
    "COMPUTERNAME=DESKTOP",
    "OS=Windows_NT",
    "Path=C:\\Windows\\system32;C:\\Windows",
    "SystemDrive=C:",
    "SystemRoot=C:\\Windows",
    "TEMP=C:\\Windows\\Temp",
    "TMP=C:\\Windows\\Temp",
    "USERNAME=user",
    "USERPROFILE=C:\\Users\\user",
    "windir=C:\\Windows",
];
const SHARED_DATA: u64 = 0x7ffe_0000;
const STACK_SPAN: u64 = 0x10_0000;
const PAGE: u64 = 0x1000;
const PARAMETER_STRINGS: u64 = 0x500;
const SESSION: u64 = 1;

#[derive(Clone)]
pub(super) struct LoaderLists {
    head: u64,
    entries: Vec<u64>,
    next: u64,
    limit: u64,
}

struct Offsets {
    teb_self: u64,
    teb_ids: u64,
    teb_peb: u64,
    peb_image: u64,
    peb_ldr: u64,
    peb_parameters: u64,
    peb_heap: u64,
    peb_processors: u64,
    peb_version: u64,
    peb_session: u64,
    ldr_lists: u64,
    ldr_size: u64,
    entry_size: u64,
    entry_base: u64,
    entry_name: u64,
    parameter_strings: [u64; 6],
    parameter_environment: u64,
}

fn offsets(mode: Bitness) -> Offsets {
    match mode {
        Bitness::Bits32 => Offsets {
            teb_self: 0x18,
            teb_ids: 0x20,
            teb_peb: 0x30,
            peb_image: 0x08,
            peb_ldr: 0x0c,
            peb_parameters: 0x10,
            peb_heap: 0x18,
            peb_processors: 0x64,
            peb_version: 0xa4,
            peb_session: 0x1d4,
            ldr_lists: 0x0c,
            ldr_size: 0x30,
            entry_size: 0x50,
            entry_base: 0x18,
            entry_name: 0x24,
            parameter_strings: [0x24, 0x30, 0x38, 0x40, 0x70, 0x78],
            parameter_environment: 0x48,
        },
        Bitness::Bits64 => Offsets {
            teb_self: 0x30,
            teb_ids: 0x40,
            teb_peb: 0x60,
            peb_image: 0x10,
            peb_ldr: 0x18,
            peb_parameters: 0x20,
            peb_heap: 0x30,
            peb_processors: 0xb8,
            peb_version: 0x118,
            peb_session: 0x2c0,
            ldr_lists: 0x10,
            ldr_size: 0x58,
            entry_size: 0x100,
            entry_base: 0x30,
            entry_name: 0x48,
            parameter_strings: [0x38, 0x50, 0x60, 0x70, 0xb0, 0xc0],
            parameter_environment: 0x80,
        },
    }
}

fn write(machine: &mut Machine<'_>, address: u64, value: u64, len: usize) -> Option<()> {
    machine
        .memory
        .place(address, value.to_le_bytes().get(..len)?)
}

pub(super) fn command_line() -> Vec<u8> {
    COMMAND_LINE.as_bytes().to_vec()
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn counted(machine: &mut Machine<'_>, at: u64, (buffer, bytes): (u64, u64)) -> Option<()> {
    let wide = u64::try_from(machine.word()).ok()?;
    write(machine, at, bytes | (bytes + 2) << 16, 4)?;
    write(machine, at + wide, buffer, machine.word())
}

fn full_path(name: &str) -> String {
    if name == "program.exe" {
        IMAGE_PATH.to_string()
    } else {
        format!("{SYSTEM_DIRECTORY}{name}")
    }
}

fn link_list(machine: &mut Machine<'_>, head: u64, links: &[u64], word: usize) -> Option<()> {
    let step = u64::try_from(word).ok()?;
    let mut all = vec![head];
    all.extend(links);
    for (index, &link) in all.iter().enumerate() {
        let next = all[(index + 1) % all.len()];
        let previous = all[(index + all.len() - 1) % all.len()];
        write(machine, link, next, word)?;
        write(machine, link + step, previous, word)?;
    }
    Some(())
}

fn relink(machine: &mut Machine<'_>, lists: &LoaderLists) -> Option<()> {
    let layout = offsets(machine.mode);
    let word = machine.word();
    let wide = u64::try_from(word).ok()?;
    let mut initialized: Vec<u64> = lists.entries.iter().skip(1).copied().collect();
    if initialized.len() > 2 {
        initialized.swap(1, 2);
    }
    for list in 0..3u64 {
        let head = lists.head + layout.ldr_lists + list * 2 * wide;
        let chosen = if list == 2 {
            &initialized
        } else {
            &lists.entries
        };
        let links: Vec<u64> = chosen.iter().map(|entry| entry + list * 2 * wide).collect();
        link_list(machine, head, &links, word)?;
    }
    Some(())
}

pub(super) fn add_module(
    machine: &mut Machine<'_>,
    lists: &mut LoaderLists,
    module: &Module,
    entry: u64,
) -> Option<()> {
    let layout = offsets(machine.mode);
    let word = machine.word();
    let wide = u64::try_from(word).ok()?;
    let at = lists.next;
    let full = utf16(&full_path(&module.name));
    let base_bytes = u64::try_from(module.name.len() * 2).ok()?;
    let full_bytes = u64::try_from(full.len()).ok()? - 2;
    let strings = at + layout.entry_size;
    let end = (strings + full_bytes + 2).next_multiple_of(8);
    if end > lists.limit {
        return None;
    }
    write(machine, at + layout.entry_base, module.base, word)?;
    write(machine, at + layout.entry_base + wide, entry, word)?;
    write(machine, at + layout.entry_base + 2 * wide, module.size, 4)?;
    machine.memory.place(strings, &full)?;
    counted(machine, at + layout.entry_name, (strings, full_bytes))?;
    let base = strings + full_bytes - base_bytes;
    counted(
        machine,
        at + layout.entry_name + 2 * wide,
        (base, base_bytes),
    )?;
    lists.entries.push(at);
    lists.next = end;
    relink(machine, lists)
}

fn thread_block(machine: &mut Machine<'_>, teb: u64, peb: u64) -> Option<()> {
    let layout = offsets(machine.mode);
    let word = machine.word();
    let wide = u64::try_from(word).ok()?;
    let (process, thread) = ids();
    let top = machine.registers[4];
    let chain = if wide == 4 { 0xffff_ffff } else { 0 };
    write(machine, teb, chain, word)?;
    write(machine, teb + wide, top, word)?;
    write(
        machine,
        teb + 2 * wide,
        top.saturating_sub(STACK_SPAN),
        word,
    )?;
    write(machine, teb + layout.teb_self, teb, word)?;
    write(machine, teb + layout.teb_ids, process, word)?;
    write(machine, teb + layout.teb_ids + wide, thread, word)?;
    write(machine, teb + layout.teb_peb, peb, word)
}

fn subsystem(machine: &Machine<'_>, base: u64) -> (u64, u64) {
    let image = machine.memory.image();
    let header = image
        .load(base + 0x3c, 4)
        .and_then(|offset| base.checked_add(offset));
    let read = |at: u64| header.and_then(|header| image.load(header + at, 2));
    (read(0x5c).unwrap_or(3), read(0x48).unwrap_or(6))
}

fn process_block(
    machine: &mut Machine<'_>,
    peb: u64,
    (base, ldr, parameters): (u64, u64, u64),
) -> Option<()> {
    let layout = offsets(machine.mode);
    let word = machine.word();
    let (kind, release) = subsystem(machine, base);
    let version = layout.peb_version;
    write(machine, peb + layout.peb_image, base, word)?;
    write(machine, peb + layout.peb_ldr, ldr, word)?;
    write(machine, peb + layout.peb_parameters, parameters, word)?;
    write(machine, peb + layout.peb_heap, process_heap(), word)?;
    write(machine, peb + layout.peb_processors, PROCESSORS, 4)?;
    write(machine, peb + version, MAJOR, 4)?;
    write(machine, peb + version + 4, MINOR, 4)?;
    write(machine, peb + version + 8, BUILD, 2)?;
    write(machine, peb + version + 0xc, PLATFORM, 4)?;
    write(machine, peb + version + 0x10, kind, 4)?;
    write(machine, peb + version + 0x14, release, 4)?;
    write(machine, peb + layout.peb_session, SESSION, 4)?;
    write(machine, ldr, layout.ldr_size, 4)?;
    write(machine, ldr + 4, 1, 4)
}

fn process_parameters(machine: &mut Machine<'_>, at: u64) -> Option<()> {
    let layout = offsets(machine.mode);
    let line: String = command_line().into_iter().map(char::from).collect();
    let texts = [
        CURRENT_DIRECTORY,
        SYSTEM_DIRECTORY,
        IMAGE_PATH,
        line.as_str(),
        IMAGE_PATH,
        DESKTOP,
    ];
    write(machine, at, PARAMETER_STRINGS, 4)?;
    write(machine, at + 4, PARAMETER_STRINGS, 4)?;
    write(machine, at + 8, 1, 4)?;
    let mut strings = at + PARAMETER_STRINGS;
    for (offset, text) in layout.parameter_strings.into_iter().zip(texts) {
        let bytes = utf16(text);
        let len = u64::try_from(bytes.len()).ok()?;
        machine.memory.place(strings, &bytes)?;
        counted(machine, at + offset, (strings, len - 2))?;
        strings = (strings + len).next_multiple_of(8);
    }
    let mut block: Vec<u8> = VARIABLES
        .iter()
        .flat_map(|variable| utf16(variable))
        .collect();
    block.extend([0, 0]);
    machine.memory.place(strings, &block)?;
    write(
        machine,
        at + layout.parameter_environment,
        strings,
        machine.word(),
    )
}

fn shared_data(machine: &mut Machine<'_>, ticks: u64, time: u64) -> Option<()> {
    let machine_kind = if machine.mode == Bitness::Bits64 {
        0x8664
    } else {
        0x14c
    };
    let fields = [
        (0x000, 4, ticks),
        (0x004, 4, 0x0fa0_0000),
        (0x014, 4, time & 0xffff_ffff),
        (0x018, 4, time >> 32),
        (0x01c, 4, time >> 32),
        (0x02c, 2, machine_kind),
        (0x02e, 2, machine_kind),
        (0x260, 4, BUILD),
        (0x264, 4, 1),
        (0x268, 1, 1),
        (0x26c, 4, MAJOR),
        (0x270, 4, MINOR),
        (0x2e8, 4, 0x10_0000),
        (0x320, 8, ticks),
        (0x3c0, 4, PROCESSORS),
    ];
    for (offset, len, value) in fields {
        write(machine, SHARED_DATA + offset, value, len)?;
    }
    machine
        .memory
        .place(SHARED_DATA + 0x30, &utf16("C:\\Windows"))
}

pub(super) fn environment(
    machine: &mut Machine<'_>,
    modules: &[(Module, u64)],
    at: u64,
    (ticks, time): (u64, u64),
) -> Option<(u64, LoaderLists)> {
    let (teb, peb, ldr, parameters) = (at, at + PAGE, at + 2 * PAGE, at + 3 * PAGE);
    thread_block(machine, teb, peb)?;
    let base = modules.first()?.0.base;
    process_block(machine, peb, (base, ldr, parameters))?;
    process_parameters(machine, parameters)?;
    shared_data(machine, ticks, time)?;
    let mut lists = LoaderLists {
        head: ldr,
        entries: Vec::new(),
        next: at + 4 * PAGE,
        limit: at + 8 * PAGE,
    };
    for (module, entry) in modules {
        add_module(machine, &mut lists, module, *entry)?;
    }
    Some((teb, lists))
}
