use crate::analysis::emulator::machine::Machine;
use crate::loader::Bitness;

const HEADERS: usize = 0x200;
const NEW_HEADER: usize = 0x40;
const OPTIONAL: usize = 0x58;
const EXPORT_DIRECTORY: usize = 40;
const PROCESS_ID: u64 = 0x1000;
const THREAD_ID: u64 = 0x1004;
const PROCESS_HEAP: u64 = 0x0050_0000;
const STACK_SPAN: u64 = 0x10_0000;

pub(super) struct Module {
    pub(super) name: String,
    pub(super) base: u64,
    pub(super) size: u64,
}

fn put(bytes: &mut Vec<u8>, at: usize, value: u64, len: usize) {
    if bytes.len() < at + len {
        bytes.resize(at + len, 0);
    }
    bytes[at..at + len].copy_from_slice(&value.to_le_bytes()[..len]);
}

fn put_text(bytes: &mut Vec<u8>, at: usize, text: &str) {
    let end = at + text.len() + 1;
    if bytes.len() < end {
        bytes.resize(end, 0);
    }
    bytes[at..at + text.len()].copy_from_slice(text.as_bytes());
}

fn rva(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn headers(mode: Bitness, base: u64, export: (usize, usize), size: usize) -> Vec<u8> {
    let wide = mode == Bitness::Bits64;
    let mut bytes = vec![0u8; HEADERS];
    put(&mut bytes, 0, 0x5a4d, 2);
    put(&mut bytes, 0x3c, rva(NEW_HEADER), 4);
    put(&mut bytes, NEW_HEADER, 0x4550, 4);
    put(
        &mut bytes,
        NEW_HEADER + 4,
        if wide { 0x8664 } else { 0x14c },
        2,
    );
    put(
        &mut bytes,
        NEW_HEADER + 20,
        if wide { 0xf0 } else { 0xe0 },
        2,
    );
    put(&mut bytes, NEW_HEADER + 22, 0x2022, 2);
    put(&mut bytes, OPTIONAL, if wide { 0x20b } else { 0x10b }, 2);
    if wide {
        put(&mut bytes, OPTIONAL + 24, base, 8);
    } else {
        put(&mut bytes, OPTIONAL + 28, base, 4);
    }
    put(&mut bytes, OPTIONAL + 56, rva(size), 4);
    put(&mut bytes, OPTIONAL + 60, rva(HEADERS), 4);
    let directories = OPTIONAL + if wide { 112 } else { 96 };
    put(&mut bytes, directories - 4, 16, 4);
    put(&mut bytes, directories, rva(export.0), 4);
    put(&mut bytes, directories + 4, rva(export.1), 4);
    bytes
}

pub(super) fn module_image(
    mode: Bitness,
    module: &Module,
    names: &[&str],
    targets: &[u64],
) -> Vec<u8> {
    let count = names.len();
    let functions = HEADERS + EXPORT_DIRECTORY;
    let name_table = functions + 4 * count;
    let ordinals = name_table + 4 * count;
    let dll_name = ordinals + 2 * count;
    let mut strings = dll_name + module.name.len() + 1;
    let mut body = Vec::new();
    for (index, (name, &target)) in names.iter().zip(targets).enumerate() {
        put(
            &mut body,
            functions + 4 * index,
            target.wrapping_sub(module.base),
            4,
        );
        put(&mut body, name_table + 4 * index, rva(strings), 4);
        put(&mut body, ordinals + 2 * index, rva(index), 2);
        put_text(&mut body, strings, name);
        strings += name.len() + 1;
    }
    put_text(&mut body, dll_name, &module.name);
    let directory = [
        (0x0c, rva(dll_name)),
        (0x10, 1),
        (0x14, rva(count)),
        (0x18, rva(count)),
        (0x1c, rva(functions)),
        (0x20, rva(name_table)),
        (0x24, rva(ordinals)),
    ];
    for (offset, value) in directory {
        put(&mut body, HEADERS + offset, value, 4);
    }
    let total = body.len().max(HEADERS + EXPORT_DIRECTORY);
    let mut image = headers(mode, module.base, (HEADERS, total - HEADERS), total);
    image.resize(total, 0);
    image[HEADERS..].copy_from_slice(&body[HEADERS..total]);
    image
}

struct Offsets {
    teb_self: u64,
    teb_ids: u64,
    teb_peb: u64,
    peb_image: u64,
    peb_ldr: u64,
    peb_heap: u64,
    ldr_lists: u64,
    ldr_size: u64,
    entry_size: u64,
    entry_base: u64,
    entry_name: u64,
}

fn offsets(mode: Bitness) -> Offsets {
    match mode {
        Bitness::Bits32 => Offsets {
            teb_self: 0x18,
            teb_ids: 0x20,
            teb_peb: 0x30,
            peb_image: 0x08,
            peb_ldr: 0x0c,
            peb_heap: 0x18,
            ldr_lists: 0x0c,
            ldr_size: 0x30,
            entry_size: 0x50,
            entry_base: 0x18,
            entry_name: 0x24,
        },
        Bitness::Bits64 => Offsets {
            teb_self: 0x30,
            teb_ids: 0x40,
            teb_peb: 0x60,
            peb_image: 0x10,
            peb_ldr: 0x18,
            peb_heap: 0x30,
            ldr_lists: 0x10,
            ldr_size: 0x58,
            entry_size: 0x100,
            entry_base: 0x30,
            entry_name: 0x48,
        },
    }
}

fn write(machine: &mut Machine<'_>, address: u64, value: u64, len: usize) -> Option<()> {
    let bytes = value.to_le_bytes();
    machine.memory.place(address, bytes.get(..len)?)
}

fn unicode(machine: &mut Machine<'_>, at: u64, text: &str) -> Option<u64> {
    let units: Vec<u8> = text
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    machine.memory.place(at, &units)?;
    Some(at + u64::try_from(units.len()).ok()?)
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

fn entries(
    machine: &mut Machine<'_>,
    at: u64,
    modules: &[Module],
    layout: &Offsets,
) -> Option<(Vec<u64>, u64)> {
    let word = machine.word();
    let wide = u64::try_from(word).ok()?;
    let mut strings = at + layout.entry_size * u64::try_from(modules.len()).ok()?;
    let mut starts = Vec::new();
    for (index, module) in modules.iter().enumerate() {
        let entry = at + layout.entry_size * u64::try_from(index).ok()?;
        write(machine, entry + layout.entry_base, module.base, word)?;
        write(
            machine,
            entry + layout.entry_base + 2 * wide,
            module.size,
            4,
        )?;
        let length = u64::try_from(module.name.len() * 2).ok()?;
        for name in [layout.entry_name, layout.entry_name + 2 * wide] {
            write(machine, entry + name, length | (length + 2) << 16, 4)?;
            write(machine, entry + name + wide, strings, word)?;
        }
        strings = unicode(machine, strings, &module.name)?.next_multiple_of(8);
        starts.push(entry);
    }
    Some((starts, strings))
}

pub(super) fn environment(machine: &mut Machine<'_>, modules: &[Module], at: u64) -> Option<u64> {
    let layout = offsets(machine.mode);
    let word = machine.word();
    let wide = u64::try_from(word).ok()?;
    let (teb, peb, ldr, table) = (at, at + 0x1000, at + 0x2000, at + 0x3000);
    let top = machine.registers[4];
    write(machine, teb, if wide == 4 { 0xffff_ffff } else { 0 }, word)?;
    write(machine, teb + wide, top, word)?;
    write(
        machine,
        teb + 2 * wide,
        top.saturating_sub(STACK_SPAN),
        word,
    )?;
    write(machine, teb + layout.teb_self, teb, word)?;
    write(machine, teb + layout.teb_ids, PROCESS_ID, word)?;
    write(machine, teb + layout.teb_ids + wide, THREAD_ID, word)?;
    write(machine, teb + layout.teb_peb, peb, word)?;
    write(machine, peb + layout.peb_image, modules.first()?.base, word)?;
    write(machine, peb + layout.peb_ldr, ldr, word)?;
    write(machine, peb + layout.peb_heap, PROCESS_HEAP, word)?;
    write(machine, ldr, layout.ldr_size, 4)?;
    write(machine, ldr + 4, 1, 4)?;
    let (starts, _) = entries(machine, table, modules, &layout)?;
    let mut initialized: Vec<u64> = starts.iter().skip(1).copied().collect();
    if initialized.len() > 2 {
        initialized.swap(1, 2);
    }
    for list in 0..3u64 {
        let head = ldr + layout.ldr_lists + list * 2 * wide;
        let chosen = if list == 2 { &initialized } else { &starts };
        let links: Vec<u64> = chosen.iter().map(|entry| entry + list * 2 * wide).collect();
        link_list(machine, head, &links, word)?;
    }
    Some(teb)
}

pub(super) const fn process_heap() -> u64 {
    PROCESS_HEAP
}

pub(super) const fn ids() -> (u64, u64) {
    (PROCESS_ID, THREAD_ID)
}
