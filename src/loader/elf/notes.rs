use crate::loader::elf::headers::ElfHeaders;
use crate::loader::fields::{bytes_at, u32_at};
use crate::loader::overview::hex;

const SEGMENT_NOTE: u32 = 4;
const SECTION_NOTE: u32 = 7;
const NOTE_HEADER: usize = 12;
const MOST_NOTES: usize = 256;
const ABI_TAG: u32 = 1;
const BUILD_ID: u32 = 3;
const GO_BUILD_ID: u32 = 4;
const PROPERTIES: u32 = 5;
const X86_FEATURES: u32 = 0xc000_0002;
const X86_ISA_NEEDED: u32 = 0xc000_8002;
const LONGEST_GO_ID: usize = 256;
const SYSTEMS: [&str; 4] = ["Linux", "Hurd", "Solaris", "FreeBSD"];
const LEVELS: [&str; 3] = ["x86-64-v2", "x86-64-v3", "x86-64-v4"];

struct Note<'f> {
    name: &'f [u8],
    kind: u32,
    desc: &'f [u8],
}

pub(super) fn note_facts(headers: &ElfHeaders, file: &[u8], wide: bool) -> Vec<String> {
    let segments = headers
        .segments
        .iter()
        .filter(|segment| segment.kind == SEGMENT_NOTE)
        .map(|segment| (segment.offset, segment.file_len, segment.align));
    let sections = headers
        .sections
        .iter()
        .filter(|section| section.kind == SECTION_NOTE)
        .map(|section| (section.offset, section.len, section.align));
    let areas = segments.chain(sections);
    let mut notes = Vec::new();
    for area in areas {
        read_area(file, area, &mut notes);
    }
    let mut facts: Vec<String> = Vec::new();
    for note in &notes {
        if let Some(fact) = describe(note, wide).filter(|fact| !facts.contains(fact)) {
            facts.push(fact);
        }
    }
    facts
}

fn read_area<'f>(file: &'f [u8], (offset, len, align): (u64, u64, u64), notes: &mut Vec<Note<'f>>) {
    let step = if align == 8 { 8 } else { 4 };
    let Some(start) = usize::try_from(offset).ok() else {
        return;
    };
    let end = usize::try_from(len)
        .ok()
        .and_then(|len| start.checked_add(len))
        .map_or(file.len(), |end| end.min(file.len()));
    let mut at = start;
    while at.saturating_add(NOTE_HEADER) <= end && notes.len() < MOST_NOTES {
        let Some((note, next)) = read_note(file, at, end, step) else {
            return;
        };
        notes.push(note);
        at = next;
    }
}

fn read_note(file: &[u8], at: usize, end: usize, step: usize) -> Option<(Note<'_>, usize)> {
    let name_len = usize::try_from(u32_at(file, at)?).ok()?;
    let desc_len = usize::try_from(u32_at(file, at + 4)?).ok()?;
    let kind = u32_at(file, at + 8)?;
    let desc_at = at.checked_add(NOTE_HEADER.checked_add(name_len)?.next_multiple_of(step))?;
    let next = at.checked_add((desc_at - at).checked_add(desc_len)?.next_multiple_of(step))?;
    if desc_at.checked_add(desc_len)? > end {
        return None;
    }
    let name = bytes_at(file, at + NOTE_HEADER, name_len)?;
    let desc = bytes_at(file, desc_at, desc_len)?;
    Some((Note { name, kind, desc }, next.max(at + NOTE_HEADER)))
}

fn describe(note: &Note<'_>, wide: bool) -> Option<String> {
    match (note.name, note.kind) {
        (b"GNU\0", BUILD_ID) if !note.desc.is_empty() => {
            Some(format!("build-id {}", hex(note.desc)))
        }
        (b"GNU\0", ABI_TAG) => abi_tag(note.desc),
        (b"GNU\0", PROPERTIES) => properties(note.desc, wide),
        (b"Go\0\0", GO_BUILD_ID) => {
            let text = note.desc.get(..note.desc.len().min(LONGEST_GO_ID))?;
            let text = std::str::from_utf8(text).ok()?.trim_end_matches('\0');
            Some(format!("Go build id {text:?}"))
        }
        _ => None,
    }
}

fn abi_tag(desc: &[u8]) -> Option<String> {
    let system = u32_at(desc, 0)?;
    let [major, minor, sub] = [4, 8, 12].map(|at| u32_at(desc, at));
    let name = usize::try_from(system)
        .ok()
        .and_then(|index| SYSTEMS.get(index))
        .map_or_else(|| format!("system {system}"), |name| (*name).to_string());
    Some(format!("ABI {name} {}.{}.{}", major?, minor?, sub?))
}

fn properties(desc: &[u8], wide: bool) -> Option<String> {
    let step = if wide { 8 } else { 4 };
    let mut found = Vec::new();
    let mut at = 0;
    while at + 8 <= desc.len() {
        let kind = u32_at(desc, at)?;
        let len = usize::try_from(u32_at(desc, at + 4)?).ok()?;
        let bits = u32_at(desc, at + 8).filter(|_| len >= 4).unwrap_or(0);
        found.extend(property(kind, bits));
        at = at.checked_add(8 + len.next_multiple_of(step))?;
    }
    (!found.is_empty()).then(|| found.join(", "))
}

fn property(kind: u32, bits: u32) -> Option<String> {
    if kind == X86_FEATURES {
        let names: Vec<&str> = [(1, "IBT"), (2, "SHSTK")]
            .iter()
            .filter(|&&(bit, _)| bits & bit != 0)
            .map(|&(_, name)| name)
            .collect();
        return Some(if names.is_empty() {
            "no CET".to_string()
        } else {
            format!("CET {}", names.join(" and "))
        });
    }
    if kind != X86_ISA_NEEDED || bits == 0 {
        return None;
    }
    let highest = usize::try_from(bits.ilog2()).ok()?;
    LEVELS
        .get(highest.checked_sub(1)?)
        .map(|level| format!("needs {level}"))
}
