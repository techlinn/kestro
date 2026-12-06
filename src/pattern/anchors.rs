use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::analysis::{Disassembly, Selection};
use iced_x86::{Instruction, OpKind};

use crate::loader::{Program, narrow_text};
use crate::pattern::classes::{ByteClass, decode, selected_instructions};
use crate::pattern::index::PairIndex;
use crate::pattern::maker::{Found, Piece, narrow, pieces, ranked};
use crate::pattern::profiles::Profile;
use crate::pattern::scan::code_slices;
use crate::pattern::score::Frequencies;
use crate::pattern::{Pattern, native};

const MOST_SITES: usize = 32;
const MOST_FAMILY_SITES: usize = 256;
const SHOWN_FAMILIES: usize = 3;
const AROUND: usize = 2;
const FIELD: usize = 4;
const MOST_ANCHORS: usize = 8;
const SHORTEST_STRING: usize = 6;
const SMALLEST_CONSTANT: u64 = 0x1_0000;

struct Anchor {
    site: u64,
    found: Found,
    start: u64,
    field: usize,
    next: usize,
}

pub(crate) fn reference_text(
    disassembly: &Disassembly<'_>,
    selection: Selection,
    profile: Profile,
) -> Result<String, String> {
    let target = disassembly
        .selection_entry(selection)
        .ok_or("the selection has no entry to reference")?;
    let program = disassembly.program();
    let slices = code_slices(program);
    let index = PairIndex::new(&slices).ok_or("the code is too large to index")?;
    let frequencies = Frequencies::of(&slices);
    let mut sites = disassembly.code_references_to(target);
    sites.truncate(MOST_SITES);
    let best = sites
        .iter()
        .filter_map(|&site| site_anchor(disassembly, site, profile, (&index, &frequencies)))
        .min_by(|left, right| {
            right.found.stability.total_cmp(&left.found.stability).then(
                left.found
                    .pattern
                    .bytes()
                    .len()
                    .cmp(&right.found.pattern.bytes().len()),
            )
        });
    let families = families_text(disassembly, target, profile, &index);
    let Some(anchor) = best else {
        return Ok(format!(
            "none of the {} code references to {target:#x} carries a 32 bit displacement inside a unique strong pattern\n{families}",
            sites.len()
        ));
    };
    Ok(describe(&anchor, target) + &families)
}

struct Family {
    bytes: Vec<(u8, u8)>,
    field: usize,
    next: usize,
    starts: Vec<u64>,
}

type Key = (Vec<(u8, u8)>, usize, usize);
type Window = (Key, u64);

fn families_text(
    disassembly: &Disassembly<'_>,
    target: u64,
    profile: Profile,
    index: &PairIndex<'_>,
) -> String {
    let mut sites = disassembly.code_references_to(target);
    sites.truncate(MOST_FAMILY_SITES);
    let mut groups: BTreeMap<Key, Vec<u64>> = BTreeMap::new();
    for window in sites
        .iter()
        .flat_map(|&site| site_windows(disassembly, site, profile))
    {
        groups.entry(window.0).or_default().push(window.1);
    }
    let mut families: Vec<Family> = groups
        .into_iter()
        .filter(|(_, starts)| starts.len() > 1)
        .filter_map(|((bytes, field, next), starts)| family(index, (bytes, field, next), starts))
        .collect();
    families.sort_by(|left, right| {
        right
            .starts
            .len()
            .cmp(&left.starts.len())
            .then(left.bytes.len().cmp(&right.bytes.len()))
    });
    let mut covered: Vec<u64> = Vec::new();
    let mut text = format!("\nfamilies of sites, every match resolving to {target:#x}\n");
    let mut shown = 0;
    for chosen in &families {
        let fresh = chosen.starts.iter().any(|start| !covered.contains(start));
        if shown == SHOWN_FAMILIES || !fresh {
            continue;
        }
        shown += 1;
        covered.extend(&chosen.starts);
        let _ = writeln!(
            text,
            "family   {}  {} matches, displacement at match + {}, next instruction at match + {}",
            native(&Pattern {
                bytes: chosen.bytes.clone(),
            }),
            chosen.starts.len(),
            chosen.field,
            chosen.next
        );
    }
    if covered.is_empty() {
        text.push_str("none: no pattern around these sites matches two of them and nothing else\n");
    }
    text
}

fn family(
    index: &PairIndex<'_>,
    (bytes, field, next): Key,
    mut starts: Vec<u64>,
) -> Option<Family> {
    let mut hits: Vec<u64> = narrow(index, &bytes, None)?
        .into_iter()
        .filter_map(|hit| index.address(hit))
        .collect();
    hits.sort_unstable();
    hits.dedup();
    starts.sort_unstable();
    starts.dedup();
    (hits == starts && starts.len() > 1).then_some(Family {
        bytes,
        field,
        next,
        starts,
    })
}

fn site_windows(disassembly: &Disassembly<'_>, site: u64, profile: Profile) -> Vec<Window> {
    let Ok(selection) = disassembly.select(&format!("{site:#x}"), Some(site)) else {
        return Vec::new();
    };
    let pieces = pieces(disassembly, selection, profile);
    let Some(at) = pieces.iter().position(|piece| piece.address == site) else {
        return Vec::new();
    };
    let Some(field) = displacement_offset(&pieces[at]) else {
        return Vec::new();
    };
    (0..=AROUND.min(at))
        .flat_map(|before| (0..=AROUND).map(move |after| (before, after)))
        .filter_map(|(before, after)| window(&pieces, (at, before, after), field))
        .collect()
}

fn window(
    pieces: &[Piece],
    (at, before, after): (usize, usize, usize),
    field: usize,
) -> Option<Window> {
    let used = pieces.get(at - before..=at + after)?;
    let contiguous = used
        .windows(2)
        .all(|pair| pair[0].address + pair[0].bytes.len() as u64 == pair[1].address);
    let start = used.first()?.address;
    let lead = usize::try_from(pieces[at].address - start).ok()?;
    let bytes: Vec<(u8, u8)> = used.iter().flat_map(|piece| piece.bytes.clone()).collect();
    contiguous.then_some(((bytes, lead + field, lead + pieces[at].bytes.len()), start))
}

fn site_anchor(
    disassembly: &Disassembly<'_>,
    site: u64,
    profile: Profile,
    (index, frequencies): (&PairIndex<'_>, &Frequencies),
) -> Option<Anchor> {
    let selection = disassembly.select(&format!("{site:#x}"), Some(site)).ok()?;
    let pieces = pieces(disassembly, selection, profile);
    let position = pieces.iter().position(|piece| piece.address == site)?;
    let field_in = displacement_offset(&pieces[position])?;
    let length = pieces[position].bytes.len();
    let found = ranked(&pieces, index, frequencies)
        .into_iter()
        .find(|found| found.start <= position && position < found.start + found.pieces)?;
    let start = pieces[found.start].address;
    let before = usize::try_from(site - start).ok()?;
    Some(Anchor {
        site,
        start,
        field: before + field_in,
        next: before + length,
        found,
    })
}

fn displacement_offset(piece: &Piece) -> Option<usize> {
    let classes = piece.classes();
    let first = classes
        .iter()
        .position(|&class| matches!(class, ByteClass::Branch | ByteClass::RipRelative))?;
    let run = classes[first..]
        .iter()
        .take_while(|&&class| class == classes[first])
        .count();
    (run == FIELD).then_some(first)
}

fn describe(anchor: &Anchor, target: u64) -> String {
    let pattern = &anchor.found.pattern;
    let mut text = String::new();
    let _ = writeln!(
        text,
        "reference from {:#x}, a pattern starting at {:#x}\npattern  {}\ntarget   match + {} + the 32 bit displacement at match + {}, {target:#x} here",
        anchor.site,
        anchor.start,
        native(pattern),
        anchor.next,
        anchor.field
    );
    let numbers = format!("{} {} {}", anchor.field, FIELD, anchor.next);
    let _ = writeln!(
        text,
        "numbers  {numbers}  (displacement offset, size, next instruction)"
    );
    let partial = pattern
        .bytes()
        .iter()
        .any(|&(_, mask)| mask != 0xff && mask != 0);
    let note = if partial {
        "  (bit masks widened to whole bytes)"
    } else {
        ""
    };
    let _ = writeln!(text, "pelite   {}{note}", pelite(pattern, anchor.field));
    text
}

fn pelite(pattern: &Pattern, field: usize) -> String {
    let mut tokens = Vec::new();
    for (offset, &(value, mask)) in pattern.bytes().iter().enumerate() {
        if offset == field {
            tokens.push("${'}".to_string());
        }
        if (field..field + FIELD).contains(&offset) {
            continue;
        }
        tokens.push(if mask == 0xff {
            format!("{value:02x}")
        } else {
            "?".to_string()
        });
    }
    tokens.join(" ")
}

pub(crate) fn data_anchors(
    disassembly: &Disassembly<'_>,
    selection: Selection,
    index: &PairIndex<'_>,
) -> String {
    let program = disassembly.program();
    let Some(entry) = disassembly.selection_entry(selection) else {
        return String::new();
    };
    let pairs = disassembly.code_reference_pairs();
    let mut text = String::new();
    for address in selected_instructions(disassembly, selection) {
        let Some(instruction) = decode(program, address) else {
            continue;
        };
        let place = offset_text(address, entry);
        let single = string_target(program, &instruction)
            .filter(|&(target, _)| pairs.iter().filter(|&&(to, _)| to == target).count() == 1);
        if let Some((target, shown)) = single {
            let _ = writeln!(
                text,
                "string   {shown} at {target:#x}, used only at {address:#x}, {place}"
            );
        }
        if let Some(value) = rare_constant(&instruction, index) {
            let _ = writeln!(
                text,
                "constant {value:#x}, found only at {address:#x} in the code, {place}"
            );
        }
        if text.lines().count() >= MOST_ANCHORS {
            break;
        }
    }
    if text.is_empty() {
        return "\nno string or constant belongs to this function alone\n".to_string();
    }
    format!("\nanchors that lead to the function\n{text}")
}

fn offset_text(address: u64, entry: u64) -> String {
    match address.checked_sub(entry) {
        Some(after) => format!("{after:#x} bytes after the function start"),
        None => format!("{:#x} bytes before the function start", entry - address),
    }
}

fn string_target(program: &Program, instruction: &Instruction) -> Option<(u64, String)> {
    let target = if instruction.is_ip_rel_memory_operand() {
        instruction.ip_rel_memory_address()
    } else {
        (0..instruction.op_count())
            .find(|&index| {
                matches!(
                    instruction.op_kind(index),
                    OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64
                )
            })
            .map(|index| instruction.immediate(index))?
    };
    let text = narrow_text(&program.image, target)?;
    (text.len() >= SHORTEST_STRING)
        .then(|| (target, format!("{:?}", String::from_utf8_lossy(text))))
}

fn rare_constant(instruction: &Instruction, index: &PairIndex<'_>) -> Option<u64> {
    let value = (0..instruction.op_count())
        .filter(|&operand| {
            matches!(
                instruction.op_kind(operand),
                OpKind::Immediate32 | OpKind::Immediate32to64
            )
        })
        .map(|operand| instruction.immediate(operand) & 0xffff_ffff)
        .find(|&value| value >= SMALLEST_CONSTANT && value.count_ones() > 4)?;
    let bytes = u32::try_from(value).ok()?.to_le_bytes();
    let found = index
        .positions(bytes[0], bytes[1])
        .iter()
        .filter(|&&position| index.window(position, 4) == Some(&bytes[..]))
        .count();
    (found == 1).then_some(value)
}
