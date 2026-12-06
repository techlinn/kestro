use std::fmt::Write as _;

use crate::analysis::{Disassembly, Selection};
use crate::loader::{Program, counted_noun};
use iced_x86::{Formatter, IntelFormatter};

use crate::pattern::against::against_text;
use crate::pattern::anchors::data_anchors;
use crate::pattern::classes::{ByteClass, classify, decode, selected_instructions};
use crate::pattern::corpus::corpus_text;
use crate::pattern::exports::{
    NOT_CLAMAV, cheat_engine, clamav_parts, clamav_target, magic, snippet,
};
use crate::pattern::index::PairIndex;
use crate::pattern::multipart::{split_text, two_runs};
use crate::pattern::profiles::{Profile, left_out, masked};
use crate::pattern::report::{made_json, plain_or_json};
use crate::pattern::scan::code_slices;
use crate::pattern::score::Frequencies;
use crate::pattern::stability::survival;
use crate::pattern::twins::{alternative, merge};
use crate::pattern::yara::{Part, atom_text, plain_runs, widened, yara_hex, yara_parts, yara_rule};
use crate::pattern::{Pattern, Request, ida, native, x64dbg};

const FULL: u8 = 0xff;
const LONGEST_PATTERN: usize = 64;
const MOST_INDEXED: usize = 256 << 20;
const MOST_STARTS: usize = 2000;
const MOST_RESIZED: u32 = 4;
pub(crate) const SHOWN_RANKS: usize = 5;

type Masked = Vec<(u8, u8)>;

pub(crate) struct Piece {
    pub(crate) address: u64,
    pub(crate) bytes: Vec<(u8, u8)>,
    pub(crate) survival: f64,
    raw: Vec<u8>,
    classes: Vec<ByteClass>,
    text: String,
    left_out: Option<&'static str>,
    alternative: Option<(Masked, Masked)>,
}

impl Piece {
    pub(crate) fn alternative(&self) -> Option<&[(u8, u8)]> {
        self.alternative.as_ref().map(|(_, other)| other.as_slice())
    }

    pub(crate) fn own_bytes(&self) -> &[(u8, u8)] {
        self.alternative
            .as_ref()
            .map_or(&self.bytes, |(own, _)| own)
    }

    pub(crate) fn classes(&self) -> &[ByteClass] {
        &self.classes
    }

    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    pub(crate) fn left_out(&self) -> Option<&'static str> {
        self.left_out
    }

    pub(crate) fn raw(&self) -> &[u8] {
        &self.raw
    }
}

pub(crate) struct Made<'a> {
    pub(crate) found: &'a Found,
    pub(crate) pieces: &'a [Piece],
    pub(crate) ranking: &'a [Found],
    pub(crate) frequencies: &'a Frequencies,
    pub(crate) first: u64,
    pub(crate) profile: Profile,
    pub(crate) target: u8,
    pub(crate) module: Option<&'a str>,
    pub(crate) sizes: bool,
    pub(crate) widened_hits: Option<usize>,
}

impl Made<'_> {
    pub(crate) fn start(&self) -> u64 {
        self.pieces[self.found.start].address
    }

    pub(crate) fn used(&self) -> &[Piece] {
        &self.pieces[self.found.start..self.found.start + self.found.pieces]
    }

    pub(crate) fn parts(&self) -> Vec<Part> {
        let mut parts: Vec<Part> = Vec::new();
        for piece in self.used() {
            let alternative = piece
                .alternative
                .as_ref()
                .filter(|(own, other)| self.sizes || own.len() == other.len());
            match (alternative, parts.last_mut()) {
                (Some((own, other)), _) => parts.push(Part::Either(own.clone(), other.clone())),
                (None, Some(Part::Plain(bytes))) => bytes.extend_from_slice(&piece.bytes),
                (None, _) => parts.push(Part::Plain(piece.bytes.clone())),
            }
        }
        parts
    }
}

pub(crate) struct Found {
    pub(crate) start: usize,
    pub(crate) pieces: usize,
    pub(crate) pattern: Pattern,
    pub(crate) stability: f64,
}

impl Found {
    pub(crate) fn masked(&self) -> usize {
        self.pattern
            .bytes()
            .iter()
            .filter(|&&(_, mask)| mask != FULL)
            .count()
    }
}

pub(crate) fn pieces(
    disassembly: &Disassembly<'_>,
    selection: Selection,
    profile: Profile,
) -> Vec<Piece> {
    let program = disassembly.program();
    let mut starts = selected_instructions(disassembly, selection);
    starts.sort_unstable();
    starts.dedup();
    starts
        .into_iter()
        .filter_map(|address| piece(program, address, profile))
        .collect()
}

pub(crate) fn masked_bytes(
    program: &Program,
    address: u64,
    profile: Profile,
) -> Option<Vec<(u8, u8)>> {
    piece(program, address, profile).map(|piece| piece.own_bytes().to_vec())
}

fn piece(program: &Program, address: u64, profile: Profile) -> Option<Piece> {
    let instruction = decode(program, address)?;
    let bytes = program.image.bytes_at(address, instruction.len())?;
    let classes = classify(program, &instruction);
    let survival = survival(program, &instruction, &classes);
    let reason = left_out(&instruction, bytes);
    let masked_bytes = if reason.is_some() {
        vec![(0, 0); bytes.len()]
    } else {
        masked(bytes, &classes, profile)
    };
    let wide = program.image.bitness.bits() == 64;
    let other = reason
        .is_none()
        .then(|| alternative(bytes, &classes, profile, wide))
        .flatten();
    let merged = match &other {
        Some(other) if other.len() == masked_bytes.len() => merge(&masked_bytes, other),
        _ => masked_bytes.clone(),
    };
    let mut text = String::new();
    IntelFormatter::new().format(&instruction, &mut text);
    Some(Piece {
        address,
        bytes: merged,
        survival,
        raw: bytes.to_vec(),
        classes,
        text,
        left_out: reason,
        alternative: other.map(|other| (masked_bytes, other)),
    })
}

pub(crate) fn ranked(
    pieces: &[Piece],
    index: &PairIndex<'_>,
    frequencies: &Frequencies,
) -> Vec<Found> {
    let mut found: Vec<Found> = (0..pieces.len().min(MOST_STARTS))
        .filter(|&start| pieces[start].bytes.iter().any(|&(_, mask)| mask != 0))
        .filter_map(|start| grow(pieces, start, (index, frequencies), LONGEST_PATTERN))
        .collect();
    found.sort_by(|left, right| {
        right
            .stability
            .total_cmp(&left.stability)
            .then(left.pattern.bytes().len().cmp(&right.pattern.bytes().len()))
            .then(left.masked().cmp(&right.masked()))
    });
    found
}

fn grow(
    pieces: &[Piece],
    start: usize,
    (index, frequencies): (&PairIndex<'_>, &Frequencies),
    bound: usize,
) -> Option<Found> {
    let target = pieces[start].address;
    let mut bytes: Vec<(u8, u8)> = Vec::new();
    let mut candidates: Option<Vec<u32>> = None;
    for (count, piece) in pieces[start..].iter().enumerate() {
        let contiguous = piece.address == target + bytes.len() as u64;
        if !contiguous || bytes.len() + piece.bytes.len() > bound {
            return None;
        }
        bytes.extend_from_slice(&piece.bytes);
        candidates = narrow(index, &bytes, candidates);
        let unique = candidates
            .as_ref()
            .is_some_and(|found| found.len() == 1 && index.address(found[0]) == Some(target));
        if unique && frequencies.information(&bytes) >= frequencies.needed() {
            let used = &pieces[start..=start + count];
            let stability = used.iter().map(|piece| piece.survival).sum::<f64>()
                / f64::from(u32::try_from(used.len()).unwrap_or(1));
            return Some(Found {
                start,
                pieces: count + 1,
                pattern: Pattern { bytes },
                stability,
            });
        }
    }
    None
}

pub(crate) fn narrow(
    index: &PairIndex<'_>,
    bytes: &[(u8, u8)],
    candidates: Option<Vec<u32>>,
) -> Option<Vec<u32>> {
    let seeds = candidates.or_else(|| seed(index, bytes))?;
    let kept = seeds
        .into_iter()
        .filter(|&start| {
            index.window(start, bytes.len()).is_some_and(|window| {
                window
                    .iter()
                    .zip(bytes)
                    .all(|(&byte, &(value, mask))| (byte ^ value) & mask == 0)
            })
        })
        .collect();
    Some(kept)
}

fn seed(index: &PairIndex<'_>, bytes: &[(u8, u8)]) -> Option<Vec<u32>> {
    let (offset, positions) = bytes
        .windows(2)
        .enumerate()
        .filter(|(_, pair)| pair[0].1 == FULL && pair[1].1 == FULL)
        .map(|(offset, pair)| (offset, index.positions(pair[0].0, pair[1].0)))
        .min_by_key(|(_, positions)| positions.len())?;
    let shift = u32::try_from(offset).ok()?;
    Some(
        positions
            .iter()
            .filter_map(|&position| position.checked_sub(shift))
            .collect(),
    )
}

pub(crate) fn make_text(
    disassembly: &Disassembly<'_>,
    selection: Selection,
    profile: Profile,
    request: &Request<'_>,
) -> Result<String, String> {
    let program = disassembly.program();
    let slices = code_slices(program);
    let total: usize = slices.iter().map(|(_, bytes)| bytes.len()).sum();
    if total > MOST_INDEXED {
        return Err(format!(
            "{total} bytes of code is more than the 256 MB the pattern index holds"
        ));
    }
    let index = PairIndex::new(&slices).ok_or("the code is too large to index")?;
    let pieces = pieces(disassembly, selection, profile);
    let first = pieces
        .first()
        .map(|piece| piece.address)
        .ok_or("the selection holds no code")?;
    let frequencies = Frequencies::of(&slices);
    let ranking = ranked(&pieces, &index, &frequencies);
    let target = clamav_target(magic(request.own));
    let module = request.own.file_name().and_then(|name| name.to_str());
    let Some(found) = ranking.first() else {
        if let Some(split) = two_runs(&pieces, &index, &frequencies) {
            return Ok(plain_or_json(split_text(&split, target), request.json));
        }
        return Ok(plain_or_json(
            no_pattern(&frequencies, profile),
            request.json,
        ));
    };
    if let Some(form) = request.form {
        return Ok(snippet(&found.pattern, form));
    }
    let mut extras = data_anchors(disassembly, selection, &index);
    extras.push_str(&requested_text(program, (&ranking, &pieces), request)?);
    let made = Made {
        found,
        pieces: &pieces,
        ranking: &ranking,
        frequencies: &frequencies,
        first,
        profile,
        target,
        module,
        sizes: sizes_hold(&pieces[found.start..found.start + found.pieces], &index),
        widened_hits: narrow(&index, &widened(found.pattern.bytes()), None).map(|hits| hits.len()),
    };
    if request.json {
        return Ok(made_json(&made, &extras));
    }
    let mut text = summary(&made);
    text.push_str(&explain(made.used(), made.sizes));
    text.push_str(&rank_table(&ranking, &pieces, &frequencies));
    text.push_str(&extras);
    Ok(text)
}

fn no_pattern(frequencies: &Frequencies, profile: Profile) -> String {
    format!(
        "no pattern of up to {LONGEST_PATTERN} bytes matches only this code with the {:.1} bits of information this file needs, under the {} profile\n",
        frequencies.needed(),
        profile.name()
    )
}

fn summary(made: &Made<'_>) -> String {
    let Made {
        found,
        first,
        profile,
        target,
        frequencies,
        ..
    } = *made;
    let start = made.start();
    let mut text = String::new();
    let _ = writeln!(
        text,
        "pattern  {}\nstart    {start:#x}, {} bytes after the first instruction at {first:#x}\nlength   {} bytes, {} instructions, {} profile, 1 match",
        native(&found.pattern),
        start - first,
        found.pattern.bytes().len(),
        found.pieces,
        profile.name()
    );
    let widened = Pattern {
        bytes: widened(found.pattern.bytes()),
    };
    for (name, form, wider) in [
        ("ida", ida(&found.pattern), ida(&widened)),
        ("x64dbg", x64dbg(&found.pattern), x64dbg(&widened)),
    ] {
        let hits = made.widened_hits.map_or_else(
            || "matches not counted".to_string(),
            |hits| counted_noun(u64::try_from(hits).unwrap_or(u64::MAX), "match", "matches"),
        );
        let shown = form
            .or_else(|| {
                wider.map(|form| format!("{form}  (bit masks widened to whole bytes, {hits})"))
            })
            .unwrap_or_else(|| "not expressible: a mask this form cannot write".to_string());
        let _ = writeln!(text, "{name:<8} {shown}");
    }
    let _ = writeln!(text, "{}", frequencies.describe(found.pattern.bytes()));
    let _ = writeln!(text, "\nyara rule");
    let name = format!("kestro_{start:x}");
    let parts = made.parts();
    text.push_str(&yara_rule(&yara_parts(&parts), &name));
    text.push_str(&atom_text(&plain_runs(&parts)));
    let clamav = clamav_parts(&parts).map_or_else(
        || NOT_CLAMAV.to_string(),
        |body| format!("{name}:{target}:*:{body}"),
    );
    let _ = writeln!(text, "clamav   {clamav}");
    let _ = writeln!(text, "\ncheat engine script");
    text.push_str(&cheat_engine(&found.pattern, &name, made.module));
    text
}

fn requested_text(
    program: &Program,
    (ranking, pieces): (&[Found], &[Piece]),
    request: &Request<'_>,
) -> Result<String, String> {
    let mut text = String::new();
    if !request.against.is_empty() {
        text.push_str(&against_text(program, (ranking, pieces), request.against)?);
    }
    if let (Some(dir), Some(top)) = (request.corpus, ranking.first()) {
        text.push_str(&corpus_text(&top.pattern, dir, request.own)?);
    }
    Ok(text)
}

fn rank_table(ranking: &[Found], pieces: &[Piece], frequencies: &Frequencies) -> String {
    let mut text = String::new();
    let _ = writeln!(text, "\nrank  stability  bytes  masked  bits   start");
    for (rank, other) in ranking.iter().take(SHOWN_RANKS).enumerate() {
        let _ = writeln!(
            text,
            "{:<4}  {:<9.2}  {:<5}  {:<6}  {:<5.1}  {:#x}  {}",
            rank + 1,
            other.stability,
            other.pattern.bytes().len(),
            other.masked(),
            frequencies.information(other.pattern.bytes()),
            pieces[other.start].address,
            native(&other.pattern)
        );
    }
    text
}

fn explain(used: &[Piece], sizes: bool) -> String {
    let mut text = String::from("\nwhy each byte is kept or masked\n");
    for piece in used {
        let raw: Vec<String> = piece.raw.iter().map(|byte| format!("{byte:02X}")).collect();
        let kept = native(&Pattern {
            bytes: piece.bytes.clone(),
        });
        let _ = writeln!(
            text,
            "{:#x}  {:<32}  {kept:<32}  {}",
            piece.address,
            raw.join(" "),
            piece.text
        );
        if let Some(reason) = piece.left_out {
            let _ = writeln!(
                text,
                "          all bytes free: {reason}, left out of patterns"
            );
            continue;
        }
        for (first, last, class) in masked_runs(piece) {
            let _ = writeln!(
                text,
                "          bytes {first}..{last} masked: {}",
                reason(class)
            );
        }
        if let Some((own, other)) = &piece.alternative {
            text.push_str(&twin_line(own, other, sizes));
        }
    }
    text
}

fn twin_line(own: &[(u8, u8)], other: &[(u8, u8)], sizes: bool) -> String {
    let how = if own.len() == other.len() {
        "with the operands swapped; bits that differ are masked; YARA and ClamAV list both"
    } else if sizes {
        "as a branch of the other size; YARA and ClamAV list both"
    } else {
        "as a branch of the other size, but that form also matches elsewhere, so YARA and ClamAV keep this size"
    };
    format!("          also encoded as {} {how}\n", yara_hex(other))
}

fn sizes_hold(used: &[Piece], index: &PairIndex<'_>) -> bool {
    let resized: Vec<usize> = (0..used.len())
        .filter(|&at| {
            used[at]
                .alternative
                .as_ref()
                .is_some_and(|(own, other)| own.len() != other.len())
        })
        .collect();
    if resized.is_empty() {
        return true;
    }
    let Some(combinations) = u32::try_from(resized.len())
        .ok()
        .filter(|&count| count <= MOST_RESIZED)
        .map(|count| 1u32 << count)
    else {
        return false;
    };
    (1..combinations).all(|chosen| {
        let bytes: Vec<(u8, u8)> = used
            .iter()
            .enumerate()
            .flat_map(|(at, piece)| {
                let flip = resized
                    .iter()
                    .position(|&other| other == at)
                    .is_some_and(|bit| chosen >> bit & 1 == 1);
                match (&piece.alternative, flip) {
                    (Some((_, other)), true) => other.clone(),
                    _ => piece.bytes.clone(),
                }
            })
            .collect();
        narrow(index, &bytes, None).is_some_and(|found| found.is_empty())
    })
}

pub(crate) fn masked_runs(piece: &Piece) -> Vec<(usize, usize, ByteClass)> {
    let mut runs: Vec<(usize, usize, ByteClass)> = Vec::new();
    for (offset, (&(_, mask), &class)) in piece.own_bytes().iter().zip(&piece.classes).enumerate() {
        if mask == FULL {
            continue;
        }
        match runs.last_mut() {
            Some(run) if run.2 == class && run.1 + 1 == offset => run.1 = offset,
            _ => runs.push((offset, offset, class)),
        }
    }
    runs
}

pub(crate) fn reason(class: ByteClass) -> &'static str {
    match class {
        ByteClass::Branch => "branch displacement, changes whenever code moves",
        ByteClass::RipRelative => "RIP-relative displacement, changes when code or data moves",
        ByteClass::Relocated => "relocated by the loader",
        ByteClass::Address => "absolute address, changes with the image base or layout",
        ByteClass::ImportSlot => "address of an import slot, changes with the import table",
        ByteClass::Stack => "stack offset, changes with the frame layout",
        ByteClass::FrameSize => "frame size, changes with the locals",
        ByteClass::StructWide => "32 bit struct offset, changes with the struct layout",
        ByteClass::Register => "register field, changes with register allocation",
        ByteClass::Opcode | ByteClass::StructSmall | ByteClass::Immediate => "kept by this profile",
    }
}
