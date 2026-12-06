use std::fmt::Write as _;

use crate::pattern::exports::{NOT_CLAMAV, clamav_split};
use crate::pattern::index::PairIndex;
use crate::pattern::maker::Piece;
use crate::pattern::score::Frequencies;
use crate::pattern::yara::{atom_text, yara_hex};

const LONGEST_RUN: usize = 3;
const MOST_GAP: u64 = 256;
const SLACK: u64 = 8;
const LEAST_RUN_BITS: f64 = 12.0;
const MOST_RUNS: usize = 600;

#[derive(Clone)]
struct Run {
    start: u64,
    bytes: Vec<(u8, u8)>,
    seeds: Vec<u32>,
}

pub(crate) struct Split {
    first: Run,
    second: Run,
    gap: u64,
}

pub(crate) fn two_runs(
    pieces: &[Piece],
    index: &PairIndex<'_>,
    frequencies: &Frequencies,
) -> Option<Split> {
    let runs: Vec<Run> = (0..pieces.len())
        .flat_map(|start| (1..=LONGEST_RUN).filter_map(move |count| run(pieces, start, count)))
        .filter(|run| frequencies.information(&run.bytes) >= LEAST_RUN_BITS)
        .take(MOST_RUNS)
        .filter_map(|run| seeded(run, index))
        .collect();
    let needed = frequencies.needed();
    let mut best: Option<(usize, Split)> = None;
    for first in &runs {
        let bound = best.as_ref().map_or(usize::MAX, |(length, _)| *length);
        if let Some(found) = best_partner(first, &runs, (frequencies, needed), bound) {
            best = Some(found);
        }
    }
    best.map(|(_, split)| split)
}

fn best_partner(
    first: &Run,
    runs: &[Run],
    (frequencies, needed): (&Frequencies, f64),
    bound: usize,
) -> Option<(usize, Split)> {
    let mut best: Option<(usize, Split)> = None;
    for second in runs.iter().filter(|second| fits(first, second)) {
        let total = first.bytes.len() + second.bytes.len();
        let shorter = total < best.as_ref().map_or(bound, |(length, _)| *length);
        let bits = frequencies.information(&first.bytes) + frequencies.information(&second.bytes);
        if shorter && bits >= needed && unique(first, second) {
            let gap = second.start - first.start - first.bytes.len() as u64;
            let split = Split {
                first: first.clone(),
                second: second.clone(),
                gap,
            };
            best = Some((total, split));
        }
    }
    best
}

fn run(pieces: &[Piece], start: usize, count: usize) -> Option<Run> {
    let used = pieces.get(start..start + count)?;
    let mut bytes = Vec::new();
    for piece in used {
        if piece.address != used[0].address + bytes.len() as u64 {
            return None;
        }
        bytes.extend_from_slice(&piece.bytes);
    }
    Some(Run {
        start: used[0].address,
        bytes,
        seeds: Vec::new(),
    })
}

fn seeded(mut run: Run, index: &PairIndex<'_>) -> Option<Run> {
    let (offset, positions) = run
        .bytes
        .windows(2)
        .enumerate()
        .filter(|(_, pair)| pair[0].1 == 0xff && pair[1].1 == 0xff)
        .map(|(offset, pair)| (offset, index.positions(pair[0].0, pair[1].0)))
        .min_by_key(|(_, positions)| positions.len())?;
    let shift = u32::try_from(offset).ok()?;
    run.seeds = positions
        .iter()
        .filter_map(|&position| position.checked_sub(shift))
        .filter(|&start| matches_at(index, start, &run.bytes))
        .collect();
    Some(run)
}

fn matches_at(index: &PairIndex<'_>, start: u32, bytes: &[(u8, u8)]) -> bool {
    index.window(start, bytes.len()).is_some_and(|window| {
        window
            .iter()
            .zip(bytes)
            .all(|(&byte, &(value, mask))| (byte ^ value) & mask == 0)
    })
}

fn fits(first: &Run, second: &Run) -> bool {
    let end = first.start + first.bytes.len() as u64;
    second.start > end && second.start - end <= MOST_GAP
}

fn unique(first: &Run, second: &Run) -> bool {
    let gap = second.start - first.start - first.bytes.len() as u64;
    let lowest = gap.saturating_sub(SLACK);
    let found = first
        .seeds
        .iter()
        .filter(|&&start| {
            let end = u64::from(start) + first.bytes.len() as u64;
            (lowest..=gap + SLACK).any(|distance| {
                u32::try_from(end + distance)
                    .is_ok_and(|position| second.seeds.binary_search(&position).is_ok())
            })
        })
        .count();
    found == 1
}

pub(crate) fn split_text(split: &Split, target: u8) -> String {
    let lowest = split.gap.saturating_sub(SLACK);
    let mut text = String::new();
    let _ = writeln!(
        text,
        "no single run is unique; two runs with a gap are\nyara     {{ {} [{lowest}-{}] {} }}\nruns     {:#x} and {:#x}, {} bytes apart in this file",
        yara_hex(&split.first.bytes),
        split.gap + SLACK,
        yara_hex(&split.second.bytes),
        split.first.start,
        split.second.start,
        split.gap
    );
    text.push_str(&atom_text(&[&split.first.bytes, &split.second.bytes]));
    let jump = (lowest, split.gap + SLACK);
    let clamav = clamav_split(&split.first.bytes, jump, &split.second.bytes).map_or_else(
        || NOT_CLAMAV.to_string(),
        |body| format!("kestro_{:x}:{target}:*:{body}", split.first.start),
    );
    let _ = writeln!(text, "clamav   {clamav}");
    text
}
