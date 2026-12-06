use std::fmt::Write as _;

use crate::loader::Program;
use crate::pattern::Pattern;
use crate::pattern::index::PairIndex;
use crate::pattern::score::Frequencies;

const FULL: u8 = 0xff;
const MOST_HITS: usize = 1_000_000;
const MOST_INDEXED: usize = 32 << 20;

struct Anchors {
    first: (usize, u8),
    second: Option<(usize, u8)>,
}

pub(crate) fn find(program: &Program, pattern: &Pattern) -> Vec<u64> {
    let slices = code_slices(program);
    let total: usize = slices.iter().map(|(_, bytes)| bytes.len()).sum();
    let indexed = (total <= MOST_INDEXED)
        .then(|| PairIndex::new(&slices))
        .flatten()
        .and_then(|index| indexed_hits(&index, pattern));
    let mut hits = indexed.unwrap_or_else(|| anchored_hits(pattern, &slices));
    hits.truncate(MOST_HITS);
    hits
}

pub(crate) fn find_many(program: &Program, patterns: &[&Pattern]) -> Vec<Vec<u64>> {
    let slices = code_slices(program);
    let total: usize = slices.iter().map(|(_, bytes)| bytes.len()).sum();
    let index = (total <= MOST_INDEXED)
        .then(|| PairIndex::new(&slices))
        .flatten();
    patterns
        .iter()
        .map(|pattern| {
            let mut hits = index
                .as_ref()
                .and_then(|index| indexed_hits(index, pattern))
                .unwrap_or_else(|| anchored_hits(pattern, &slices));
            hits.truncate(MOST_HITS);
            hits
        })
        .collect()
}

pub(crate) fn find_unindexed(program: &Program, pattern: &Pattern) -> Vec<u64> {
    let mut hits = anchored_hits(pattern, &code_slices(program));
    hits.truncate(MOST_HITS);
    hits
}

pub(crate) fn scan_text(program: &Program, pattern: &Pattern) -> String {
    let image = &program.image;
    let slices = code_slices(program);
    let hits = find(program, pattern);
    let mut text = String::new();
    for &address in &hits {
        let rva = address.wrapping_sub(image.base);
        let offset = image
            .file_offset(address)
            .map_or_else(|| "-".to_string(), |offset| format!("{offset:#x}"));
        let _ = writeln!(text, "{address:#x}  rva {rva:#x}  file {offset}");
    }
    let regions = slices.len();
    let _ = writeln!(text, "{} hits in {regions} code regions", hits.len());
    let _ = writeln!(
        text,
        "{}",
        Frequencies::of(&slices).describe(pattern.bytes())
    );
    text
}

fn anchored_hits(pattern: &Pattern, slices: &[(u64, &[u8])]) -> Vec<u64> {
    let anchors = anchors(pattern, slices);
    let mut hits = Vec::new();
    for &(start, bytes) in slices {
        let found = match &anchors {
            Some(anchors) => anchored(bytes, pattern, anchors),
            None => naive(bytes, pattern),
        };
        hits.extend(found.into_iter().map(|offset| start + offset as u64));
        if hits.len() >= MOST_HITS {
            break;
        }
    }
    hits
}

fn indexed_hits(index: &PairIndex<'_>, pattern: &Pattern) -> Option<Vec<u64>> {
    let bytes = pattern.bytes();
    let (offset, positions) = bytes
        .windows(2)
        .enumerate()
        .filter(|(_, pair)| pair[0].1 == FULL && pair[1].1 == FULL)
        .map(|(offset, pair)| (offset, index.positions(pair[0].0, pair[1].0)))
        .min_by_key(|(_, positions)| positions.len())?;
    let shift = u32::try_from(offset).ok()?;
    let hits = positions
        .iter()
        .filter_map(|&position| position.checked_sub(shift))
        .filter(|&start| {
            index
                .window(start, bytes.len())
                .is_some_and(|window| matches(window, pattern))
        })
        .filter_map(|start| index.address(start))
        .take(MOST_HITS)
        .collect();
    Some(hits)
}

pub(crate) fn code_slices(program: &Program) -> Vec<(u64, &[u8])> {
    let image = &program.image;
    image
        .regions()
        .iter()
        .filter(|region| region.code)
        .filter_map(|region| {
            let bytes = image.bytes_from(region.start)?;
            let len = usize::try_from(region.end - region.start).ok()?;
            Some((region.start, &bytes[..bytes.len().min(len)]))
        })
        .collect()
}

fn anchors(pattern: &Pattern, slices: &[(u64, &[u8])]) -> Option<Anchors> {
    let mut counts = [0u64; 256];
    for &(_, bytes) in slices {
        for &byte in bytes {
            counts[usize::from(byte)] += 1;
        }
    }
    let fixed: Vec<(usize, u8)> = pattern
        .bytes()
        .iter()
        .enumerate()
        .filter(|(_, (_, mask))| *mask == FULL)
        .map(|(index, &(value, _))| (index, value))
        .collect();
    let count = |value: u8| counts[usize::from(value)];
    let first = *fixed.iter().min_by_key(|&&(_, value)| count(value))?;
    let second = fixed
        .iter()
        .filter(|&&(index, _)| index != first.0)
        .min_by_key(|&&(_, value)| count(value))
        .copied();
    Some(Anchors { first, second })
}

fn anchored(bytes: &[u8], pattern: &Pattern, anchors: &Anchors) -> Vec<usize> {
    let (index, value) = anchors.first;
    let len = pattern.bytes().len();
    let mut found = Vec::new();
    let mut from = index;
    while let Some(step) = bytes
        .get(from..)
        .and_then(|rest| rest.iter().position(|&byte| byte == value))
    {
        let at = from + step;
        from = at + 1;
        let start = at - index;
        if start + len > bytes.len() {
            break;
        }
        let second = anchors
            .second
            .is_none_or(|(other, expected)| bytes[start + other] == expected);
        if second && matches(&bytes[start..start + len], pattern) {
            found.push(start);
        }
    }
    found
}

fn naive(bytes: &[u8], pattern: &Pattern) -> Vec<usize> {
    let len = pattern.bytes().len();
    (0..bytes.len().saturating_sub(len.saturating_sub(1)))
        .filter(|&start| matches(&bytes[start..start + len], pattern))
        .collect()
}

fn matches(window: &[u8], pattern: &Pattern) -> bool {
    window
        .iter()
        .zip(pattern.bytes())
        .all(|(&byte, &(value, mask))| (byte ^ value) & mask == 0)
}
