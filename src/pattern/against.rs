use std::fmt::Write as _;
use std::path::PathBuf;

use crate::loader::Program;
use crate::pattern::maker::{Found, Piece};
use crate::pattern::scan::find;
use crate::pattern::{Pattern, native};

const SHOWN_FIXED: usize = 8;

pub(crate) fn against_text(
    program: &Program,
    (ranking, pieces): (&[Found], &[Piece]),
    files: &[PathBuf],
) -> Result<String, String> {
    let Some(top) = ranking.first() else {
        return Ok(String::new());
    };
    let start = pieces[top.start].address;
    let length = top.pattern.bytes().len();
    let here = program
        .image
        .bytes_at(start, length)
        .ok_or("the pattern's own bytes are not mapped")?
        .to_vec();
    let runner = ranking
        .get(1)
        .map(|found| (pieces[found.start].address, &found.pattern));
    let mut text = String::from("\nagainst other builds\n");
    let mut changed = vec![false; length];
    let mut missed = 0;
    for file in files {
        let other = crate::loader::load(file, None, false)?;
        let hits = find(&other, &top.pattern);
        let name = file.display();
        let [hit] = hits.as_slice() else {
            let _ = writeln!(text, "{name}: {} matches", hits.len());
            missed += 1;
            continue;
        };
        let there = other.image.bytes_at(*hit, length).unwrap_or_default();
        for (offset, slot) in changed.iter_mut().enumerate() {
            *slot |= here.get(offset) != there.get(offset);
        }
        let _ = writeln!(text, "{name}: one match at {hit:#x}");
        let delta = hit.wrapping_sub(start);
        text.push_str(&function_diff(&other, pieces, delta));
        if let Some(runner) = runner {
            text.push_str(&runner_verdict(&other, (start, *hit), runner));
        }
    }
    text.push_str(&across_builds(
        &top.pattern,
        &changed,
        (missed, files.len()),
    ));
    Ok(text)
}

fn across_builds(pattern: &Pattern, changed: &[bool], (missed, builds): (usize, usize)) -> String {
    if missed > 0 {
        return format!("across builds none: {missed} of {builds} builds have no single match\n");
    }
    let merged = Pattern {
        bytes: pattern
            .bytes()
            .iter()
            .zip(changed)
            .map(|(&(value, mask), &differs)| if differs { (0, 0) } else { (value, mask) })
            .collect(),
    };
    format!("across builds {}\n", native(&merged))
}

fn runner_breaks(
    other: &Program,
    (start, hit): (u64, u64),
    (runner_start, runner): (u64, &Pattern),
) -> Vec<usize> {
    let Some(place) = hit.checked_add_signed(runner_start.wrapping_sub(start).cast_signed()) else {
        return Vec::new();
    };
    let there = other
        .image
        .bytes_at(place, runner.bytes().len())
        .unwrap_or_default();
    runner
        .bytes()
        .iter()
        .enumerate()
        .filter(|&(offset, &(value, mask))| {
            mask != 0
                && there
                    .get(offset)
                    .is_none_or(|&byte| (byte ^ value) & mask != 0)
        })
        .map(|(offset, _)| offset)
        .collect()
}

fn runner_verdict(other: &Program, places: (u64, u64), runner: (u64, &Pattern)) -> String {
    let broken = runner_breaks(other, places, runner);
    if broken.is_empty() {
        return "  the runner-up still matches there\n".to_string();
    }
    format!(
        "  the runner-up would break there at offsets {}\n",
        offsets(&broken)
    )
}

fn offsets(list: &[usize]) -> String {
    if list.is_empty() {
        return "none".to_string();
    }
    let shown: Vec<String> = list.iter().map(usize::to_string).collect();
    shown.join(" ")
}

fn function_diff(other: &Program, pieces: &[Piece], delta: u64) -> String {
    let differences: Vec<(u64, u8)> = pieces
        .iter()
        .flat_map(|piece| {
            let place = piece.address.wrapping_add(delta);
            let there = other
                .image
                .bytes_at(place, piece.raw().len())
                .unwrap_or_default();
            differing_bytes(piece, there)
        })
        .collect();
    let masked = differences
        .iter()
        .filter(|&&(_, mask)| mask != 0xff)
        .count();
    let fixed: Vec<u64> = differences
        .iter()
        .filter(|&&(_, mask)| mask == 0xff)
        .map(|&(address, _)| address)
        .collect();
    let shown: Vec<String> = fixed
        .iter()
        .take(SHOWN_FIXED)
        .map(|address| format!("{address:#x}"))
        .collect();
    let fixed_text = if fixed.is_empty() {
        "none".to_string()
    } else {
        shown.join(" ")
    };
    format!(
        "  the function there differs in {masked} masked bytes; fixed bytes that differ: {fixed_text}\n"
    )
}

fn differing_bytes(piece: &Piece, there: &[u8]) -> Vec<(u64, u8)> {
    piece
        .raw()
        .iter()
        .zip(&piece.bytes)
        .enumerate()
        .filter(|&(offset, (&byte, _))| there.get(offset) != Some(&byte))
        .map(|(offset, (_, &(_, mask)))| (piece.address + offset as u64, mask))
        .collect()
}
