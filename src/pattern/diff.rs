use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::hash::Hash;

use crate::analysis::{Disassembly, Function, NameSource, Selection};
use crate::output::{SCHEMA, json_quoted};
use crate::pattern::classes::selected_instructions;
use crate::pattern::maker::masked_bytes;
use crate::pattern::profiles::Profile;

const SHORTEST_CODE: usize = 8;
const MOST_GAP_PAIRS: usize = 4096;

type Placed = (u64, Vec<(u8, u8)>);
type Gap<'g> = &'g [(u64, usize)];

struct Side<'p> {
    functions: Vec<Function<'p>>,
    code: Vec<Vec<(u8, u8)>>,
}

#[derive(Default)]
struct Report {
    changed: Vec<(usize, usize)>,
    renamed: Vec<(usize, usize)>,
    same: usize,
    removed: Vec<usize>,
    added: Vec<usize>,
}

pub(crate) fn diff_text(
    old: &Disassembly<'_>,
    new: &Disassembly<'_>,
    files: (&str, &str),
    json: bool,
) -> String {
    let (old, new) = (side(old), side(new));
    let report = compare(&old, &new);
    if json {
        diff_json(&old, &new, &report, files)
    } else {
        diff_plain(&old, &new, &report, files)
    }
}

fn side<'p>(disassembly: &Disassembly<'p>) -> Side<'p> {
    let functions = disassembly.functions();
    let slots: HashMap<u64, usize> = functions
        .iter()
        .enumerate()
        .map(|(index, function)| (function.address, index))
        .collect();
    let program = disassembly.program();
    let mut found: Vec<Vec<Placed>> = vec![Vec::new(); functions.len()];
    for address in selected_instructions(disassembly, Selection::Everything) {
        let owner = disassembly.owner_entry(address);
        let Some(&slot) = owner.and_then(|entry| slots.get(&entry)) else {
            continue;
        };
        if let Some(bytes) = masked_bytes(program, address, Profile::Normal) {
            found[slot].push((address, bytes));
        }
    }
    let code = found
        .into_iter()
        .map(|mut pieces| {
            pieces.sort_unstable_by_key(|piece| piece.0);
            pieces.dedup_by_key(|piece| piece.0);
            pieces.into_iter().flat_map(|piece| piece.1).collect()
        })
        .collect();
    Side { functions, code }
}

fn real_name(function: &Function<'_>) -> Option<String> {
    (function.source != NameSource::Generated).then(|| function.name.to_string())
}

fn unique<K: Hash + Eq>(keys: impl Iterator<Item = (K, usize)>) -> HashMap<K, Option<usize>> {
    let mut found: HashMap<K, Option<usize>> = HashMap::new();
    for (key, index) in keys {
        found
            .entry(key)
            .and_modify(|slot| *slot = None)
            .or_insert(Some(index));
    }
    found
}

fn paired<K: Hash + Eq>(
    old: &HashMap<K, Option<usize>>,
    new: &HashMap<K, Option<usize>>,
) -> Vec<(usize, usize)> {
    let mut pairs: Vec<(usize, usize)> = old
        .iter()
        .filter_map(|(key, &slot)| Some((slot?, (*new.get(key)?)?)))
        .collect();
    pairs.sort_unstable();
    pairs
}

fn named(side: &Side<'_>) -> HashMap<String, Option<usize>> {
    unique(
        side.functions
            .iter()
            .enumerate()
            .filter_map(|(index, function)| Some((real_name(function)?, index))),
    )
}

fn by_code<'s>(
    side: &'s Side<'_>,
    taken: &HashSet<usize>,
) -> HashMap<&'s [(u8, u8)], Option<usize>> {
    unique(
        side.code
            .iter()
            .enumerate()
            .filter(|(index, code)| !taken.contains(index) && code.len() >= SHORTEST_CODE)
            .map(|(index, code)| (code.as_slice(), index)),
    )
}

fn compare(old: &Side<'_>, new: &Side<'_>) -> Report {
    let mut report = Report::default();
    let by_name = paired(&named(old), &named(new));
    for &(before, after) in &by_name {
        if old.code[before] == new.code[after] {
            report.same += 1;
        } else {
            report.changed.push((before, after));
        }
    }
    let mut old_done: HashSet<usize> = by_name.iter().map(|pair| pair.0).collect();
    let mut new_done: HashSet<usize> = by_name.iter().map(|pair| pair.1).collect();
    let by_body = paired(&by_code(old, &old_done), &by_code(new, &new_done));
    take_code_pairs(
        &mut report,
        &by_body,
        (old, new),
        (&mut old_done, &mut new_done),
    );
    let in_order = by_order(groups(old, &old_done), &groups(new, &new_done));
    take_code_pairs(
        &mut report,
        &in_order,
        (old, new),
        (&mut old_done, &mut new_done),
    );
    let anchors = [by_name, by_body, in_order]
        .concat()
        .into_iter()
        .map(|(before, after)| (old.functions[before].address, new.functions[after].address))
        .collect();
    for (before, after) in aligned_pairs((old, new), anchors, (&old_done, &new_done)) {
        old_done.insert(before);
        new_done.insert(after);
        report.changed.push((before, after));
    }
    report.changed.sort_unstable();
    report.removed = (0..old.functions.len())
        .filter(|index| !old_done.contains(index))
        .collect();
    report.added = (0..new.functions.len())
        .filter(|index| !new_done.contains(index))
        .collect();
    report
}

fn ordered_anchors(mut anchors: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    anchors.sort_unstable();
    let mut tails: Vec<usize> = Vec::new();
    let mut before: Vec<Option<usize>> = vec![None; anchors.len()];
    for (at, &(_, new)) in anchors.iter().enumerate() {
        let length = tails.partition_point(|&tail| anchors[tail].1 < new);
        before[at] = length.checked_sub(1).map(|shorter| tails[shorter]);
        if length == tails.len() {
            tails.push(at);
        } else {
            tails[length] = at;
        }
    }
    let mut chain = Vec::new();
    let mut next = tails.last().copied();
    while let Some(at) = next {
        chain.push(anchors[at]);
        next = before[at];
    }
    chain.reverse();
    chain
}

fn left_over(side: &Side<'_>, done: &HashSet<usize>) -> Vec<(u64, usize)> {
    let mut left: Vec<(u64, usize)> = (0..side.functions.len())
        .filter(|index| !done.contains(index))
        .map(|index| (side.functions[index].address, index))
        .collect();
    left.sort_unstable();
    left
}

fn aligned_pairs(
    (old, new): (&Side<'_>, &Side<'_>),
    anchors: Vec<(u64, u64)>,
    (old_done, new_done): (&HashSet<usize>, &HashSet<usize>),
) -> Vec<(usize, usize)> {
    let (old_left, new_left) = (left_over(old, old_done), left_over(new, new_done));
    let mut chain = ordered_anchors(anchors);
    chain.push((u64::MAX, u64::MAX));
    let (mut old_from, mut new_from) = (0, 0);
    let mut pairs = Vec::new();
    for (old_end, new_end) in chain {
        let old_to = old_left
            .partition_point(|left| left.0 < old_end)
            .max(old_from);
        let new_to = new_left
            .partition_point(|left| left.0 < new_end)
            .max(new_from);
        let gaps = (&old_left[old_from..old_to], &new_left[new_from..new_to]);
        pairs.extend(gap_pairs((old, new), gaps));
        (old_from, new_from) = (old_to, new_to);
    }
    pairs
}

fn shingles(code: &[(u8, u8)]) -> HashSet<u64> {
    code.windows(4)
        .map(|window| {
            window.iter().fold(0, |key, &(value, mask)| {
                key << 16 | u64::from(value) << 8 | u64::from(mask)
            })
        })
        .collect()
}

fn shingled(side: &Side<'_>, gap: Gap<'_>) -> Vec<(usize, HashSet<u64>)> {
    gap.iter()
        .filter(|&&(_, index)| side.code[index].len() >= SHORTEST_CODE)
        .map(|&(_, index)| (index, shingles(&side.code[index])))
        .collect()
}

fn similarity(old: &HashSet<u64>, new: &HashSet<u64>) -> Option<(usize, usize)> {
    let shared = old.intersection(new).count();
    let union = old.len() + new.len() - shared;
    (shared > 0 && 2 * shared >= union).then_some((shared, union))
}

fn gap_pairs(
    (old, new): (&Side<'_>, &Side<'_>),
    (old_gap, new_gap): (Gap<'_>, Gap<'_>),
) -> Vec<(usize, usize)> {
    if old_gap.len() * new_gap.len() > MOST_GAP_PAIRS {
        return Vec::new();
    }
    let (before, after) = (shingled(old, old_gap), shingled(new, new_gap));
    let mut scored: Vec<(usize, usize, usize, usize)> = before
        .iter()
        .flat_map(|(old_index, old_set)| {
            after.iter().filter_map(move |(new_index, new_set)| {
                let (shared, union) = similarity(old_set, new_set)?;
                Some((shared, union, *old_index, *new_index))
            })
        })
        .collect();
    scored.sort_unstable_by(|left, right| {
        (right.0 * left.1)
            .cmp(&(left.0 * right.1))
            .then((left.2, left.3).cmp(&(right.2, right.3)))
    });
    let (mut old_taken, mut new_taken) = (HashSet::new(), HashSet::new());
    scored
        .into_iter()
        .filter(|&(_, _, before, after)| {
            let free = !old_taken.contains(&before) && !new_taken.contains(&after);
            if free {
                old_taken.insert(before);
                new_taken.insert(after);
            }
            free
        })
        .map(|(_, _, before, after)| (before, after))
        .collect()
}

fn take_code_pairs(
    report: &mut Report,
    pairs: &[(usize, usize)],
    (old, new): (&Side<'_>, &Side<'_>),
    (old_done, new_done): (&mut HashSet<usize>, &mut HashSet<usize>),
) {
    for &(before, after) in pairs {
        old_done.insert(before);
        new_done.insert(after);
        let names = (
            real_name(&old.functions[before]),
            real_name(&new.functions[after]),
        );
        if (names.0.is_some() || names.1.is_some()) && names.0 != names.1 {
            report.renamed.push((before, after));
        } else {
            report.same += 1;
        }
    }
}

fn groups<'s>(side: &'s Side<'_>, done: &HashSet<usize>) -> HashMap<&'s [(u8, u8)], Vec<usize>> {
    let mut groups: HashMap<&[(u8, u8)], Vec<usize>> = HashMap::new();
    for (index, code) in side.code.iter().enumerate() {
        if !done.contains(&index) && !code.is_empty() {
            groups.entry(code.as_slice()).or_default().push(index);
        }
    }
    groups
}

fn by_order(
    old: HashMap<&[(u8, u8)], Vec<usize>>,
    new: &HashMap<&[(u8, u8)], Vec<usize>>,
) -> Vec<(usize, usize)> {
    let mut pairs: Vec<(usize, usize)> = old
        .into_iter()
        .filter_map(|(code, before)| {
            let after = new.get(code)?;
            (before.len() == after.len()).then(|| before.into_iter().zip(after.iter().copied()))
        })
        .flatten()
        .collect();
    pairs.sort_unstable();
    pairs
}

fn diff_plain(old: &Side<'_>, new: &Side<'_>, report: &Report, files: (&str, &str)) -> String {
    let mut text = format!(
        "old      {}, {} functions\nnew      {}, {} functions\n",
        files.0,
        old.functions.len(),
        files.1,
        new.functions.len()
    );
    for &(before, after) in &report.changed {
        let (was, is) = (&old.functions[before], &new.functions[after]);
        let _ = writeln!(
            text,
            "changed  {:#x}  {:#x}  {}  ({} -> {} bytes)",
            was.address, is.address, is.name, was.bytes, is.bytes
        );
    }
    for &(before, after) in &report.renamed {
        let (was, is) = (&old.functions[before], &new.functions[after]);
        let _ = writeln!(
            text,
            "renamed  {:#x}  {:#x}  {} -> {}  (same code)",
            was.address, is.address, was.name, is.name
        );
    }
    for &index in &report.removed {
        let was = &old.functions[index];
        let _ = writeln!(text, "removed  {:#x}  {}", was.address, was.name);
    }
    for &index in &report.added {
        let is = &new.functions[index];
        let _ = writeln!(text, "added    {:#x}  {}", is.address, is.name);
    }
    let _ = writeln!(
        text,
        "{} same, {} changed, {} renamed, {} removed, {} added",
        report.same,
        report.changed.len(),
        report.renamed.len(),
        report.removed.len(),
        report.added.len()
    );
    text
}

fn diff_json(old: &Side<'_>, new: &Side<'_>, report: &Report, files: (&str, &str)) -> String {
    let pair = |&(before, after): &(usize, usize)| {
        let (was, is) = (&old.functions[before], &new.functions[after]);
        format!(
            "{{\"old_name\":{},\"new_name\":{},\"old_address\":\"{:#x}\",\"new_address\":\"{:#x}\",\"old_bytes\":{},\"new_bytes\":{}}}",
            json_quoted(&was.name.to_string()),
            json_quoted(&is.name.to_string()),
            was.address,
            is.address,
            was.bytes,
            is.bytes
        )
    };
    let single = |function: &Function<'_>| {
        format!(
            "{{\"name\":{},\"address\":\"{:#x}\",\"bytes\":{}}}",
            json_quoted(&function.name.to_string()),
            function.address,
            function.bytes
        )
    };
    let changed: Vec<String> = report.changed.iter().map(pair).collect();
    let renamed: Vec<String> = report.renamed.iter().map(pair).collect();
    let removed: Vec<String> = report
        .removed
        .iter()
        .map(|&index| single(&old.functions[index]))
        .collect();
    let added: Vec<String> = report
        .added
        .iter()
        .map(|&index| single(&new.functions[index]))
        .collect();
    format!(
        "{{\"schema\":{SCHEMA},\"old\":{},\"new\":{},\"same\":{},\n\"changed\":[{}],\n\"renamed\":[{}],\n\"removed\":[{}],\n\"added\":[{}]}}\n",
        json_quoted(files.0),
        json_quoted(files.1),
        report.same,
        changed.join(",\n"),
        renamed.join(",\n"),
        removed.join(",\n"),
        added.join(",\n")
    )
}
