use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::hash::Hash;

use crate::analysis::{Disassembly, Function, NameSource, Selection};
use crate::output::{SCHEMA, json_quoted};
use crate::pattern::classes::selected_instructions;
use crate::pattern::maker::masked_bytes;
use crate::pattern::profiles::Profile;

const SHORTEST_CODE: usize = 8;

type Placed = (u64, Vec<(u8, u8)>);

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
    report.removed = (0..old.functions.len())
        .filter(|index| !old_done.contains(index))
        .collect();
    report.added = (0..new.functions.len())
        .filter(|index| !new_done.contains(index))
        .collect();
    report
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
