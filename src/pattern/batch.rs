use std::fmt::Write as _;

use crate::analysis::{Disassembly, Selection};
use crate::loader::Program;
use crate::output::json_quoted;
use crate::pattern::index::PairIndex;
use crate::pattern::maker::{pieces, ranked};
use crate::pattern::profiles::Profile;
use crate::pattern::scan::{code_slices, find_many};
use crate::pattern::score::Frequencies;
use crate::pattern::{Pattern, native};

const SHOWN_HITS: usize = 8;

struct Cell {
    key: &'static str,
    value: String,
    quoted: bool,
}

fn cell(key: &'static str, value: String) -> Cell {
    Cell {
        key,
        value,
        quoted: true,
    }
}

fn number(key: &'static str, value: String) -> Cell {
    Cell {
        key,
        value,
        quoted: false,
    }
}

pub(crate) fn batch_text(
    disassembly: &Disassembly<'_>,
    targets: &[(String, Result<Selection, String>)],
    profile: Profile,
    json: bool,
) -> Result<String, String> {
    let slices = code_slices(disassembly.program());
    let index = PairIndex::new(&slices).ok_or("the code is too large to index")?;
    let frequencies = Frequencies::of(&slices);
    let rows: Vec<Vec<Cell>> = targets
        .iter()
        .map(|(name, selection)| {
            let made = selection
                .as_ref()
                .map_err(Clone::clone)
                .and_then(|&selection| {
                    made_row(disassembly, selection, (&index, &frequencies, profile))
                });
            let mut row = vec![cell("target", name.clone())];
            match made {
                Ok(cells) => row.extend(cells),
                Err(note) => row.push(cell("note", note)),
            }
            row
        })
        .collect();
    Ok(table(
        &rows,
        json,
        &["target", "start", "length", "bits", "pattern", "note"],
    ))
}

fn made_row(
    disassembly: &Disassembly<'_>,
    selection: Selection,
    (index, frequencies, profile): (&PairIndex<'_>, &Frequencies, Profile),
) -> Result<Vec<Cell>, String> {
    let pieces = pieces(disassembly, selection, profile);
    let ranking = ranked(&pieces, index, frequencies);
    let top = ranking
        .first()
        .ok_or("no single run of up to 64 bytes is unique and strong enough")?;
    let bits = frequencies.information(top.pattern.bytes());
    Ok(vec![
        cell("start", format!("{:#x}", pieces[top.start].address)),
        number("length", top.pattern.bytes().len().to_string()),
        number("bits", format!("{bits:.1}")),
        cell("pattern", native(&top.pattern)),
    ])
}

pub(crate) fn scan_list_text(
    program: &Program,
    list: &[(String, Result<Pattern, String>)],
    json: bool,
) -> String {
    let parsed: Vec<&Pattern> = list
        .iter()
        .filter_map(|(_, pattern)| pattern.as_ref().ok())
        .collect();
    let mut found = find_many(program, &parsed).into_iter();
    let rows: Vec<Vec<Cell>> = list
        .iter()
        .map(|(name, pattern)| {
            let mut row = vec![cell("name", name.clone())];
            let hits = pattern
                .as_ref()
                .map_err(Clone::clone)
                .and_then(|_| found.next().ok_or_else(String::new));
            match hits {
                Ok(hits) => row.extend(hit_cells(&hits)),
                Err(note) => row.push(cell("note", note)),
            }
            row
        })
        .collect();
    table(&rows, json, &["name", "hits", "addresses", "note"])
}

fn hit_cells(hits: &[u64]) -> Vec<Cell> {
    let shown: Vec<String> = hits
        .iter()
        .take(SHOWN_HITS)
        .map(|hit| format!("{hit:#x}"))
        .collect();
    vec![
        number("hits", hits.len().to_string()),
        cell("addresses", shown.join(" ")),
    ]
}

fn table(rows: &[Vec<Cell>], json: bool, columns: &[&str]) -> String {
    if json {
        let objects: Vec<String> = rows.iter().map(|row| json_row(row)).collect();
        return format!("[{}]\n", objects.join(",\n"));
    }
    let mut text = format!("{}\n", columns.join(","));
    for row in rows {
        let fields: Vec<String> = columns
            .iter()
            .map(|&column| {
                row.iter()
                    .find(|cell| cell.key == column)
                    .map_or_else(String::new, |cell| csv_field(&cell.value))
            })
            .collect();
        let _ = writeln!(text, "{}", fields.join(","));
    }
    text
}

fn json_row(row: &[Cell]) -> String {
    let fields: Vec<String> = row
        .iter()
        .map(|cell| {
            let value = if cell.quoted {
                json_quoted(&cell.value)
            } else {
                cell.value.clone()
            };
            format!("\"{}\":{value}", cell.key)
        })
        .collect();
    format!("{{{}}}", fields.join(","))
}

fn csv_field(value: &str) -> String {
    if value.contains([',', '"', '\n']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}
