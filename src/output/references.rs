use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::{self, Write};

use iced_x86::FlowControl;

use crate::analysis::{Disassembly, LineKind, Reach, Selection};
use crate::output::json::{SCHEMA, push_string};
use crate::output::text::{Syntax, instruction_formatter};
use crate::output::tokens::{ShownNames, TokenSink};

const MOST_ROWS: usize = 20_000;

pub(super) struct Query<'q> {
    pub(super) text: &'q str,
    pub(super) address: Option<u64>,
    pub(super) outgoing: bool,
    pub(super) depth: usize,
}

struct Row {
    level: usize,
    reach: Reach,
    text: String,
}

fn instruction_text(
    disassembly: &Disassembly<'_>,
    address: u64,
    syntax: Syntax,
) -> (String, FlowControl) {
    let mut formatter = instruction_formatter(syntax);
    let mut names = ShownNames::default();
    let mut text = String::new();
    let mut flow = FlowControl::Next;
    let selection = Selection::Span(address, address.saturating_add(1));
    for part in disassembly.parts(selection) {
        disassembly.each_line_in(part, selection, &mut |line| {
            let Some(instruction) = line.instruction.filter(|_| line.kind == LineKind::Code) else {
                return;
            };
            let mut sink = TokenSink {
                text: &mut text,
                symbols: disassembly,
                names: &mut names,
                colored: false,
                flow: FlowControl::Next,
            };
            formatter.format(&instruction, &mut sink);
            flow = instruction.flow_control();
        });
    }
    (text, flow)
}

fn row(disassembly: &Disassembly<'_>, (level, mut reach): (usize, Reach), syntax: Syntax) -> Row {
    let (text, flow) = instruction_text(disassembly, reach.from, syntax);
    reach.kind = match (reach.kind, flow) {
        ("read", FlowControl::IndirectCall) => "call",
        ("read", FlowControl::IndirectBranch) => "jump",
        (kind, _) => kind,
    };
    Row { level, reach, text }
}

fn callers(
    disassembly: &Disassembly<'_>,
    direct: Vec<Reach>,
    (targets, depth): (&[u64], usize),
) -> Vec<(usize, Reach)> {
    let mut seen: HashSet<u64> = targets.iter().copied().collect();
    let mut stack: Vec<(usize, Reach)> = direct.into_iter().rev().map(|reach| (0, reach)).collect();
    let mut rows = Vec::new();
    while let Some((level, reach)) = stack.pop() {
        let caller = (reach.kind == "call" && level + 1 < depth)
            .then(|| disassembly.owner_entry(reach.from))
            .flatten();
        rows.push((level, reach));
        if rows.len() >= MOST_ROWS {
            break;
        }
        let Some(caller) = caller.filter(|&caller| seen.insert(caller)) else {
            continue;
        };
        let above = disassembly.references_to(&[caller]);
        stack.extend(
            above
                .into_iter()
                .rev()
                .filter(|reach| reach.kind == "call")
                .map(|reach| (level + 1, reach)),
        );
    }
    rows
}

fn rows(
    disassembly: &Disassembly<'_>,
    query: &Query<'_>,
    syntax: Syntax,
) -> Result<(String, Vec<Row>), String> {
    let (name, targets) = disassembly.reference_targets(query.text, query.address)?;
    let found = if query.outgoing {
        let entry = *targets.first().ok_or("no target")?;
        if disassembly.owner_entry(entry) != Some(entry) {
            return Err(format!(
                "{name} is not a function, so it makes no references"
            ));
        }
        disassembly
            .references_from(entry)
            .into_iter()
            .map(|reach| (0, reach))
            .collect()
    } else {
        let direct = disassembly.references_to(&targets);
        callers(disassembly, direct, (&targets, query.depth))
    };
    let rows = found
        .into_iter()
        .map(|found| row(disassembly, found, syntax))
        .collect();
    Ok((name, rows))
}

pub(super) fn write_references(
    disassembly: &Disassembly<'_>,
    (query, file): (&Query<'_>, &str),
    (syntax, json): (Syntax, bool),
    out: &mut dyn Write,
) -> Result<io::Result<()>, String> {
    let (name, rows) = rows(disassembly, query, syntax)?;
    let text = if json {
        references_json(disassembly, (file, &name), query.outgoing, &rows)
    } else {
        references_text(disassembly, &name, query.outgoing, &rows)
    };
    Ok(out.write_all(text.as_bytes()))
}

fn references_text(
    disassembly: &Disassembly<'_>,
    name: &str,
    outgoing: bool,
    rows: &[Row],
) -> String {
    let places: Vec<String> = rows
        .iter()
        .map(|row| {
            if outgoing {
                disassembly.target_name(row.reach.to)
            } else {
                disassembly.place_name(row.reach.from)
            }
        })
        .collect();
    let width = places.iter().map(String::len).max().unwrap_or(0);
    let direction = if outgoing { "from" } else { "to" };
    let count = rows.iter().filter(|row| row.level == 0).count();
    let noun = if count == 1 {
        "reference"
    } else {
        "references"
    };
    let mut text = format!("; {count} {noun} {direction} {name}\n");
    for (row, place) in rows.iter().zip(&places) {
        let indent = "  ".repeat(row.level);
        let _ = writeln!(
            text,
            "{indent}{:#x}  {:<7}  {place:<width$}  {}",
            row.reach.from, row.reach.kind, row.text
        );
    }
    text
}

fn references_json(
    disassembly: &Disassembly<'_>,
    (file, name): (&str, &str),
    outgoing: bool,
    rows: &[Row],
) -> String {
    let mut text = format!("{{\"schema\":{SCHEMA},\"file\":");
    push_string(&mut text, file);
    text.push_str(if outgoing {
        ",\"function\":"
    } else {
        ",\"target\":"
    });
    push_string(&mut text, name);
    text.push_str(",\"references\":[");
    for (index, row) in rows.iter().enumerate() {
        text.push_str(if index == 0 { "\n" } else { ",\n" });
        let reach = &row.reach;
        let _ = write!(
            text,
            "{{\"from\":\"{:#x}\",\"to\":\"{:#x}\",\"kind\":\"{}\",\"depth\":{},\"function\":",
            reach.from, reach.to, reach.kind, row.level
        );
        match disassembly.owner_entry(reach.from) {
            Some(entry) => push_string(&mut text, &disassembly.place_name(entry)),
            None => text.push_str("null"),
        }
        text.push_str(",\"name\":");
        push_string(&mut text, &disassembly.target_name(reach.to));
        text.push_str(",\"text\":");
        push_string(&mut text, &row.text);
        text.push('}');
    }
    text.push_str("\n]}\n");
    text
}
