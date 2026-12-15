use std::fmt::Write as _;
use std::io::{self, Write};

use iced_x86::FlowControl;

use crate::analysis::{Disassembly, LineKind, Reach, Selection};
use crate::output::json::{SCHEMA, push_string};
use crate::output::text::{Syntax, instruction_formatter};
use crate::output::tokens::{ShownNames, TokenSink};

pub(super) struct Query<'q> {
    pub(super) text: &'q str,
    pub(super) address: Option<u64>,
    pub(super) outgoing: bool,
}

struct Row {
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

fn row(disassembly: &Disassembly<'_>, mut reach: Reach, syntax: Syntax) -> Row {
    let (text, flow) = instruction_text(disassembly, reach.from, syntax);
    reach.kind = match (reach.kind, flow) {
        ("read", FlowControl::IndirectCall) => "call",
        ("read", FlowControl::IndirectBranch) => "jump",
        (kind, _) => kind,
    };
    Row { reach, text }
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
        disassembly.references_from(entry)
    } else {
        disassembly.references_to(&targets)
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
    let count = rows.len();
    let noun = if count == 1 {
        "reference"
    } else {
        "references"
    };
    let mut text = format!("; {count} {noun} {direction} {name}\n");
    for (row, place) in rows.iter().zip(&places) {
        let _ = writeln!(
            text,
            "{:#x}  {:<7}  {place:<width$}  {}",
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
            "{{\"from\":\"{:#x}\",\"to\":\"{:#x}\",\"kind\":\"{}\",\"function\":",
            reach.from, reach.to, reach.kind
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
