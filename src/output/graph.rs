use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{self, Write};

use iced_x86::{FlowControl, Instruction, OpKind};

use crate::analysis::{Disassembly, LineKind, Selection};
use crate::output::json::{SCHEMA, push_string};
use crate::output::text::{Syntax, instruction_formatter};
use crate::output::tokens::{ShownNames, TokenSink};

struct Step {
    address: u64,
    next: u64,
    flow: FlowControl,
    target: Option<u64>,
    text: String,
}

struct Block {
    start: usize,
    end: usize,
}

struct Edge {
    from: u64,
    to: u64,
    kind: &'static str,
}

pub(super) fn write_graph(
    disassembly: &Disassembly<'_>,
    (selection, file): (Selection, &str),
    (syntax, json): (Syntax, bool),
    out: &mut dyn Write,
) -> io::Result<()> {
    let (name, steps) = steps(disassembly, selection, syntax);
    let name = name.unwrap_or_else(|| file.to_string());
    let name = name.as_str();
    let blocks = blocks(&steps);
    let edges = edges(&steps, &blocks);
    let text = if json {
        graph_json(name, &steps, &blocks, &edges)
    } else {
        graph_dot(name, &steps, &blocks, &edges)
    };
    out.write_all(text.as_bytes())
}

fn steps(
    disassembly: &Disassembly<'_>,
    selection: Selection,
    syntax: Syntax,
) -> (Option<String>, Vec<Step>) {
    let mut formatter = instruction_formatter(syntax);
    let mut steps = Vec::new();
    let mut name = None;
    let mut names = ShownNames::default();
    for part in disassembly.parts(selection) {
        disassembly.each_line_in(part, selection, &mut |line| {
            if line.kind == LineKind::Function && name.is_none() {
                name = Some(line.name.to_string());
            }
            let Some(instruction) = line.instruction.filter(|_| line.kind == LineKind::Code) else {
                return;
            };
            let mut text = String::new();
            let mut sink = TokenSink {
                text: &mut text,
                symbols: disassembly,
                names: &mut names,
                colored: false,
                flow: FlowControl::Next,
            };
            formatter.format(&instruction, &mut sink);
            steps.push(Step {
                address: line.address,
                next: instruction.next_ip(),
                flow: instruction.flow_control(),
                target: branch_target(&instruction),
                text,
            });
        });
    }
    steps.sort_unstable_by_key(|step| step.address);
    (name, steps)
}

fn branch_target(instruction: &Instruction) -> Option<u64> {
    matches!(
        instruction.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    )
    .then(|| instruction.near_branch_target())
}

fn ends_block(flow: FlowControl) -> bool {
    !matches!(
        flow,
        FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
    )
}

fn blocks(steps: &[Step]) -> Vec<Block> {
    let starts: BTreeSet<u64> = steps.iter().map(|step| step.address).collect();
    let mut leaders: BTreeSet<u64> = steps
        .iter()
        .filter(|step| step.flow != FlowControl::Call)
        .filter_map(|step| step.target)
        .filter(|target| starts.contains(target))
        .collect();
    leaders.extend(steps.first().map(|step| step.address));
    for pair in steps.windows(2) {
        if ends_block(pair[0].flow) || pair[0].next != pair[1].address {
            leaders.insert(pair[1].address);
        }
    }
    let mut blocks: Vec<Block> = Vec::new();
    for (index, step) in steps.iter().enumerate() {
        match blocks.last_mut() {
            Some(block) if !leaders.contains(&step.address) => block.end = index,
            _ => blocks.push(Block {
                start: index,
                end: index,
            }),
        }
    }
    blocks
}

fn edges(steps: &[Step], blocks: &[Block]) -> Vec<Edge> {
    let starts: BTreeSet<u64> = blocks
        .iter()
        .map(|block| steps[block.start].address)
        .collect();
    let mut edges = Vec::new();
    for block in blocks {
        let last = &steps[block.end];
        let from = steps[block.start].address;
        let jump = last.target.filter(|target| starts.contains(target));
        let fall = Some(last.next).filter(|next| starts.contains(next));
        let pairs: [(Option<u64>, &'static str); 2] = match last.flow {
            FlowControl::ConditionalBranch => [(jump, "true"), (fall, "false")],
            FlowControl::UnconditionalBranch => [(jump, "jump"), (None, "")],
            FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => {
                [(fall, "fall"), (None, "")]
            }
            _ => [(None, ""), (None, "")],
        };
        edges.extend(
            pairs
                .into_iter()
                .filter_map(|(to, kind)| to.map(|to| Edge { from, to, kind })),
        );
    }
    edges
}

fn graph_dot(name: &str, steps: &[Step], blocks: &[Block], edges: &[Edge]) -> String {
    let mut text = format!(
        "digraph {} {{\n  node [shape=box fontname=\"monospace\"];\n",
        dot_quoted(name)
    );
    for block in blocks {
        let mut label = String::new();
        for step in &steps[block.start..=block.end] {
            let _ = write!(label, "{:x}  {}\\l", step.address, step.text);
        }
        let _ = writeln!(
            text,
            "  \"{:#x}\" [label={}];",
            steps[block.start].address,
            dot_quoted(&label).replace("\\\\l", "\\l")
        );
    }
    for edge in edges {
        let _ = writeln!(
            text,
            "  \"{:#x}\" -> \"{:#x}\" [label=\"{}\"];",
            edge.from, edge.to, edge.kind
        );
    }
    text.push_str("}\n");
    text
}

fn dot_quoted(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn graph_json(name: &str, steps: &[Step], blocks: &[Block], edges: &[Edge]) -> String {
    let mut text = format!("{{\"schema\":{SCHEMA},\"function\":");
    push_string(&mut text, name);
    text.push_str(",\"blocks\":[");
    for (index, block) in blocks.iter().enumerate() {
        let last = &steps[block.end];
        let _ = write!(
            text,
            "{}{{\"start\":\"{:#x}\",\"end\":\"{:#x}\",\"instructions\":{}}}",
            if index == 0 { "" } else { "," },
            steps[block.start].address,
            last.next,
            block.end - block.start + 1
        );
    }
    text.push_str("],\"edges\":[");
    for (index, edge) in edges.iter().enumerate() {
        let _ = write!(
            text,
            "{}{{\"from\":\"{:#x}\",\"to\":\"{:#x}\",\"kind\":\"{}\"}}",
            if index == 0 { "" } else { "," },
            edge.from,
            edge.to,
            edge.kind
        );
    }
    text.push_str("]}\n");
    text
}
