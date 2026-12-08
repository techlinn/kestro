use std::fmt::Write as _;
use std::io::{self, Write};

use crate::analysis::{CodeSummary, Disassembly, EmulatedRun, Halt};
use crate::loader::{LayoutRow, Overview, counted_noun};
use crate::output::findings::{Finding, findings, line_findings, with_layers};
use crate::output::json::{SCHEMA, format_name, push_string};
use crate::output::tokens::{DIM, RED, RESET};

const KEY_WIDTH: usize = 18;

const SHOWN_FINDINGS: usize = 100;
const SHOWN_RUNS: usize = 8;

pub(super) fn write_overview(
    disassembly: &Disassembly<'_>,
    colored: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let Some(overview) = &disassembly.program().overview else {
        return Ok(());
    };
    let (summary, found) = summary_and_findings(disassembly);
    let mut text = String::new();

    push_line(&mut text, "format", &overview.kind, colored);
    push_line(
        &mut text,
        "file size",
        &format!("{} bytes", overview.file_size),
        colored,
    );
    for fact in &overview.facts {
        push_line(&mut text, fact.key, &fact.value, colored);
    }
    push_line(&mut text, "code", &code_line(&summary), colored);
    push_line(
        &mut text,
        "anti-disassembly",
        &listed(&summary.tricks()),
        colored,
    );
    push_line(
        &mut text,
        "flow notes",
        &listed(&summary.flow_notes()),
        colored,
    );
    push_line(
        &mut text,
        "protection",
        &listed(&disassembly.protection(&summary)),
        colored,
    );
    push_emulation(&mut text, disassembly.emulated_runs(), colored);
    push_findings(&mut text, &found, colored);

    text.push('\n');
    push_layout(&mut text, overview, colored);
    text.push('\n');
    push_anomalies(&mut text, overview, &code_anomalies(disassembly), colored);
    out.write_all(text.as_bytes())
}

fn push_findings(text: &mut String, found: &[Finding], colored: bool) {
    if found.is_empty() {
        push_line(text, "findings", "none", colored);
        return;
    }
    push_line(text, "findings", &found.len().to_string(), colored);
    for finding in found.iter().take(SHOWN_FINDINGS) {
        let _ = writeln!(text, "  {:#x}  {}", finding.address, finding.text);
    }
    if found.len() > SHOWN_FINDINGS {
        let _ = writeln!(text, "  and {} more", found.len() - SHOWN_FINDINGS);
    }
}

fn push_emulation(text: &mut String, runs: &[EmulatedRun], colored: bool) {
    if runs.is_empty() {
        push_line(text, "emulation", "none", colored);
        return;
    }
    let count = u64::try_from(runs.len()).unwrap_or(u64::MAX);
    push_line(
        text,
        "emulation",
        &counted_noun(count, "run", "runs"),
        colored,
    );
    for run in runs.iter().take(SHOWN_RUNS) {
        let executed = counted_noun(run.executed, "instruction", "instructions");
        let _ = writeln!(text, "  {:#x}  {executed}, {}", run.start, outcome(run));
    }
    if runs.len() > SHOWN_RUNS {
        let _ = writeln!(text, "  and {} more", runs.len() - SHOWN_RUNS);
    }
}

fn outcome(run: &EmulatedRun) -> String {
    let at = run.stopped_at;
    match &run.halt {
        Halt::Returned => "returned".to_string(),
        Halt::Budget => format!("stopped by the instruction budget at {at:#x}"),
        Halt::Undecodable => format!("stopped at {at:#x}: no valid instruction there"),
        Halt::Unsupported(mnemonic) => format!("stopped at {at:#x}: {mnemonic} is not emulated"),
        Halt::Unmodelled(name) => format!("stopped at {at:#x}: {name} is not modelled"),
        Halt::Floating(mnemonic) => {
            format!(
                "stopped at {at:#x}: {mnemonic} needs an x87 value the emulator could not work out"
            )
        }
        Halt::Outside(target) => {
            format!("stopped at {at:#x}: jumps to {target:#x}, outside known code")
        }
        Halt::Exited(name) => format!("exited at {at:#x} through {name}"),
        Halt::Segment => format!("stopped at {at:#x}: reads through fs or gs"),
        Halt::Repeats(count) => format!("stopped at {at:#x}: repeats {count} times"),
        Halt::Exception(0) => format!("stopped at {at:#x}: an exception handler did not resume"),
        Halt::Exception(code) => {
            format!("stopped at {at:#x}: raises exception {code:#x} with no handler")
        }
        Halt::Memory(Some(address)) => {
            format!("stopped at {at:#x}: touches unmapped memory at {address:#x}")
        }
        Halt::Memory(None) => format!("stopped at {at:#x}: an operand could not be evaluated"),
        Halt::Signal(name) => format!("stopped at {at:#x}: raises {name} with no handler"),
    }
}

fn reason(halt: &Halt) -> &'static str {
    match halt {
        Halt::Returned => "returned",
        Halt::Budget => "budget",
        Halt::Undecodable => "undecodable",
        Halt::Unsupported(_) => "unsupported",
        Halt::Unmodelled(_) => "unmodelled",
        Halt::Floating(_) => "floating",
        Halt::Outside(_) => "outside",
        Halt::Exited(_) => "exited",
        Halt::Segment => "segment",
        Halt::Repeats(_) => "repeats",
        Halt::Exception(_) => "exception",
        Halt::Memory(_) => "memory",
        Halt::Signal(_) => "signal",
    }
}

fn push_emulation_json(text: &mut String, runs: &[EmulatedRun]) {
    text.push_str(",\"emulation\":[");
    for (index, run) in runs.iter().enumerate() {
        text.push_str(if index == 0 { "" } else { "," });
        let _ = write!(
            text,
            "{{\"start\":\"{:#x}\",\"instructions\":{},\"stopped_at\":\"{:#x}\",\"reason\":\"{}\",\"detail\":",
            run.start,
            run.executed,
            run.stopped_at,
            reason(&run.halt)
        );
        push_string(text, &outcome(run));
        push_trail(text, &run.trail);
    }
    text.push(']');
}

fn push_trail(text: &mut String, trail: &[u64]) {
    let addresses: Vec<String> = trail
        .iter()
        .map(|address| format!("\"{address:#x}\""))
        .collect();
    let _ = write!(text, ",\"last\":[{}]}}", addresses.join(","));
}

fn push_line(text: &mut String, key: &str, value: &str, colored: bool) {
    push_colored(text, &format!("{key:<KEY_WIDTH$}"), DIM, colored);
    text.push_str(value);
    text.push('\n');
}

fn push_colored(text: &mut String, value: &str, color: &str, colored: bool) {
    if colored {
        text.push_str(color);
    }
    text.push_str(value);
    if colored {
        text.push_str(RESET);
    }
}

fn code_line(summary: &CodeSummary) -> String {
    format!(
        "{}, {}",
        counted_noun(summary.functions as u64, "function", "functions"),
        counted_noun(summary.instructions, "instruction", "instructions")
    )
}

fn listed(items: &[String]) -> String {
    if items.is_empty() {
        return "none".to_string();
    }
    items.join(", ")
}

fn push_layout(text: &mut String, overview: &Overview, colored: bool) {
    let header = format!(
        "{:<KEY_WIDTH$}{:<20}{:>12}{:>14}{:>12}  {:<6}{:>8}  note",
        overview.layout_name, "address", "memory", "file offset", "file size", "perms", "entropy"
    );
    push_colored(text, header.trim_end(), DIM, colored);
    text.push('\n');
    for row in &overview.layout {
        push_row(text, row);
    }
}

fn push_row(text: &mut String, row: &LayoutRow) {
    let permissions = format!(
        "{}{}{}",
        if row.permissions.read { 'r' } else { '-' },
        if row.permissions.write { 'w' } else { '-' },
        if row.permissions.execute { 'x' } else { '-' }
    );
    let entropy = row
        .entropy
        .map_or("-".to_string(), |bits| format!("{bits:.2}"));
    let name = format!("  {}", row.name);
    let line = format!(
        "{name:<KEY_WIDTH$}{:<20}{:>12}{:>14}{:>12}  {permissions:<6}{entropy:>8}  {}",
        format!("{:#x}", row.address),
        format!("{:#x}", row.memory_size),
        format!("{:#x}", row.file_offset),
        format!("{:#x}", row.file_size),
        row.note
    );
    text.push_str(line.trim_end());
    text.push('\n');
}

fn summary_and_findings(disassembly: &Disassembly<'_>) -> (CodeSummary, Vec<Finding>) {
    let mut found = Vec::new();
    let summary = disassembly.code_summary(&mut |line| line_findings(line, &mut found));
    (summary, with_layers(disassembly, found))
}

fn code_anomalies(disassembly: &Disassembly<'_>) -> Vec<(&'static str, String)> {
    disassembly
        .patched_instructions()
        .into_iter()
        .map(|(slot, start)| {
            let text = format!("a base relocation at {slot:#x} patches the instruction at {start:#x} outside its address operand, so the loader's fixup changes the code");
            ("relocated-code", text)
        })
        .chain(disassembly.busy_resolvers().into_iter().map(|(resolver, action)| {
            let text = format!("the IFUNC resolver at {resolver:#x} {action}, which is more than CPU detection");
            ("busy-resolver", text)
        }))
        .collect()
}

fn push_anomalies(
    text: &mut String,
    overview: &Overview,
    extra: &[(&'static str, String)],
    colored: bool,
) {
    let all: Vec<(&str, &str)> = overview
        .anomalies
        .iter()
        .map(|anomaly| (anomaly.rule, anomaly.text.as_str()))
        .chain(extra.iter().map(|(rule, text)| (*rule, text.as_str())))
        .collect();
    if all.is_empty() {
        push_line(text, "anomalies", "none", colored);
        return;
    }
    push_colored(text, "anomalies", DIM, colored);
    text.push('\n');
    let width = all.iter().map(|anomaly| anomaly.0.len()).max().unwrap_or(0) + 2;
    for (rule, line) in all {
        text.push_str("  ");
        push_colored(text, &format!("{rule:<width$}"), RED, colored);
        text.push_str(line);
        text.push('\n');
    }
}

pub(super) fn write_overview_json(
    disassembly: &Disassembly<'_>,
    file: &str,
    out: &mut dyn Write,
) -> io::Result<()> {
    let Some(overview) = &disassembly.program().overview else {
        return Ok(());
    };
    let (summary, found) = summary_and_findings(disassembly);
    let mut text = format!("{{\"schema\":{SCHEMA},\"file\":");
    push_string(&mut text, file);
    let format = format_name(disassembly.program().format);
    let _ = write!(text, ",\"format\":\"{format}\",\"kind\":");
    push_string(&mut text, &overview.kind);
    let _ = write!(text, ",\"file_size\":{},\"facts\":{{", overview.file_size);
    for (index, fact) in overview.facts.iter().enumerate() {
        text.push_str(if index == 0 { "" } else { "," });
        push_string(&mut text, &fact.key.replace(' ', "_"));
        text.push(':');
        push_string(&mut text, &fact.value);
    }
    text.push('}');
    push_summary_json(&mut text, &summary);
    text.push_str(",\"protection\":[");
    for (index, item) in disassembly.protection(&summary).iter().enumerate() {
        text.push_str(if index == 0 { "" } else { "," });
        push_string(&mut text, item);
    }
    text.push(']');
    push_emulation_json(&mut text, disassembly.emulated_runs());
    push_layout_json(&mut text, overview);
    push_anomalies_json(&mut text, overview, &code_anomalies(disassembly));
    push_findings_json(&mut text, &found);
    text.push_str("}\n");
    out.write_all(text.as_bytes())
}

fn push_summary_json(text: &mut String, summary: &CodeSummary) {
    let _ = write!(
        text,
        ",\"code\":{{\"functions\":{},\"instructions\":{},\"jump_tables\":{},\"junk_runs\":{},\"junk_bytes\":{},\"overlapping\":{},\"constant_branches\":{},\"return_edits\":{},\"computed_targets\":{},\"exception_handlers\":{},\"mode_switches\":{},\"code_writes\":{}}}",
        summary.functions,
        summary.instructions,
        summary.jump_tables,
        summary.junk_runs,
        summary.junk_bytes,
        summary.overlapping,
        summary.constant_branches,
        summary.return_edits,
        summary.computed_targets,
        summary.exception_handlers,
        summary.mode_switches,
        summary.code_writes
    );
}

fn push_layout_json(text: &mut String, overview: &Overview) {
    let _ = write!(text, ",\"{}\":[", overview.layout_name);
    for (index, row) in overview.layout.iter().enumerate() {
        text.push_str(if index == 0 { "\n" } else { ",\n" });
        text.push_str("{\"name\":");
        push_string(text, &row.name);
        let permissions = format!(
            "{}{}{}",
            if row.permissions.read { 'r' } else { '-' },
            if row.permissions.write { 'w' } else { '-' },
            if row.permissions.execute { 'x' } else { '-' }
        );
        let entropy = row
            .entropy
            .map_or("null".to_string(), |bits| format!("{bits:.2}"));
        let _ = write!(
            text,
            ",\"address\":\"{:#x}\",\"memory_size\":{},\"file_offset\":{},\"file_size\":{},\"permissions\":\"{permissions}\",\"entropy\":{entropy},\"note\":",
            row.address, row.memory_size, row.file_offset, row.file_size
        );
        push_string(text, &row.note);
        text.push('}');
    }
    text.push(']');
}

fn push_anomalies_json(text: &mut String, overview: &Overview, extra: &[(&'static str, String)]) {
    text.push_str(",\"anomalies\":[");
    let all = overview
        .anomalies
        .iter()
        .map(|anomaly| (anomaly.rule, anomaly.text.as_str()))
        .chain(extra.iter().map(|(rule, line)| (*rule, line.as_str())));
    for (index, (rule, line)) in all.enumerate() {
        text.push_str(if index == 0 { "" } else { "," });
        text.push_str("{\"rule\":");
        push_string(text, rule);
        text.push_str(",\"text\":");
        push_string(text, line);
        text.push('}');
    }
    text.push(']');
}

pub(super) fn write_check(
    disassembly: &Disassembly<'_>,
    file: &str,
    json: bool,
    out: &mut dyn Write,
) -> io::Result<bool> {
    let mut anomalies: Vec<(&'static str, String)> = disassembly
        .program()
        .overview
        .iter()
        .flat_map(|overview| overview.anomalies.iter())
        .map(|anomaly| (anomaly.rule, anomaly.text.clone()))
        .collect();
    anomalies.extend(code_anomalies(disassembly));
    let found: Vec<Finding> = findings(disassembly)
        .into_iter()
        .filter(|finding| finding.trick)
        .collect();
    let clean = anomalies.is_empty() && found.is_empty();
    let text = if json {
        check_json(file, clean, &anomalies, &found)
    } else {
        check_text(&anomalies, &found)
    };
    out.write_all(text.as_bytes())?;
    Ok(clean)
}

fn check_text(anomalies: &[(&'static str, String)], found: &[Finding]) -> String {
    let mut text = String::new();
    for (rule, line) in anomalies {
        let _ = writeln!(text, "anomaly  {rule}  {line}");
    }
    for finding in found {
        let _ = writeln!(text, "finding  {:#x}  {}", finding.address, finding.text);
    }
    let _ = writeln!(
        text,
        "{} and {}",
        counted_noun(
            u64::try_from(anomalies.len()).unwrap_or(u64::MAX),
            "anomaly",
            "anomalies"
        ),
        counted_noun(
            u64::try_from(found.len()).unwrap_or(u64::MAX),
            "finding",
            "findings"
        )
    );
    text
}

fn check_json(
    file: &str,
    clean: bool,
    anomalies: &[(&'static str, String)],
    found: &[Finding],
) -> String {
    let mut text = format!("{{\"schema\":{SCHEMA},\"file\":");
    push_string(&mut text, file);
    let _ = write!(text, ",\"clean\":{clean},\"anomalies\":[");
    for (index, (rule, line)) in anomalies.iter().enumerate() {
        text.push_str(if index == 0 {
            "{\"rule\":"
        } else {
            ",{\"rule\":"
        });
        push_string(&mut text, rule);
        text.push_str(",\"text\":");
        push_string(&mut text, line);
        text.push('}');
    }
    text.push(']');
    push_findings_json(&mut text, found);
    text.push_str("}\n");
    text
}

fn push_findings_json(text: &mut String, found: &[Finding]) {
    text.push_str(",\"findings\":[");
    for (index, finding) in found.iter().enumerate() {
        let _ = write!(
            text,
            "{}{{\"address\":\"{:#x}\",\"trick\":{},\"finding\":",
            if index == 0 { "" } else { "," },
            finding.address,
            finding.trick
        );
        push_string(text, &finding.text);
        text.push('}');
    }
    text.push(']');
}
