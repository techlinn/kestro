use std::fmt::Write as _;
use std::io::{self, Write};

use crate::analysis::{CodeSummary, Disassembly};
use crate::loader::{LayoutRow, Overview, counted_noun};
use crate::output::json::push_string;
use crate::output::tokens::{DIM, RED, RESET};

const KEY_WIDTH: usize = 18;

pub(super) fn write_overview(
    disassembly: &Disassembly<'_>,
    colored: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let Some(overview) = &disassembly.program().overview else {
        return Ok(());
    };
    let summary = disassembly.code_summary();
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

    text.push('\n');
    push_layout(&mut text, overview, colored);
    text.push('\n');
    push_anomalies(&mut text, overview, colored);
    out.write_all(text.as_bytes())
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

fn push_anomalies(text: &mut String, overview: &Overview, colored: bool) {
    if overview.anomalies.is_empty() {
        push_line(text, "anomalies", "none", colored);
        return;
    }
    push_colored(text, "anomalies", DIM, colored);
    text.push('\n');
    let width = overview
        .anomalies
        .iter()
        .map(|anomaly| anomaly.rule.len())
        .max()
        .unwrap_or(0)
        + 2;
    for anomaly in &overview.anomalies {
        text.push_str("  ");
        push_colored(text, &format!("{:<width$}", anomaly.rule), RED, colored);
        text.push_str(&anomaly.text);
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
    let summary = disassembly.code_summary();
    let mut text = String::from("{\"file\":");
    push_string(&mut text, file);
    text.push_str(",\"format\":");
    push_string(&mut text, &overview.kind);
    let _ = write!(text, ",\"size\":{},\"facts\":{{", overview.file_size);
    for (index, fact) in overview.facts.iter().enumerate() {
        text.push_str(if index == 0 { "" } else { "," });
        push_string(&mut text, &fact.key.replace(' ', "_"));
        text.push(':');
        push_string(&mut text, &fact.value);
    }
    text.push('}');
    push_summary_json(&mut text, &summary);
    push_layout_json(&mut text, overview);
    push_anomalies_json(&mut text, overview);
    text.push_str("}\n");
    out.write_all(text.as_bytes())
}

fn push_summary_json(text: &mut String, summary: &CodeSummary) {
    let _ = write!(
        text,
        ",\"code\":{{\"functions\":{},\"instructions\":{},\"jump_tables\":{},\"junk_runs\":{},\"junk_bytes\":{},\"overlapping\":{},\"constant_branches\":{},\"return_edits\":{},\"computed_targets\":{},\"exception_handlers\":{},\"mode_switches\":{}}}",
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
        summary.mode_switches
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

fn push_anomalies_json(text: &mut String, overview: &Overview) {
    text.push_str(",\"anomalies\":[");
    for (index, anomaly) in overview.anomalies.iter().enumerate() {
        text.push_str(if index == 0 { "" } else { "," });
        text.push_str("{\"rule\":");
        push_string(text, anomaly.rule);
        text.push_str(",\"text\":");
        push_string(text, &anomaly.text);
        text.push('}');
    }
    text.push(']');
}
