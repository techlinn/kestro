use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use crate::loader::{DebugInfo, Inline, Program, Row};

const LARGEST_SOURCE: u64 = 1 << 24;
const BACKWARD_SCAN: usize = 512;
const SHOWN_MISSING: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceMode {
    Off,
    Lines,
    Text,
}

#[derive(Clone)]
pub(crate) struct SourceSettings {
    pub(crate) mode: SourceMode,
    pub(crate) numbers: bool,
    pub(crate) prefix: Option<String>,
    pub(crate) strip: usize,
}

pub(super) struct SourceView<'d> {
    debug: &'d DebugInfo,
    text: bool,
    names: Vec<String>,
    paths: Vec<String>,
    loaded: Vec<OnceLock<Option<Vec<String>>>>,
}

#[derive(Default)]
pub(super) struct SourceState<'d> {
    last: Option<(u32, u32)>,
    seen: HashSet<(u32, u32)>,
    open: Vec<&'d Inline>,
    previous: Option<u64>,
    group: Option<u64>,
}

impl SourceState<'_> {
    pub(super) fn reset(&mut self) {
        self.last = None;
        self.seen.clear();
        self.open.clear();
        self.group = None;
    }
}

fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn display_names(files: &[String]) -> Vec<String> {
    let mut counts = std::collections::HashMap::new();
    for path in files {
        *counts.entry(base_name(path)).or_insert(0usize) += 1;
    }
    files
        .iter()
        .map(|path| {
            let base = base_name(path);
            if counts.get(base) == Some(&1) {
                base.to_string()
            } else {
                path.clone()
            }
        })
        .collect()
}

fn located(path: &str, settings: &SourceSettings) -> String {
    let Some(rest) = path.strip_prefix('/') else {
        return path.to_string();
    };
    let kept: Vec<&str> = rest.split('/').skip(settings.strip).collect();
    let tail = kept.join("/");
    match &settings.prefix {
        Some(prefix) => format!("{}/{tail}", prefix.trim_end_matches('/')),
        None => format!("/{tail}"),
    }
}

fn read_lines(path: &str) -> Option<Vec<String>> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(LARGEST_SOURCE)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(
        String::from_utf8_lossy(&bytes)
            .lines()
            .map(str::to_string)
            .collect(),
    )
}

impl<'d> SourceView<'d> {
    pub(super) fn new(program: &'d Program, settings: &SourceSettings) -> Option<Self> {
        let debug = program.debug.as_ref()?;
        let paths: Vec<String> = debug
            .files
            .iter()
            .map(|path| located(path, settings))
            .collect();
        Some(SourceView {
            debug,
            text: settings.mode == SourceMode::Text,
            names: display_names(&debug.files),
            loaded: paths.iter().map(|_| OnceLock::new()).collect(),
            paths,
        })
    }

    fn name(&self, file: u32) -> &str {
        usize::try_from(file)
            .ok()
            .and_then(|at| self.names.get(at))
            .map_or("?", String::as_str)
    }

    pub(super) fn record(&self, address: u64) -> Option<(u32, u32, u32)> {
        let row = self.debug.rows_at(address).last()?;
        (row.line != 0 && !row.is_end()).then_some((row.file, row.line, row.discriminator))
    }

    pub(super) fn innermost(&self, address: u64) -> Option<&'d str> {
        self.containing(address)
            .last()
            .map(|inline| inline.name.as_str())
    }

    pub(super) fn path(&self, file: u32) -> &str {
        usize::try_from(file)
            .ok()
            .and_then(|at| self.paths.get(at))
            .map_or("?", String::as_str)
    }

    pub(super) fn line_text(&self, file: u32, line: u32) -> Option<&str> {
        let at = usize::try_from(file).ok()?;
        let lines = self
            .loaded
            .get(at)?
            .get_or_init(|| read_lines(self.paths.get(at)?));
        let index = usize::try_from(line).ok()?.checked_sub(1)?;
        lines.as_ref()?.get(index).map(String::as_str)
    }

    fn missing(&self) -> Vec<&str> {
        let used: HashSet<u32> = self.debug.rows.iter().map(|row| row.file).collect();
        let mut missing: Vec<&str> = used
            .iter()
            .filter_map(|&file| self.paths.get(usize::try_from(file).ok()?))
            .filter(|path| !Path::new(path).is_file())
            .map(String::as_str)
            .collect();
        missing.sort_unstable();
        missing
    }

    pub(super) fn summary(&self) -> String {
        let debug = self.debug;
        let units = if debug.units == 1 { "unit" } else { "units" };
        let mut text = format!(
            "; source lines from DWARF {} in {}, {} {units}\n",
            debug.version, debug.origin, debug.units
        );
        if !self.text {
            return text;
        }
        let missing = self.missing();
        if !missing.is_empty() {
            let shown: Vec<&str> = missing.iter().take(SHOWN_MISSING).copied().collect();
            let more = missing.len().saturating_sub(SHOWN_MISSING);
            let _ = write!(
                text,
                "; source text missing for {} files: {}",
                missing.len(),
                shown.join(", ")
            );
            if more > 0 {
                let _ = write!(text, " and {more} more");
            }
            let _ = writeln!(text, " (--prefix and --prefix-strip move the search)");
        }
        text
    }

    fn containing(&self, address: u64) -> Vec<&'d Inline> {
        let after = self
            .debug
            .inlines
            .partition_point(|inline| inline.start <= address);
        let first = after.saturating_sub(BACKWARD_SCAN);
        let mut found: Vec<&Inline> = self
            .debug
            .inlines
            .get(first..after)
            .unwrap_or_default()
            .iter()
            .filter(|inline| inline.end > address)
            .collect();
        found.sort_by_key(|inline| (inline.depth, inline.start));
        found
    }

    fn starting(&self, after: u64, address: u64) -> Vec<&'d Inline> {
        self.debug
            .inlines_from(after.saturating_add(1), address.saturating_add(1))
            .iter()
            .filter(|inline| inline.end > address)
            .collect()
    }
}

pub(super) fn no_source_note(program: &Program) -> String {
    let reasons = if program.debug_notes.is_empty() {
        "the file has no DWARF debug information".to_string()
    } else {
        program.debug_notes.join("; ")
    };
    format!("; no source lines: {reasons}\n")
}

fn marker(out: &mut String, indent: &str, depth: usize, text: &str) {
    out.push_str(indent);
    out.push_str("; ");
    out.extend(std::iter::repeat_n(' ', depth * 2));
    out.push_str(text);
    out.push('\n');
}

pub(super) fn before_code<'d>(
    view: &SourceView<'d>,
    state: &mut SourceState<'d>,
    address: u64,
    indent: &str,
    out: &mut String,
) {
    while let Some(top) = state.open.last().filter(|top| top.end <= address) {
        let text = format!("end of {}()", top.name);
        marker(out, indent, top.depth.saturating_sub(1), &text);
        state.open.pop();
    }
    let opening = match state.previous {
        None => view.containing(address),
        Some(previous) => view.starting(previous, address),
    };
    for inline in opening {
        if state.open.iter().any(|open| std::ptr::eq(*open, inline)) {
            continue;
        }
        let text = format!(
            "inlined {}() called from {}:{}",
            inline.name,
            view.name(inline.call_file),
            inline.call_line
        );
        marker(out, indent, inline.depth.saturating_sub(1), &text);
        state.open.push(inline);
    }
    state.previous = Some(address);
    source_line(view, state, address, indent, out);
}

fn group_lines(rows: &[Row]) -> Vec<(u32, u32)> {
    let Some(last) = rows.last() else {
        return Vec::new();
    };
    let mut lines: Vec<(u32, u32)> = Vec::new();
    for row in rows
        .iter()
        .filter(|row| row.is_statement() || std::ptr::eq(*row, last))
    {
        let key = (row.file, row.line);
        lines.retain(|&seen| seen != key);
        lines.push(key);
    }
    lines
}

fn source_line<'d>(
    view: &SourceView<'d>,
    state: &mut SourceState<'d>,
    address: u64,
    indent: &str,
    out: &mut String,
) {
    let rows = view.debug.rows_at(address);
    let Some(group) = rows.first().map(|row| row.address) else {
        return;
    };
    if state.group == Some(group) {
        return;
    }
    state.group = Some(group);
    let depth = state.open.len();
    for key in group_lines(rows) {
        if state.last == Some(key) {
            continue;
        }
        state.last = Some(key);
        if key.1 == 0 {
            continue;
        }
        let place = format!("{}:{}", view.name(key.0), key.1);
        let first = state.seen.insert(key);
        let text = match (view.text, first) {
            (false, _) => place,
            (true, false) => format!("{place} again"),
            (true, true) => match view.line_text(key.0, key.1) {
                Some(code) => format!("{place}  {}", code.trim()),
                None => place,
            },
        };
        marker(out, indent, depth, &text);
    }
}
