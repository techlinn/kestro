mod arguments;
mod arrows;
mod findings;
mod function_list;
mod gnu;
mod graph;
mod json;
mod overview;
mod pager;
mod parts;
mod references;
mod source;
mod strings;
mod terminal;
mod text;
mod tokens;

use std::io::{self, Write};

use crate::analysis::{Disassembly, Selection};

pub(crate) use arrows::ArrowStyle;
pub(crate) use json::SCHEMA;
pub(crate) use source::{SourceMode, SourceSettings};
pub(crate) use terminal::{ColorChoice, parse_color};
pub(crate) use text::Syntax;

pub(crate) fn json_quoted(value: &str) -> String {
    let mut text = String::new();
    json::push_string(&mut text, value);
    text
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Listing,
    Functions,
    Overview,
    Strings,
    Graph,
    Check,
    ReferencesTo,
    ReferencesFrom,
    Objdump,
}

#[derive(Clone, Copy)]
pub(crate) struct Columns {
    pub(crate) bytes: bool,
    pub(crate) addresses: bool,
}

pub(super) struct View {
    pub(super) mode: Mode,
    pub(super) json: bool,
    pub(super) jsonl: bool,
    pub(super) syntax: Syntax,
    pub(super) columns: Columns,
    pub(super) pager: bool,
    pub(super) color: ColorChoice,
    pub(super) source: SourceSettings,
    pub(super) depth: usize,
    pub(super) arrows: ArrowStyle,
}

pub(super) fn show(
    disassembly: &Disassembly<'_>,
    selection: Selection,
    view: &View,
    file: &str,
) -> Result<(), String> {
    let style = text::TextStyle {
        colored: terminal::use_colors(view.color),
        show_bytes: view.columns.bytes,
        addresses: view.columns.addresses,
        syntax: view.syntax,
        arrows: view.arrows,
    };
    let paged = view.pager && !view.json && terminal::stdout_is_terminal();
    let mut output = pager::Output::open(paged);

    let out = output.writer();
    let written = match (view.mode, view.json) {
        (Mode::Listing, true) => json::write_json(
            disassembly,
            (file, selection),
            (view.syntax, view.jsonl, view.source.mode != SourceMode::Off),
            out,
        ),
        (Mode::Listing, false) => {
            text::write_text(disassembly, (selection, &view.source), style, out)
        }
        (Mode::Functions, true) => {
            function_list::write_function_list_json(disassembly, file, view.jsonl, out)
        }
        (Mode::Functions, false) => function_list::write_function_list(disassembly, out),
        (Mode::Overview, true) => overview::write_overview_json(disassembly, file, out),
        (Mode::Overview, false) => overview::write_overview(disassembly, style.colored, out),
        (Mode::Strings, true) => strings::write_strings_json(disassembly, file, out),
        (Mode::Strings, false) => strings::write_strings(disassembly, out),
        (Mode::Check, _) => return check(disassembly, file, view.json).map(|_| ()),
        (Mode::Graph, json) => {
            graph::write_graph(disassembly, (selection, file), (view.syntax, json), out)
        }
        (Mode::ReferencesTo | Mode::ReferencesFrom, _) => Ok(()),
        (Mode::Objdump, _) => {
            let gnu = gnu::GnuView {
                syntax: view.syntax,
                bytes: view.columns.bytes,
                addresses: view.columns.addresses,
                source: &view.source,
            };
            gnu::write_gnu(disassembly, (selection, file), &gnu, out)
        }
    };
    quiet_when_reader_left(written.and(output.finish()))
}

pub(super) fn show_references(
    disassembly: &Disassembly<'_>,
    (text, address): (&str, Option<u64>),
    view: &View,
    file: &str,
) -> Result<(), String> {
    let query = references::Query {
        text,
        address,
        outgoing: view.mode == Mode::ReferencesFrom,
        depth: view.depth,
    };
    let paged = view.pager && !view.json && terminal::stdout_is_terminal();
    let mut output = pager::Output::open(paged);
    let written = references::write_references(
        disassembly,
        (&query, file),
        (view.syntax, view.json),
        output.writer(),
    )?;
    quiet_when_reader_left(written.and(output.finish()))
}

pub(super) fn check(disassembly: &Disassembly<'_>, file: &str, json: bool) -> Result<bool, String> {
    let mut out = io::stdout().lock();
    match overview::write_check(disassembly, file, json, &mut out) {
        Ok(clean) => Ok(clean),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

pub(super) fn print_plain(text: &str) -> Result<(), String> {
    quiet_when_reader_left(io::stdout().write_all(text.as_bytes()))
}

fn push_hex_byte(text: &mut String, byte: u8) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    text.push(char::from(DIGITS[usize::from(byte >> 4)]));
    text.push(char::from(DIGITS[usize::from(byte & 0x0F)]));
}

fn quiet_when_reader_left(written: io::Result<()>) -> Result<(), String> {
    match written {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error.to_string()),
        _ => Ok(()),
    }
}
