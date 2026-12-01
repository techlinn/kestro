mod function_list;
mod json;
mod overview;
mod pager;
mod parts;
mod terminal;
mod text;
mod tokens;

use std::io::{self, Write};

use crate::analysis::{Disassembly, Selection};

pub(crate) use text::Syntax;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Listing,
    Functions,
    Overview,
}

pub(super) struct View {
    pub(super) mode: Mode,
    pub(super) json: bool,
    pub(super) syntax: Syntax,
    pub(super) show_bytes: bool,
    pub(super) pager: bool,
}

pub(super) fn show(
    disassembly: &Disassembly<'_>,
    selection: Selection,
    view: &View,
    file: &str,
) -> Result<(), String> {
    let style = text::TextStyle {
        colored: terminal::use_colors(),
        show_bytes: view.show_bytes,
        syntax: view.syntax,
    };
    let paged = view.pager && !view.json && terminal::stdout_is_terminal();
    let mut output = pager::Output::open(paged);

    let out = output.writer();
    let written = match (view.mode, view.json) {
        (Mode::Listing, true) => json::write_json(disassembly, file, selection, view.syntax, out),
        (Mode::Listing, false) => text::write_text(disassembly, selection, style, out),
        (Mode::Functions, true) => function_list::write_function_list_json(disassembly, file, out),
        (Mode::Functions, false) => function_list::write_function_list(disassembly, out),
        (Mode::Overview, true) => overview::write_overview_json(disassembly, file, out),
        (Mode::Overview, false) => overview::write_overview(disassembly, style.colored, out),
    };
    quiet_when_reader_left(written.and(output.finish()))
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
