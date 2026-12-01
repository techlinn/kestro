use std::fmt::Write as _;
use std::io::{self, Write};

use iced_x86::{FlowControl, Formatter};

use crate::analysis::{Disassembly, Evidence, Label, Line, LineKind, Selection};
use crate::loader::FileFormat;
use crate::output::parts::write_parts;
use crate::output::push_hex_byte;
use crate::output::text::{Syntax, instruction_formatter, note_text};
use crate::output::tokens::TokenSink;

pub(super) fn write_json(
    disassembly: &Disassembly<'_>,
    file: &str,
    selection: Selection,
    syntax: Syntax,
    out: &mut dyn Write,
) -> io::Result<()> {
    let program = disassembly.program();
    let format = match program.format {
        FileFormat::Pe => "pe",
        FileFormat::Elf => "elf",
        FileFormat::Raw => "raw",
    };
    let entry = program
        .entry
        .map_or("null".to_string(), |entry| format!("\"{entry:#x}\""));
    let mut text = String::from("{\"file\":");
    push_string(&mut text, file);
    let _ = write!(
        text,
        ",\"format\":\"{format}\",\"bits\":{},\"base\":\"{:#x}\",\"entry\":{entry},\"lines\":[",
        program.image.bitness.bits(),
        program.image.base
    );
    out.write_all(text.as_bytes())?;

    write_parts(disassembly, selection, out, &|part, first, text| {
        let mut formatter = instruction_formatter(syntax);
        formatter.options_mut().set_first_operand_char_index(0);
        let mut first = first;
        disassembly.each_line_in(part, selection, &mut |line| {
            text.push_str(if first { "\n" } else { ",\n" });
            first = false;
            push_line(text, disassembly, line, formatter.as_mut());
        });
    })?;
    out.write_all(b"\n]}\n")
}

fn push_line(
    text: &mut String,
    disassembly: &Disassembly<'_>,
    line: &Line<'_>,
    formatter: &mut dyn Formatter,
) {
    let kind = match line.kind {
        LineKind::Section => "section",
        LineKind::Function => "function",
        LineKind::Code => "code",
        LineKind::Junk => "junk",
        LineKind::Padding => "padding",
        LineKind::TableData => "data",
        LineKind::Unreached | LineKind::Elided => "unreached",
    };
    let _ = write!(
        text,
        "{{\"address\":\"{:#x}\",\"kind\":\"{kind}\"",
        line.address
    );

    match line.kind {
        LineKind::Section | LineKind::Function => {
            text.push_str(",\"name\":");
            push_label(text, line.name);
        }
        LineKind::Code => push_code(text, disassembly, line, formatter),
        LineKind::Elided | LineKind::Padding => {
            let _ = write!(text, ",\"size\":{}", line.bytes.len());
        }
        _ => push_bytes(text, line.bytes),
    }
    text.push('}');
}

fn push_bytes(text: &mut String, bytes: &[u8]) {
    text.push_str(",\"bytes\":\"");
    for &byte in bytes {
        push_hex_byte(text, byte);
    }
    text.push('"');
}

fn push_code(
    text: &mut String,
    disassembly: &Disassembly<'_>,
    line: &Line<'_>,
    formatter: &mut dyn Formatter,
) {
    push_bytes(text, line.bytes);
    let evidence = match line.evidence {
        Evidence::Flow => "flow",
        Evidence::Pointer => "pointer",
        _ => "sweep",
    };
    let _ = write!(text, ",\"evidence\":\"{evidence}\"");

    text.push_str(",\"text\":\"");
    let rendered_from = text.len();
    if let Some(instruction) = line.instruction {
        let mut sink = TokenSink {
            text,
            symbols: disassembly,
            colored: false,
            flow: FlowControl::Next,
        };
        formatter.format(&instruction, &mut sink);
    }
    escape_tail(text, rendered_from);
    text.push('"');

    if let Some(outer) = line.inside {
        let _ = write!(text, ",\"inside\":\"{outer:#x}\"");
    }
    if let Some(note) = line.note {
        text.push_str(",\"note\":");
        push_string(text, &note_text(note));
    }
}

fn escape_tail(text: &mut String, from: usize) {
    if !text
        .get(from..)
        .is_some_and(|tail| tail.contains(needs_escape))
    {
        return;
    }
    let tail = text.split_off(from);
    push_escaped(text, &tail);
}

fn needs_escape(character: char) -> bool {
    character == '"' || character == '\\' || u32::from(character) < 0x20
}

fn push_label(text: &mut String, label: Label<'_>) {
    match label {
        Label::Name(name) => push_string(text, name),
        Label::Function(entry) => {
            let _ = write!(text, "\"sub_{entry:x}\"");
        }
    }
}

pub(super) fn push_string(text: &mut String, value: &str) {
    text.push('"');
    push_escaped(text, value);
    text.push('"');
}

fn push_escaped(text: &mut String, value: &str) {
    if !value.contains(needs_escape) {
        text.push_str(value);
        return;
    }
    for character in value.chars() {
        match character {
            '"' => text.push_str("\\\""),
            '\\' => text.push_str("\\\\"),
            control if u32::from(control) < 0x20 => {
                let _ = write!(text, "\\u{:04x}", u32::from(control));
            }
            other => text.push(other),
        }
    }
}
