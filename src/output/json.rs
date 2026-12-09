use std::fmt::Write as _;
use std::io::{self, Write};

use iced_x86::{FlowControl, Formatter, Instruction, OpKind};

use crate::analysis::{Disassembly, Evidence, Label, Line, LineKind, ReferenceIndex, Selection};
use crate::loader::{DebugInfo, FileFormat, shown_name};
use crate::output::arguments::{ArgumentWindow, Held};
use crate::output::parts::write_parts;
use crate::output::push_hex_byte;
use crate::output::text::{Syntax, instruction_formatter, note_text};
use crate::output::tokens::{ShownNames, TokenSink};

pub(super) fn write_json(
    disassembly: &Disassembly<'_>,
    (file, selection): (&str, Selection),
    (syntax, lines, source): (Syntax, bool, bool),
    out: &mut dyn Write,
) -> io::Result<()> {
    let program = disassembly.program();
    let debug = program.debug.as_ref().filter(|_| source);
    let format = format_name(program.format);
    let entry = program
        .entry
        .map_or("null".to_string(), |entry| format!("\"{entry:#x}\""));
    let mut text = format!("{{\"schema\":{SCHEMA},\"file\":");
    push_string(&mut text, file);
    let _ = write!(
        text,
        ",\"format\":\"{format}\",\"bits\":{},\"base\":\"{:#x}\",\"entry\":{entry}",
        program.image.bitness.bits(),
        program.image.base
    );
    text.push_str(if lines { "}\n" } else { ",\"lines\":[" });
    out.write_all(text.as_bytes())?;

    let (before, after, separator) = if lines {
        ("", "\n", "")
    } else {
        (",\n", "", ",")
    };
    let xrefs = disassembly.reference_index();
    write_parts(disassembly, selection, out, separator, &|part, text| {
        let mut formatter = instruction_formatter(syntax);
        formatter.options_mut().set_first_operand_char_index(0);
        let mut names = ShownNames::default();
        let mut context = LineContext {
            disassembly,
            xrefs: &xrefs,
            names: &mut names,
            debug,
        };
        let mut window = ArgumentWindow::new(disassembly);
        let mut emit = |held: &Held<'_>, text: &mut String| {
            text.push_str(before);
            push_line(text, &mut context, held, formatter.as_mut());
            text.push_str(after);
        };
        disassembly.each_line_in(part, selection, &mut |line| {
            window.push(line, disassembly, &xrefs);
            while let Some(held) = window.ready() {
                emit(&held, text);
            }
        });
        while let Some(held) = window.rest() {
            emit(&held, text);
        }
    })?;
    if lines {
        return Ok(());
    }
    out.write_all(b"\n]}\n")
}

pub(crate) const SCHEMA: u32 = 1;

pub(super) fn format_name(format: FileFormat) -> &'static str {
    match format {
        FileFormat::Pe => "pe",
        FileFormat::Elf => "elf",
        FileFormat::MachO => "macho",
        FileFormat::Raw => "raw",
    }
}

struct LineContext<'c, 'd> {
    disassembly: &'c Disassembly<'d>,
    xrefs: &'c ReferenceIndex<'c>,
    names: &'c mut ShownNames<'d>,
    debug: Option<&'d DebugInfo>,
}

fn push_line(
    text: &mut String,
    context: &mut LineContext<'_, '_>,
    held: &Held<'_>,
    formatter: &mut dyn Formatter,
) {
    let line = &held.line;
    let kind = match line.kind {
        LineKind::Section => "section",
        LineKind::Function => "function",
        LineKind::Label => "label",
        LineKind::Code => "code",
        LineKind::Junk => "junk",
        LineKind::Padding => "padding",
        LineKind::TableData => "data",
        LineKind::Unreached => "unreached",
        LineKind::Elided => "elided",
    };
    let _ = write!(
        text,
        "{{\"address\":\"{:#x}\",\"kind\":\"{kind}\"",
        line.address
    );

    match line.kind {
        LineKind::Section => {
            text.push_str(",\"name\":");
            push_label(text, line.name);
        }
        LineKind::Function | LineKind::Label => {
            text.push_str(",\"name\":");
            push_label(text, line.name);
            push_xrefs(text, context.xrefs, line.address);
        }
        LineKind::Code => {
            push_code(text, context, line, formatter);
            if let Some(name) = held.argument {
                text.push_str(",\"argument\":");
                push_string(text, name);
            }
        }
        LineKind::Elided | LineKind::Padding => {
            let _ = write!(text, ",\"size\":{}", line.bytes.len());
        }
        _ => push_bytes(text, line.bytes),
    }
    text.push('}');
}

fn push_xrefs(text: &mut String, xrefs: &ReferenceIndex<'_>, address: u64) {
    let sources: Vec<String> = xrefs
        .sources(address)
        .map(|source| format!("\"{source:#x}\""))
        .collect();
    if !sources.is_empty() {
        let _ = write!(text, ",\"xrefs\":[{}]", sources.join(","));
    }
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
    context: &mut LineContext<'_, '_>,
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
            symbols: context.disassembly,
            names: context.names,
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
    if let Some(target) = line.instruction.and_then(branch_target) {
        let _ = write!(text, ",\"target\":\"{target:#x}\"");
    }
    if let Some(string) = &line.string {
        text.push_str(",\"string\":");
        push_string(text, string);
    }
    if let Some((file, number)) = context.debug.and_then(|debug| debug.place(line.address)) {
        text.push_str(",\"source_file\":");
        push_string(text, file);
        let _ = write!(text, ",\"source_line\":{number}");
    }
}

fn branch_target(instruction: Instruction) -> Option<u64> {
    matches!(
        instruction.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    )
    .then(|| instruction.near_branch_target())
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
        Label::Symbol(raw) => push_string(text, &shown_name(raw)),
        Label::Function(entry) => {
            let _ = write!(text, "\"sub_{entry:x}\"");
        }
        Label::Derived(_) => push_string(text, &label.to_string()),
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
