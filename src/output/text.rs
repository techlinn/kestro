use std::fmt::Write as _;
use std::io::{self, Write};

use iced_x86::{Formatter, GasFormatter, IntelFormatter};

use crate::analysis::{Disassembly, Line, LineKind, Note, Selection};
use crate::loader::whole_string;
use crate::output::parts::write_parts;
use crate::output::push_hex_byte;
use crate::output::tokens::{BOLD, DIM, GREEN, RED, RESET, TokenSink, YELLOW};

const MNEMONIC_COLUMN: u32 = 8;
const BYTES_COLUMN: usize = 25;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Syntax {
    Intel,
    Att,
}

#[derive(Clone, Copy)]
pub(super) struct TextStyle {
    pub(super) colored: bool,
    pub(super) show_bytes: bool,
    pub(super) syntax: Syntax,
}

pub(super) fn instruction_formatter(syntax: Syntax) -> Box<dyn Formatter> {
    let mut formatter: Box<dyn Formatter> = match syntax {
        Syntax::Intel => Box::new(IntelFormatter::new()),
        Syntax::Att => Box::new(GasFormatter::new()),
    };

    let options = formatter.options_mut();
    options.set_first_operand_char_index(MNEMONIC_COLUMN);
    options.set_space_after_operand_separator(true);
    options.set_hex_prefix("0x");
    options.set_hex_suffix("");
    options.set_uppercase_hex(false);
    options.set_branch_leading_zeros(false);
    options.set_show_branch_size(false);
    options.set_rip_relative_addresses(false);
    formatter
}

pub(super) fn write_text(
    disassembly: &Disassembly<'_>,
    selection: Selection,
    style: TextStyle,
    out: &mut dyn Write,
) -> io::Result<()> {
    let digits = format!("{:x}", disassembly.program().image.mapped_end())
        .len()
        .max(8);

    write_parts(disassembly, selection, out, &|part, first, text| {
        let mut formatter = instruction_formatter(style.syntax);
        let mut first = first;
        disassembly.each_line_in(part, selection, &mut |line| {
            let heading = matches!(line.kind, LineKind::Section | LineKind::Function);
            if heading && !first {
                text.push('\n');
            }
            first = false;

            let mut writer = LineWriter {
                disassembly,
                style,
                digits,
                text,
            };
            writer.write_line(line, formatter.as_mut());
            text.push('\n');
        });
    })
}

struct LineWriter<'w, 'd> {
    disassembly: &'w Disassembly<'d>,
    style: TextStyle,
    digits: usize,
    text: &'w mut String,
}

impl LineWriter<'_, '_> {
    fn put(&mut self, text: &str, color: &str) {
        if !self.style.colored || color.is_empty() {
            self.text.push_str(text);
            return;
        }
        self.text.push_str(color);
        self.text.push_str(text);
        self.text.push_str(RESET);
    }

    fn write_line(&mut self, line: &Line<'_>, formatter: &mut dyn Formatter) {
        match line.kind {
            LineKind::Section => self.put(&format!("section {}", line.name), DIM),
            LineKind::Function => self.function_header(line),
            LineKind::Code => self.code(line, formatter),
            LineKind::Padding => self.padding(line),
            LineKind::Elided => self.elided(line),
            LineKind::Junk | LineKind::TableData | LineKind::Unreached => self.data_bytes(line),
        }
    }

    fn function_header(&mut self, line: &Line<'_>) {
        let address = format!("{:0width$x} ", line.address, width = self.digits);
        self.put(&address, DIM);
        self.put(&format!("<{}>:", line.name), BOLD);
    }

    fn address_and_bytes(&mut self, line: &Line<'_>, bytes: &[u8]) {
        let colored = self.style.colored;
        self.text.push_str(if colored { DIM } else { "" });
        let _ = write!(
            self.text,
            "  {:0width$x}  ",
            line.address,
            width = self.digits
        );

        if self.style.show_bytes {
            let before = self.text.len();
            for &byte in bytes {
                push_hex_byte(self.text, byte);
                self.text.push(' ');
            }
            let written = self.text.len() - before;
            let padding = BYTES_COLUMN.saturating_sub(written) + 1;
            self.text.extend(std::iter::repeat_n(' ', padding));
        }
        self.text.push_str(if colored { RESET } else { "" });
    }

    fn code(&mut self, line: &Line<'_>, formatter: &mut dyn Formatter) {
        self.address_and_bytes(line, line.bytes);
        let Some(instruction) = line.instruction else {
            return;
        };

        let mut sink = TokenSink {
            text: self.text,
            symbols: self.disassembly,
            colored: self.style.colored,
            flow: instruction.flow_control(),
        };
        formatter.format(&instruction, &mut sink);
        self.notes(line);
    }

    fn notes(&mut self, line: &Line<'_>) {
        let mut notes: Vec<(String, &str)> = Vec::new();
        if let Some(outer) = line.inside {
            notes.push((format!("inside {outer:#x}"), RED));
        }
        notes.extend(line.note.map(|note| (note_text(note), RED)));
        notes.extend(line.string.clone().map(|text| (text, GREEN)));
        if notes.is_empty() {
            return;
        }

        self.put("  ;", DIM);
        for (text, color) in &notes {
            self.text.push(' ');
            self.put(text, color);
        }
    }

    fn padding(&mut self, line: &Line<'_>) {
        self.address_and_bytes(line, &[]);
        let count = line.bytes.len();
        let uniform = line.bytes.iter().all(|&byte| byte == line.bytes[0]);
        let text = match (uniform, line.bytes.first()) {
            (true, Some(0xCC)) => format!("times {count} int3"),
            (true, Some(0x90)) => format!("times {count} nop"),
            (true, Some(byte)) => format!("times {count} db {byte:#04x}"),
            _ => format!("nop     ; {count} bytes"),
        };
        self.put(&text, DIM);
    }

    fn elided(&mut self, line: &Line<'_>) {
        self.address_and_bytes(line, &[]);
        self.put(&format!("...     ; {:#x} bytes", line.bytes.len()), DIM);
    }

    fn data_bytes(&mut self, line: &Line<'_>) {
        self.address_and_bytes(line, line.bytes);
        self.text
            .push_str(if self.style.colored { DIM } else { "" });
        self.text.push_str("db      ");
        for (index, &byte) in line.bytes.iter().enumerate() {
            self.text.push_str(if index == 0 { "0x" } else { ", 0x" });
            push_hex_byte(self.text, byte);
        }
        self.text
            .push_str(if self.style.colored { RESET } else { "" });

        match line.kind {
            LineKind::Junk => self.tag("junk", RED),
            LineKind::TableData => self.tag("data", YELLOW),
            _ => self.string_tag(line.bytes),
        }
    }

    fn string_tag(&mut self, bytes: &[u8]) {
        if let Some(text) = whole_string(bytes) {
            self.tag(&text, GREEN);
        }
    }

    fn tag(&mut self, text: &str, color: &str) {
        self.put("  ;", DIM);
        self.text.push(' ');
        self.put(text, color);
    }
}

pub(super) fn note_text(note: Note) -> String {
    match note {
        Note::AlwaysTaken => "always taken".to_string(),
        Note::NeverTaken => "never taken".to_string(),
        Note::Target(target) => format!("-> {target:#x}"),
        Note::ReturnsTo(address) => format!("returns to {address:#x}"),
        Note::JumpTable(cases) => format!("{cases} targets"),
        Note::SehHandler(handler) => format!("seh handler {handler:#x}"),
        Note::LongMode => "64-bit code".to_string(),
    }
}
