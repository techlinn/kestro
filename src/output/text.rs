use std::fmt::Write as _;
use std::io::{self, Write};

use iced_x86::{Formatter, GasFormatter, IntelFormatter};

use crate::analysis::{
    Disassembly, Layer, Line, LineKind, Note, ReferenceIndex, Selection, SystemTable,
    linux_system_call,
};
use crate::loader::whole_string;
use crate::output::arguments::{ArgumentWindow, Held};
use crate::output::arrows::{ArrowStyle, Arrows};
use crate::output::parts::write_parts;
use crate::output::push_hex_byte;
use crate::output::source::{
    SourceMode, SourceSettings, SourceState, SourceView, before_code, no_source_note,
};
use crate::output::tokens::{BOLD, CYAN, DIM, GREEN, RED, RESET, ShownNames, TokenSink, YELLOW};

const MNEMONIC_COLUMN: u32 = 8;
const BYTES_COLUMN: usize = 25;
const SHOWN_XREFS: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Syntax {
    Intel,
    Att,
}

#[derive(Clone, Copy)]
pub(super) struct TextStyle {
    pub(super) colored: bool,
    pub(super) show_bytes: bool,
    pub(super) addresses: bool,
    pub(super) syntax: Syntax,
    pub(super) arrows: ArrowStyle,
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
    (selection, settings): (Selection, &SourceSettings),
    style: TextStyle,
    out: &mut dyn Write,
) -> io::Result<()> {
    let view = (settings.mode != SourceMode::Off)
        .then(|| SourceView::new(disassembly.program(), settings))
        .flatten();
    if settings.mode != SourceMode::Off {
        let header = view.as_ref().map_or_else(
            || no_source_note(disassembly.program()),
            SourceView::summary,
        );
        out.write_all(header.as_bytes())?;
    }
    write_listing(disassembly, (selection, view.as_ref()), style, out)?;
    if matches!(selection, Selection::Everything) {
        write_layers(disassembly, style, out)?;
    }
    Ok(())
}

fn write_listing<'s, 'd>(
    disassembly: &'s Disassembly<'d>,
    (selection, source): (Selection, Option<&SourceView<'d>>),
    style: TextStyle,
    out: &mut dyn Write,
) -> io::Result<()> {
    let digits = format!("{:x}", disassembly.program().image.mapped_end())
        .len()
        .max(8);

    let xrefs = disassembly.reference_index();
    let arrows = (style.arrows != ArrowStyle::Off)
        .then(|| Arrows::new(disassembly, style.arrows, style.colored));
    write_parts(disassembly, selection, out, "\n", &|part, text| {
        let mut formatter = instruction_formatter(style.syntax);
        let mut names = ShownNames::default();
        let mut state = SourceState::default();
        let mut window = ArgumentWindow::new(disassembly);
        let mut emit = |held: Held<'s>, text: &mut String| {
            if matches!(held.line.kind, LineKind::Section | LineKind::Function) {
                text.push('\n');
            }
            let mut writer = LineWriter {
                disassembly,
                xrefs: &xrefs,
                names: &mut names,
                style,
                digits,
                text,
                source: source.map(|view| (view, &mut state)),
                argument: held.argument,
                arrows: arrows.as_ref(),
            };
            writer.write_line(&held.line, formatter.as_mut());
            text.push('\n');
        };
        disassembly.each_line_in(part, selection, &mut |line| {
            window.push(line, disassembly, &xrefs);
            while let Some(held) = window.ready() {
                emit(held, text);
            }
        });
        while let Some(held) = window.rest() {
            emit(held, text);
        }
    })
}

fn write_layers(
    disassembly: &Disassembly<'_>,
    style: TextStyle,
    out: &mut dyn Write,
) -> io::Result<()> {
    disassembly.each_layer(|number, layer, analysed| {
        let header = format!(
            "\nlayer {} at 0x{:x}, written by 0x{:x}\n",
            number + 1,
            layer.start,
            layer.writer
        );
        out.write_all(header.as_bytes())?;
        match analysed {
            Some(layer_disassembly) => {
                write_listing(layer_disassembly, (Selection::Everything, None), style, out)
            }
            None => write_walked(layer, style, out),
        }
    })
}

fn write_walked(layer: &Layer, style: TextStyle, out: &mut dyn Write) -> io::Result<()> {
    let mut formatter = instruction_formatter(style.syntax);
    let mut text = String::new();
    for instruction in layer.starts.iter().filter_map(|&at| layer.instruction(at)) {
        let mut code = String::new();
        formatter.format(&instruction, &mut code);
        let name = layer
            .name(instruction.ip())
            .map_or(String::new(), |name| format!("  ; {name}"));
        let _ = writeln!(text, "  {:08x}  {code}{name}", instruction.ip());
    }
    out.write_all(text.as_bytes())
}

struct LineWriter<'w, 'd> {
    disassembly: &'w Disassembly<'d>,
    xrefs: &'w ReferenceIndex<'w>,
    names: &'w mut ShownNames<'d>,
    style: TextStyle,
    digits: usize,
    text: &'w mut String,
    source: Option<(&'w SourceView<'d>, &'w mut SourceState<'d>)>,
    argument: Option<&'static str>,
    arrows: Option<&'w Arrows>,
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

    fn open(&mut self, color: &str) {
        if self.style.colored && !color.is_empty() {
            self.text.push_str(color);
        }
    }

    fn close(&mut self, color: &str) {
        if self.style.colored && !color.is_empty() {
            self.text.push_str(RESET);
        }
    }

    fn source_markers(&mut self, line: &Line<'_>) {
        let Some((view, state)) = self.source.as_mut() else {
            return;
        };
        if line.kind == LineKind::Function {
            state.reset();
            return;
        }
        if line.kind != LineKind::Code {
            return;
        }
        let mut indent = String::from("  ");
        if self.style.addresses {
            indent.extend(std::iter::repeat_n(' ', self.digits + 2));
        }
        if self.style.show_bytes {
            indent.extend(std::iter::repeat_n(' ', BYTES_COLUMN + 1));
        }
        if let Some(arrows) = self.arrows {
            indent.push_str(&arrows.through(line.address));
        }
        let mut markers = String::new();
        before_code(view, state, line.address, &indent, &mut markers);
        for marker in markers.lines() {
            self.put(marker, DIM);
            self.text.push('\n');
        }
    }

    fn write_line(&mut self, line: &Line<'_>, formatter: &mut dyn Formatter) {
        self.source_markers(line);
        match line.kind {
            LineKind::Section => self.put(&format!("section {}", line.name), DIM),
            LineKind::Function => self.function_header(line),
            LineKind::Label => self.label(line),
            LineKind::Code => self.code(line, formatter),
            LineKind::Padding => self.padding(line),
            LineKind::Elided => self.elided(line),
            LineKind::Junk | LineKind::TableData | LineKind::Unreached => self.data_bytes(line),
        }
    }

    fn function_header(&mut self, line: &Line<'_>) {
        if self.style.addresses {
            self.open(DIM);
            let _ = write!(self.text, "{:0width$x} ", line.address, width = self.digits);
            self.close(DIM);
        }
        self.open(BOLD);
        let _ = write!(self.text, "<{}>:", line.name);
        self.close(BOLD);
        self.xref_note(line.address);
    }

    fn xref_note(&mut self, address: u64) {
        let sources: Vec<u64> = self.xrefs.sources(address).collect();
        let Some(first) = sources.first() else {
            return;
        };
        let mut note = format!("  ; xref from {first:#x}");
        for source in sources.iter().skip(1).take(SHOWN_XREFS - 1) {
            let _ = write!(note, ", {source:#x}");
        }
        if sources.len() > SHOWN_XREFS {
            let _ = write!(note, " and {} more", sources.len() - SHOWN_XREFS);
        }
        self.put(&note, DIM);
    }

    fn label(&mut self, line: &Line<'_>) {
        self.open(DIM);
        self.push_address(line.address);
        self.close(DIM);
        self.gutter(line.address);
        self.open(BOLD);
        let _ = write!(self.text, "{}:", line.name);
        self.close(BOLD);
        self.xref_note(line.address);
    }

    fn push_address(&mut self, address: u64) {
        if self.style.addresses {
            let _ = write!(self.text, "  {address:0width$x}  ", width = self.digits);
        } else {
            self.text.push_str("  ");
        }
    }

    fn address_and_bytes(&mut self, line: &Line<'_>, bytes: &[u8]) {
        let colored = self.style.colored;
        self.text.push_str(if colored { DIM } else { "" });
        self.push_address(line.address);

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
        self.gutter(line.address);
    }

    fn gutter(&mut self, address: u64) {
        if let Some(arrows) = self.arrows {
            arrows.gutter(address, self.text);
        }
    }

    fn code(&mut self, line: &Line<'_>, formatter: &mut dyn Formatter) {
        self.address_and_bytes(line, line.bytes);
        let Some(instruction) = line.instruction else {
            return;
        };

        let mut sink = TokenSink {
            text: self.text,
            symbols: self.disassembly,
            names: self.names,
            colored: self.style.colored,
            flow: instruction.flow_control(),
        };
        formatter.format(&instruction, &mut sink);
        self.notes(line);
    }

    fn notes(&mut self, line: &Line<'_>) {
        if line.inside.is_none()
            && line.note.is_none()
            && line.string.is_none()
            && self.argument.is_none()
        {
            return;
        }
        self.put("  ;", DIM);
        if let Some(name) = self.argument {
            self.text.push(' ');
            self.put(name, CYAN);
        }
        if let Some(outer) = line.inside {
            self.text.push(' ');
            self.open(RED);
            let _ = write!(self.text, "inside {outer:#x}");
            self.close(RED);
        }
        if let Some(note) = line.note {
            let color = if note == Note::NoEffect { DIM } else { RED };
            self.text.push(' ');
            self.put(&note_text(note), color);
        }
        if let Some(text) = &line.string {
            self.text.push(' ');
            self.put(text, GREEN);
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
        Note::FaultsTo(handler) => format!("faults to {handler:#x}"),
        Note::Handler(handler) => format!("handler {handler:#x}"),
        Note::ResumesAt(resume) => format!("faults, resumes at {resume:#x}"),
        Note::WritesCode(address) => format!("writes code at {address:#x}"),
        Note::Flattened(successor) => format!("really goes to {successor:#x}"),
        Note::BytecodeDispatch(handlers) => format!("bytecode dispatcher, {handlers} handlers"),
        Note::NoEffect => "no effect".to_string(),
        Note::SystemCall(number, SystemTable::Windows) => {
            format!("system call {number:#x}, its meaning depends on the Windows build")
        }
        Note::SystemCall(number, table) => {
            let wide = table == SystemTable::Linux64;
            linux_system_call(number, wide).map_or_else(
                || format!("system call {number}"),
                |name| format!("system call {name} ({number})"),
            )
        }
        Note::LongMode => "64-bit code".to_string(),
    }
}
