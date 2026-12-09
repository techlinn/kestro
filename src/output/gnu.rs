use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{self, Write};

use iced_x86::{
    Code, Decoder, DecoderOptions, Formatter, FormatterOutput, FormatterTextKind, Instruction,
    MemorySizeOptions, Mnemonic, NumberKind, OpKind, Register,
};

use crate::analysis::{Disassembly, Label, Line, LineKind, Selection};
use crate::loader::{Bitness, FileFormat, bare_import, shown_name};
use crate::output::parts::write_parts;
use crate::output::source::{SourceMode, SourceSettings, SourceView};
use crate::output::text::{Syntax, instruction_formatter};

const BYTES_PER_LINE: usize = 7;
const SKIPPED_ZEROES: usize = 8;
const PRECEDING_LINES: u32 = 5;

pub(super) struct GnuView<'v> {
    pub(super) syntax: Syntax,
    pub(super) bytes: bool,
    pub(super) addresses: bool,
    pub(super) source: &'v SourceSettings,
}

struct Writer<'w, 'd> {
    disassembly: &'w Disassembly<'d>,
    symbols: &'w Symbols,
    view: &'w GnuView<'w>,
    source: Option<&'w SourceView<'d>>,
    full: usize,
    digits: usize,
    last: Option<(u32, u32, u32)>,
    printed: HashMap<u32, u32>,
    function: String,
    inlined: Option<&'d str>,
}

struct Sink<'s, 'd> {
    text: &'s mut String,
    disassembly: &'s Disassembly<'d>,
    symbols: &'s Symbols,
    wide: bool,
}

fn format_name(disassembly: &Disassembly<'_>) -> &'static str {
    let program = disassembly.program();
    match (program.format, program.image.bitness) {
        (FileFormat::Elf, Bitness::Bits64) => "elf64-x86-64",
        (FileFormat::Elf, Bitness::Bits32) => "elf32-i386",
        (FileFormat::Pe, Bitness::Bits64) => "pei-x86-64",
        (FileFormat::Pe, Bitness::Bits32) => "pei-i386",
        (FileFormat::MachO, _) => "mach-o-x86-64",
        (FileFormat::Raw, _) => "binary",
    }
}

fn address_digits(end: u64, full: usize) -> usize {
    let text = format!("{end:0full$x}");
    let zeros = text.bytes().take_while(|&byte| byte == b'0').count();
    let skip = zeros.saturating_sub(1) & !3;
    full - skip.min(full)
}

fn symbol_name(disassembly: &Disassembly<'_>, raw: &str, address: u64) -> String {
    if let Some((_, name)) = raw.split_once('!') {
        return format!("{}@plt", bare_import(name));
    }
    let shown = shown_name(raw).into_owned();
    let in_plt = disassembly.program().image.regions().iter().any(|region| {
        region.name.starts_with(".plt") && (region.start..region.end).contains(&address)
    });
    if in_plt && !shown.ends_with("@plt") {
        return format!("{shown}@plt");
    }
    shown
}

struct Symbols {
    coff: Option<Vec<u64>>,
}

impl Symbols {
    fn new(disassembly: &Disassembly<'_>) -> Self {
        let program = disassembly.program();
        if program.format != FileFormat::Pe {
            return Symbols { coff: None };
        }
        let mut coff: Vec<u64> = program
            .symbols
            .iter()
            .filter(|symbol| !symbol.from_export)
            .map(|symbol| symbol.address)
            .collect();
        coff.sort_unstable();
        Symbols { coff: Some(coff) }
    }

    fn before<'d>(&self, disassembly: &Disassembly<'d>, address: u64) -> Option<(u64, &'d str)> {
        let Some(coff) = &self.coff else {
            return disassembly.label_before(address);
        };
        let at = *coff.get(coff.partition_point(|&at| at <= address).checked_sub(1)?)?;
        disassembly
            .label_before(at)
            .filter(|&(found, _)| found == at)
    }

    fn from<'d>(&self, disassembly: &Disassembly<'d>, address: u64) -> Option<(u64, &'d str)> {
        let Some(coff) = &self.coff else {
            return disassembly.label_from(address);
        };
        let at = *coff.get(coff.partition_point(|&at| at < address))?;
        disassembly
            .label_before(at)
            .filter(|&(found, _)| found == at)
    }
}

fn gnu_symbol(disassembly: &Disassembly<'_>, symbols: &Symbols, address: u64) -> Option<String> {
    let import = disassembly
        .import(address)
        .filter(|_| symbols.coff.is_none());
    if let Some(import) = import {
        return Some(import.rsplit('!').next().unwrap_or(import).to_string());
    }
    let (at, raw) = symbols.before(disassembly, address)?;
    let name = symbol_name(disassembly, raw, at);
    Some(if at == address {
        name
    } else {
        format!("{name}+{:#x}", address - at)
    })
}

fn plain_mnemonic(text: &str, wide: bool) -> Option<&str> {
    let suffix = if wide { 'q' } else { 'l' };
    let stripped = text.strip_suffix(suffix)?;
    match stripped {
        "call" | "jmp" => Some(stripped),
        "push" | "pop" if wide => Some(stripped),
        _ => None,
    }
}

impl FormatterOutput for Sink<'_, '_> {
    fn write(&mut self, text: &str, kind: FormatterTextKind) {
        let plain = (kind == FormatterTextKind::Mnemonic)
            .then(|| plain_mnemonic(text, self.wide))
            .flatten();
        if let Some(plain) = plain {
            self.text.push_str(plain);
            self.text.push(' ');
            return;
        }
        self.text.push_str(text);
    }

    fn write_number(
        &mut self,
        instruction: &Instruction,
        _operand: u32,
        _instruction_operand: Option<u32>,
        text: &str,
        value: u64,
        _number_kind: NumberKind,
        kind: FormatterTextKind,
    ) {
        if matches!(
            kind,
            FormatterTextKind::LabelAddress | FormatterTextKind::FunctionAddress
        ) {
            let _ = match gnu_symbol(self.disassembly, self.symbols, value) {
                Some(place) => write!(self.text, "{value:x} <{place}>"),
                None => write!(self.text, "{value:#x}"),
            };
            return;
        }
        let implied_one = value == 1 && format!("{:?}", instruction.code()).ends_with("_1");
        self.text.push_str(if implied_one { "1" } else { text });
    }
}

fn gnu_formatter(syntax: Syntax) -> Box<dyn Formatter> {
    let mut formatter = instruction_formatter(syntax);
    let options = formatter.options_mut();
    options.set_first_operand_char_index(7);
    options.set_uppercase_keywords(true);
    options.set_hex_prefix("0x");
    options.set_hex_suffix("");
    options.set_uppercase_hex(false);
    options.set_small_hex_numbers_in_decimal(false);
    options.set_add_leading_zero_to_hex_numbers(false);
    options.set_branch_leading_zeros(false);
    options.set_show_branch_size(false);
    options.set_show_zero_displacements(true);
    options.set_space_after_operand_separator(false);
    options.set_rip_relative_addresses(true);
    options.set_show_useless_prefixes(true);
    options.set_use_pseudo_ops(false);
    if syntax == Syntax::Intel {
        options.set_memory_size_options(MemorySizeOptions::Always);
    }
    formatter
}

pub(super) fn write_gnu(
    disassembly: &Disassembly<'_>,
    (selection, file): (Selection, &str),
    view: &GnuView<'_>,
    out: &mut dyn Write,
) -> io::Result<()> {
    let program = disassembly.program();
    let full = if program.image.bitness == Bitness::Bits64 {
        16
    } else {
        8
    };
    let source = (view.source.mode != SourceMode::Off || view.source.numbers)
        .then(|| SourceView::new(program, view.source))
        .flatten();
    let symbols = Symbols::new(disassembly);
    let (before, after) = section_heads(disassembly, selection);
    let head = format!(
        "\n{file}:     file format {}\n\n{before}",
        format_name(disassembly)
    );
    out.write_all(head.as_bytes())?;
    write_parts(disassembly, selection, out, "", &|part, text| {
        let mut formatter = gnu_formatter(view.syntax);
        let mut writer = Writer {
            disassembly,
            symbols: &symbols,
            view,
            source: source.as_ref(),
            full,
            digits: 0,
            last: None,
            printed: HashMap::new(),
            function: String::new(),
            inlined: None,
        };
        disassembly.each_line_in(part, selection, &mut |line| {
            writer.line(line, formatter.as_mut(), text);
        });
    })?;
    out.write_all(after.as_bytes())
}

fn section_heads(disassembly: &Disassembly<'_>, selection: Selection) -> (String, String) {
    let start = match selection {
        Selection::Everything => return (String::new(), String::new()),
        Selection::Span(start, _) => Some(start),
        other => disassembly.selection_entry(other),
    };
    let (mut before, mut after) = (String::new(), String::new());
    let mut passed = false;
    for region in disassembly
        .program()
        .image
        .regions()
        .iter()
        .filter(|region| region.code)
    {
        let inside = start.is_some_and(|start| (region.start..region.end).contains(&start));
        let head = format!("\nDisassembly of section {}:\n", region.name);
        if passed { &mut after } else { &mut before }.push_str(&head);
        passed |= inside;
    }
    (before, after)
}

impl Writer<'_, '_> {
    fn digits_for(&mut self, address: u64) -> usize {
        if self.digits == 0 {
            let regions = self.disassembly.program().image.regions();
            let end = regions
                .iter()
                .find(|region| (region.start..region.end).contains(&address))
                .map_or(address, |region| region.end);
            self.digits = address_digits(end, self.full);
        }
        self.digits
    }

    fn address(&mut self, address: u64, text: &mut String) {
        if self.view.addresses {
            let digits = self.digits_for(address);
            let _ = write!(text, "{address:>digits$x}:");
        }
        text.push('\t');
    }

    fn line(&mut self, line: &Line<'_>, formatter: &mut dyn Formatter, text: &mut String) {
        match line.kind {
            LineKind::Section => self.section(line, text),
            LineKind::Function | LineKind::Label => self.symbol(line, text),
            LineKind::Code => self.code(line, formatter, text),
            LineKind::Padding => self.padding(line, formatter, text),
            LineKind::Elided => text.push_str("\t...\n"),
            LineKind::Junk | LineKind::TableData | LineKind::Unreached => self.data(line, text),
        }
    }

    fn symbol(&mut self, line: &Line<'_>, text: &mut String) {
        let Label::Symbol(raw) = line.name else {
            return;
        };
        if self
            .symbols
            .from(self.disassembly, line.address)
            .map(|found| found.0)
            != Some(line.address)
        {
            return;
        }
        let full = self.full;
        let name = symbol_name(self.disassembly, raw, line.address);
        let _ = writeln!(text, "\n{:0full$x} <{name}>:", line.address);
        self.last = None;
        self.inlined = None;
        if line.kind == LineKind::Function {
            self.function.clone_from(&name);
            if self.view.source.numbers && self.source.is_some() {
                let _ = writeln!(text, "{name}():");
            }
        }
    }

    fn section(&mut self, line: &Line<'_>, text: &mut String) {
        self.digits = 0;
        let _ = writeln!(text, "\nDisassembly of section {}:", line.name);
        let next = self.symbols.from(self.disassembly, line.address);
        let region = self.disassembly.program().image.regions();
        let end = region
            .iter()
            .find(|region| region.start == line.address)
            .map_or(line.address, |region| region.end);
        let full = self.full;
        match next {
            Some((at, _)) if at == line.address => {}
            Some((at, raw)) if at < end => {
                let name = symbol_name(self.disassembly, raw, at);
                let gap = at - line.address;
                let _ = writeln!(text, "\n{:0full$x} <{name}-{gap:#x}>:", line.address);
            }
            _ => {
                let _ = writeln!(text, "\n{:0full$x} <{}>:", line.address, line.name);
            }
        }
    }

    fn records(&mut self, address: u64, text: &mut String) {
        let Some(view) = self.source else {
            return;
        };
        let inlined = view.innermost(address);
        if inlined != self.inlined && self.view.source.numbers {
            let _ = writeln!(text, "{}():", inlined.unwrap_or(&self.function));
        }
        self.inlined = inlined;
        let Some(record) = view
            .record(address)
            .filter(|&record| self.last != Some(record))
        else {
            return;
        };
        let moved = self
            .last
            .is_none_or(|last| (last.0, last.1) != (record.0, record.1));
        self.last = Some(record);
        let (file, line, discriminator) = record;
        if self.view.source.numbers {
            let _ = write!(text, "{}:{line}", view.path(file));
            if discriminator != 0 {
                let _ = write!(text, " (discriminator {discriminator})");
            }
            text.push('\n');
        }
        if moved && self.view.source.mode == SourceMode::Text {
            self.context(view, (file, line), text);
        }
    }

    fn context(&mut self, view: &SourceView<'_>, (file, line): (u32, u32), text: &mut String) {
        let first = match self.printed.get(&file) {
            None => line.saturating_sub(PRECEDING_LINES).max(1),
            Some(&most) if most < line => most + 1,
            Some(_) => line,
        };
        for number in first..=line {
            if let Some(code) = view.line_text(file, number) {
                let _ = writeln!(text, "{code}");
            }
        }
        let most = self.printed.entry(file).or_insert(line);
        *most = (*most).max(line);
    }

    fn bytes(&self, bytes: &[u8], text: &mut String) {
        if !self.view.bytes {
            return;
        }
        for &byte in bytes.iter().take(BYTES_PER_LINE) {
            let _ = write!(text, "{byte:02x} ");
        }
        let missing = BYTES_PER_LINE.saturating_sub(bytes.len());
        text.extend(std::iter::repeat_n(' ', missing * 3));
        text.push('\t');
    }

    fn rest(&mut self, (address, bytes): (u64, &[u8]), text: &mut String) {
        if !self.view.bytes {
            return;
        }
        for (row, chunk) in bytes.chunks(BYTES_PER_LINE).enumerate().skip(1) {
            let offset = u64::try_from(row * BYTES_PER_LINE).unwrap_or(0);
            self.address(address + offset, text);
            for &byte in chunk {
                let _ = write!(text, "{byte:02x} ");
            }
            text.push('\n');
        }
    }

    fn code(&mut self, line: &Line<'_>, formatter: &mut dyn Formatter, text: &mut String) {
        self.records(line.address, text);
        let Some(instruction) = line.instruction else {
            return self.data(line, text);
        };
        self.address(line.address, text);
        self.bytes(line.bytes, text);
        self.instruction(&instruction, line.bytes, (formatter, text));
    }

    fn instruction(
        &mut self,
        instruction: &Instruction,
        bytes: &[u8],
        (formatter, text): (&mut dyn Formatter, &mut String),
    ) {
        let indexed = instruction.memory_index() != Register::None;
        formatter.options_mut().set_always_show_scale(indexed);
        let start = text.len();
        let mut sink = Sink {
            text,
            disassembly: self.disassembly,
            symbols: self.symbols,
            wide: self.full == 16,
        };
        formatter.format(instruction, &mut sink);
        if self.view.syntax == Syntax::Intel {
            intel_spelling(instruction, text, start);
        }
        let words = prefix_words(instruction, bytes, self.full == 16);
        if !words.is_empty() {
            spelled_prefixes(text, start, &words);
        }
        if instruction.is_ip_rel_memory_operand() {
            let target = instruction.ip_rel_memory_address();
            let _ = match gnu_symbol(self.disassembly, self.symbols, target) {
                Some(place) => write!(text, "        # {target:x} <{place}>"),
                None => write!(text, "        # {target:#x}"),
            };
        }
        text.push('\n');
        self.rest((instruction.ip(), bytes), text);
    }

    fn padding(&mut self, line: &Line<'_>, formatter: &mut dyn Formatter, text: &mut String) {
        if line.bytes.len() >= SKIPPED_ZEROES && line.bytes.iter().all(|&byte| byte == 0) {
            text.push_str("\t...\n");
            return;
        }
        let bits = if self.full == 16 { 64 } else { 32 };
        let mut decoder = Decoder::with_ip(bits, line.bytes, line.address, DecoderOptions::NONE);
        let mut instruction = Instruction::default();
        while decoder.can_decode() {
            let offset = decoder.position();
            decoder.decode_out(&mut instruction);
            let bytes = line
                .bytes
                .get(offset..decoder.position())
                .unwrap_or_default();
            self.address(instruction.ip(), text);
            self.bytes(bytes, text);
            self.instruction(&instruction, bytes, (formatter, text));
        }
    }

    fn data(&mut self, line: &Line<'_>, text: &mut String) {
        for (row, chunk) in line.bytes.chunks(BYTES_PER_LINE).enumerate() {
            let at = line.address + u64::try_from(row * BYTES_PER_LINE).unwrap_or(0);
            self.address(at, text);
            self.bytes(chunk, text);
            let listed: Vec<String> = chunk.iter().map(|byte| format!("0x{byte:x}")).collect();
            let _ = writeln!(text, ".byte {}", listed.join(","));
        }
    }
}

const MOFFS: [Code; 8] = [
    Code::Mov_AL_moffs8,
    Code::Mov_AX_moffs16,
    Code::Mov_EAX_moffs32,
    Code::Mov_RAX_moffs64,
    Code::Mov_moffs8_AL,
    Code::Mov_moffs16_AX,
    Code::Mov_moffs32_EAX,
    Code::Mov_moffs64_RAX,
];

const LEGACY_PREFIXES: [u8; 11] = [
    0x66, 0x67, 0xf0, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65,
];

fn prefix_words(instruction: &Instruction, bytes: &[u8], wide: bool) -> Vec<&'static str> {
    let legacy = bytes
        .iter()
        .take_while(|byte| LEGACY_PREFIXES.contains(byte))
        .count();
    let mut words = Vec::new();
    if instruction.mnemonic() == Mnemonic::Nop {
        let sizes = bytes
            .iter()
            .take(legacy)
            .filter(|&&byte| byte == 0x66)
            .count();
        words.extend(std::iter::repeat_n("data16", sizes.saturating_sub(1)));
        if wide && instruction.segment_prefix() == Register::CS {
            words.push("cs");
        }
    }
    let rex = bytes
        .get(legacy)
        .copied()
        .filter(|byte| (0x40..=0x4f).contains(byte));
    let default_wide = matches!(
        instruction.mnemonic(),
        Mnemonic::Push | Mnemonic::Pop | Mnemonic::Call | Mnemonic::Jmp
    );
    match rex {
        Some(0x48) if default_wide => words.push("rex.W"),
        Some(0x40) if default_wide => words.push("rex"),
        _ => {}
    }
    words
}

fn spelled_prefixes(text: &mut String, start: usize, words: &[&str]) {
    let shown = text.split_off(start);
    let plain = shown.replacen("%cs:", "", 1).replacen("cs:", "", 1);
    let (mnemonic, operands) = plain.split_once(' ').unwrap_or((plain.as_str(), ""));
    let _ = write!(
        text,
        "{} {mnemonic} {}",
        words.join(" "),
        operands.trim_start()
    );
    let trimmed = text.trim_end().len();
    text.truncate(trimmed);
}

fn intel_spelling(instruction: &Instruction, text: &mut String, start: usize) {
    let mut shown = text.split_off(start);
    if instruction.code() == Code::Mov_r64_imm64 {
        shown = shown.replacen("mov    ", "movabs ", 1);
    }
    let displacement = instruction.memory_displacement64();
    let rip_back = instruction
        .is_ip_rel_memory_operand()
        .then(|| instruction.next_ip().checked_sub(displacement))
        .flatten();
    if let Some(back) = rip_back.filter(|&back| back > 0) {
        let wrapped = displacement.wrapping_sub(instruction.next_ip());
        shown = shown.replacen(&format!("rip-{back:#x}"), &format!("rip+{wrapped:#x}"), 1);
    }
    let absolute = (0..instruction.op_count())
        .any(|operand| instruction.op_kind(operand) == OpKind::Memory)
        && !instruction.is_ip_rel_memory_operand()
        && instruction.memory_base() == Register::None
        && instruction.memory_index() == Register::None;
    if absolute {
        let bracketed = format!("[{displacement:#x}]");
        let bare = format!("{displacement:#x}");
        shown = match shown.find(&format!(":{bracketed}")) {
            Some(_) => shown.replacen(&bracketed, &bare, 1),
            None => shown.replacen(&bracketed, &format!("ds:{bare}"), 1),
        };
    }
    if MOFFS.contains(&instruction.code()) {
        shown = without_size(shown);
    }
    if implicit_stack_top(instruction) {
        shown = shown.replacen(" st,", " ", 1);
        if shown.ends_with(",st") {
            shown.truncate(shown.len() - 3);
        }
        let (mnemonic, operands) = shown.split_once(' ').unwrap_or((shown.as_str(), ""));
        shown = format!("{mnemonic:<6} {}", operands.trim_start());
    }
    text.push_str(&shown);
}

fn without_size(mut shown: String) -> String {
    for size in ["BYTE PTR ", "WORD PTR ", "DWORD PTR ", "QWORD PTR "] {
        shown = shown.replacen(&format!(",{size}"), ",", 1);
        let leading = ["ds:", "fs:"]
            .iter()
            .any(|segment| shown.contains(&format!(" {size}{segment}")));
        if leading {
            shown = shown.replacen(size, "", 1);
        }
    }
    shown
}

fn implicit_stack_top(instruction: &Instruction) -> bool {
    let x87 = format!("{:?}", instruction.mnemonic()).starts_with('F');
    let memory =
        (0..instruction.op_count()).any(|operand| instruction.op_kind(operand) == OpKind::Memory);
    let bare = matches!(
        instruction.mnemonic(),
        Mnemonic::Fld
            | Mnemonic::Fst
            | Mnemonic::Fstp
            | Mnemonic::Fxch
            | Mnemonic::Fcom
            | Mnemonic::Fcomp
            | Mnemonic::Fucom
            | Mnemonic::Fucomp
    );
    x87 && (memory || bare)
}
