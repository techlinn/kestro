use std::borrow::Cow;
use std::fmt::Write as _;
use std::sync::Arc;

use iced_x86::{
    FlowControl, FormatterOutput, FormatterTextKind, Instruction, NumberKind, OpKind, Register,
};

use crate::analysis::FastMap;
use crate::analysis::{Disassembly, Label};
use crate::loader::{may_be_mangled, shown_name};

pub(super) const RESET: &str = "\x1b[0m";
pub(super) const DIM: &str = "\x1b[2m";
pub(super) const BOLD: &str = "\x1b[1m";
pub(super) const RED: &str = "\x1b[31m";
pub(super) const GREEN: &str = "\x1b[32m";
pub(super) const YELLOW: &str = "\x1b[33m";
const BLUE: &str = "\x1b[34m";
const MAGENTA: &str = "\x1b[35m";
pub(super) const CYAN: &str = "\x1b[36m";
const BOLD_RED: &str = "\x1b[1;31m";
const BOLD_GREEN: &str = "\x1b[1;32m";
const BOLD_YELLOW: &str = "\x1b[1;33m";

#[derive(Default)]
pub(super) struct ShownNames<'d> {
    known: FastMap<&'d str, Option<Box<str>>>,
    short: Option<Arc<FastMap<&'d str, &'d str>>>,
}

impl<'d> ShownNames<'d> {
    pub(super) fn short(short: Arc<FastMap<&'d str, &'d str>>) -> Self {
        ShownNames {
            known: FastMap::default(),
            short: Some(short),
        }
    }

    pub(super) fn shown_owned(&self, raw: &str) -> String {
        let raw = self
            .short
            .as_ref()
            .and_then(|short| short.get(raw).copied())
            .unwrap_or(raw);
        shown_name(raw).into_owned()
    }

    fn shown(&mut self, raw: &'d str) -> &str {
        let raw = self
            .short
            .as_ref()
            .and_then(|short| short.get(raw).copied())
            .unwrap_or(raw);
        if !may_be_mangled(raw) {
            return raw;
        }
        let known = self
            .known
            .entry(raw)
            .or_insert_with(|| match shown_name(raw) {
                Cow::Owned(shown) => Some(shown.into_boxed_str()),
                Cow::Borrowed(_) => None,
            });
        known.as_deref().unwrap_or(raw)
    }
}

pub(super) struct TokenSink<'s, 'd> {
    pub(super) text: &'s mut String,
    pub(super) symbols: &'s Disassembly<'d>,
    pub(super) names: &'s mut ShownNames<'d>,
    pub(super) colored: bool,
    pub(super) flow: FlowControl,
}

impl<'d> TokenSink<'_, 'd> {
    pub(super) fn put(&mut self, text: &str, color: &str) {
        if !self.colored || color.is_empty() {
            self.text.push_str(text);
            return;
        }
        self.text.push_str(color);
        self.text.push_str(text);
        self.text.push_str(RESET);
    }

    fn put_label(&mut self, label: Label<'d>, color: &str) {
        if self.colored {
            self.text.push_str(color);
        }
        match label {
            Label::Symbol(raw) => self.text.push_str(self.names.shown(raw)),
            _ => {
                let _ = write!(self.text, "{label}");
            }
        }
        if self.colored {
            self.text.push_str(RESET);
        }
    }

    fn mnemonic_color(&self) -> &'static str {
        match self.flow {
            FlowControl::Call | FlowControl::IndirectCall => BOLD_GREEN,
            FlowControl::Return => BOLD_RED,
            FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch
            | FlowControl::ConditionalBranch => BOLD_YELLOW,
            _ => "",
        }
    }

    fn named(
        &self,
        instruction: &Instruction,
        operand: Option<u32>,
        value: u64,
        kind: FormatterTextKind,
    ) -> Option<(Label<'d>, &'static str)> {
        let symbols = self.symbols;
        if matches!(
            kind,
            FormatterTextKind::LabelAddress | FormatterTextKind::FunctionAddress
        ) {
            return symbols.label(value).map(|name| (name, YELLOW));
        }

        if !fixed_cell(instruction, operand?, value) {
            return None;
        }
        let import = symbols
            .import(value)
            .map(|name| (Label::Symbol(name), GREEN));
        import.or_else(|| symbols.label(value).map(|name| (name, YELLOW)))
    }
}

fn fixed_cell(instruction: &Instruction, operand: u32, value: u64) -> bool {
    instruction.op_kind(operand) == OpKind::Memory
        && instruction.memory_index() == Register::None
        && (instruction.is_ip_rel_memory_operand() || instruction.memory_base() == Register::None)
        && instruction.memory_displacement64() == value
}

impl FormatterOutput for TokenSink<'_, '_> {
    fn write(&mut self, text: &str, kind: FormatterTextKind) {
        let color = match kind {
            FormatterTextKind::Mnemonic | FormatterTextKind::Prefix => self.mnemonic_color(),
            FormatterTextKind::Register => CYAN,
            FormatterTextKind::Number | FormatterTextKind::SelectorValue => MAGENTA,
            FormatterTextKind::Keyword
            | FormatterTextKind::Punctuation
            | FormatterTextKind::Operator => BLUE,
            FormatterTextKind::LabelAddress
            | FormatterTextKind::FunctionAddress
            | FormatterTextKind::Label
            | FormatterTextKind::Function => YELLOW,
            _ => "",
        };
        let plain_separator = kind == FormatterTextKind::Punctuation && text == ",";
        self.put(text, if plain_separator { "" } else { color });
    }

    fn write_number(
        &mut self,
        instruction: &Instruction,
        _operand: u32,
        instruction_operand: Option<u32>,
        text: &str,
        value: u64,
        _number_kind: NumberKind,
        kind: FormatterTextKind,
    ) {
        if let Some((label, color)) = self.named(instruction, instruction_operand, value, kind) {
            return self.put_label(label, color);
        }
        let inside = instruction_operand
            .filter(|&operand| fixed_cell(instruction, operand, value))
            .and_then(|_| self.symbols.inside_symbol(value));
        match inside {
            Some((name, offset)) => {
                self.put_label(Label::Symbol(name), YELLOW);
                self.put(&format!("+{offset:#x}"), MAGENTA);
            }
            None => self.write(text, kind),
        }
    }
}
