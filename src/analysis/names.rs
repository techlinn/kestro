use std::fmt;

use iced_x86::{FlowControl, Mnemonic, OpKind, Register};

use crate::analysis::code_map::{Evidence, Flag};
use crate::analysis::decoder::InstructionDecoding;
use crate::analysis::flow::Flow;
use crate::loader::Program;

#[derive(Clone, Copy)]
pub(crate) enum Label<'a> {
    Name(&'a str),
    Function(u64),
}

impl fmt::Display for Label<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Label::Name(name) => formatter.write_str(name),
            Label::Function(entry) => write!(formatter, "sub_{entry:x}"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NameSource {
    Symbol,
    Export,
    Import,
    Generated,
}

pub(super) struct Names<'p> {
    labels: Vec<(u64, &'p str)>,
    exported: Vec<u64>,
    functions: Vec<u64>,
    thunks: Vec<(u64, u64)>,
    imports: Vec<(u64, &'p str)>,
}

impl<'p> Names<'p> {
    pub(super) fn collect(program: &'p Program, flow: &mut Flow<'_>) -> Self {
        let mut imports: Vec<(u64, &str)> = program
            .imports
            .iter()
            .map(|import| (import.slot, import.name.as_str()))
            .collect();
        imports.sort_unstable();
        imports.dedup_by_key(|entry| entry.0);

        let mut ranked: Vec<(u64, bool, &str)> = program
            .symbols
            .iter()
            .map(|symbol| (symbol.address, !symbol.is_function, symbol.name.as_str()))
            .collect();
        ranked.sort_unstable();
        ranked.dedup_by_key(|entry| entry.0);
        let labels = ranked.into_iter().map(|entry| (entry.0, entry.2)).collect();

        let mut exported: Vec<u64> = program
            .symbols
            .iter()
            .filter(|symbol| symbol.from_export)
            .map(|symbol| symbol.address)
            .collect();
        exported.sort_unstable();
        let mut names = Names {
            labels,
            exported,
            functions: Vec::new(),
            thunks: Vec::new(),
            imports,
        };
        names.add_function_labels(program, flow);
        names
    }

    fn add_function_labels(&mut self, program: &Program, flow: &mut Flow<'_>) {
        let image = &program.image;
        let entries: Vec<u64> = flow.calls().entries().collect();
        let mut thunks = Vec::new();

        for entry in entries {
            let is_entry = flow.map().marks_at(image, entry).has(Flag::FunctionEntry);
            let named = self
                .labels
                .binary_search_by_key(&entry, |label| label.0)
                .is_ok();
            if !is_entry || named || flow.map().evidence_at(image, entry) == Evidence::None {
                continue;
            }
            let thunk = thunk_slot(flow.decoding(), entry);
            match thunk.and_then(|(slot, end)| Some((self.import(slot)?, end))) {
                Some((import, end)) => thunks.push((entry, end, import)),
                None => self.functions.push(entry),
            }
        }

        self.thunks = thunks.iter().map(|thunk| (thunk.0, thunk.1)).collect();
        self.thunks.sort_unstable();
        self.labels
            .extend(thunks.iter().map(|thunk| (thunk.0, thunk.2)));
        self.labels.sort_unstable();
        self.labels.dedup_by_key(|entry| entry.0);
        self.functions.sort_unstable();
        self.functions.dedup();
    }

    pub(super) fn label(&self, address: u64) -> Option<Label<'p>> {
        if let Ok(found) = self.labels.binary_search_by_key(&address, |entry| entry.0) {
            return Some(Label::Name(self.labels[found].1));
        }
        self.functions
            .binary_search(&address)
            .ok()
            .map(|_| Label::Function(address))
    }

    pub(super) fn is_import_thunk(&self, entry: u64) -> bool {
        self.thunk_end(entry).is_some()
    }

    pub(super) fn thunk_end(&self, entry: u64) -> Option<u64> {
        let found = self
            .thunks
            .binary_search_by_key(&entry, |thunk| thunk.0)
            .ok()?;
        Some(self.thunks[found].1)
    }

    pub(super) fn source(&self, address: u64) -> NameSource {
        if self.is_import_thunk(address) {
            return NameSource::Import;
        }
        if self
            .labels
            .binary_search_by_key(&address, |entry| entry.0)
            .is_err()
        {
            return NameSource::Generated;
        }
        if self.exported.binary_search(&address).is_ok() {
            NameSource::Export
        } else {
            NameSource::Symbol
        }
    }

    pub(super) fn import(&self, slot: u64) -> Option<&'p str> {
        let found = self
            .imports
            .binary_search_by_key(&slot, |entry| entry.0)
            .ok()?;
        Some(self.imports[found].1)
    }

    pub(super) fn function(&self, entry: u64) -> Label<'p> {
        self.label(entry).unwrap_or(Label::Function(entry))
    }

    pub(super) fn address_of(&self, name: &str) -> Option<u64> {
        let exact = self.labels.iter().find(|entry| entry.1 == name);
        let import = || {
            self.labels
                .iter()
                .find(|entry| entry.1.rsplit('!').next() == Some(name))
        };
        let named = exact.or_else(import).map(|entry| entry.0);
        named.or_else(|| self.unnamed_function(name))
    }

    fn unnamed_function(&self, name: &str) -> Option<u64> {
        let entry = u64::from_str_radix(name.strip_prefix("sub_")?, 16).ok()?;
        self.functions.binary_search(&entry).ok().map(|_| entry)
    }

    pub(super) fn import_slot(&self, name: &str) -> Option<u64> {
        let matches =
            |entry: &&(u64, &str)| entry.1 == name || entry.1.rsplit('!').next() == Some(name);
        self.imports.iter().find(matches).map(|entry| entry.0)
    }

    pub(super) fn similar(&self, name: &str, most: usize) -> Vec<&'p str> {
        let needle = name.to_ascii_lowercase();
        let matching = self
            .labels
            .iter()
            .filter(|entry| entry.1.to_ascii_lowercase().contains(&needle));
        matching.take(most).map(|entry| entry.1).collect()
    }
}

fn thunk_slot(decoding: &mut InstructionDecoding<'_>, entry: u64) -> Option<(u64, u64)> {
    let mode = decoding.image().bitness;
    let first = decoding.decode(mode, entry)?;
    let marker = matches!(first.mnemonic(), Mnemonic::Endbr64 | Mnemonic::Endbr32);
    let jump = if marker {
        decoding.decode(mode, first.next_ip())?
    } else {
        first
    };

    let through_cell = jump.flow_control() == FlowControl::IndirectBranch
        && jump.op0_kind() == OpKind::Memory
        && jump.memory_index() == Register::None;
    let fixed = jump.is_ip_rel_memory_operand() || jump.memory_base() == Register::None;
    (through_cell && fixed).then_some((jump.memory_displacement64(), jump.next_ip()))
}
