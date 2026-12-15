use std::borrow::Cow;
use std::fmt;

use iced_x86::{FlowControl, Mnemonic, OpKind, Register};

use crate::analysis::FastMap;
use crate::analysis::code_map::{Evidence, Flag};
use crate::analysis::decoder::InstructionDecoding;
use crate::analysis::flow::Flow;
use crate::analysis::hashing::FastSet;
use crate::loader::bare_import;
use crate::loader::{Program, RANK_GENERATED, shown_name};

#[derive(Clone, Copy)]
pub(crate) enum Label<'a> {
    Name(&'a str),
    Symbol(&'a str),
    Function(u64),
}

impl fmt::Display for Label<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Label::Name(name) => formatter.write_str(name),
            Label::Symbol(raw) => formatter.write_str(&shown_name(raw)),
            Label::Function(entry) => write!(formatter, "sub_{entry:x}"),
        }
    }
}

fn generated_names(program: &Program) -> Vec<u64> {
    let mut last = None;
    let chosen = program.symbols.iter().filter(|symbol| {
        let first = last != Some(symbol.address);
        last = Some(symbol.address);
        first
    });
    chosen
        .filter(|symbol| symbol.rank == RANK_GENERATED)
        .map(|symbol| symbol.address)
        .collect()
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
    derived: Vec<u64>,
    thunks: Vec<(u64, u64)>,
    imports: Vec<(u64, &'p str)>,
    sized: Vec<(u64, u64, &'p str)>,
    program: &'p Program,
}

impl<'p> Names<'p> {
    pub(super) fn collect(program: &'p Program, flow: &mut Flow<'_>) -> Self {
        let imports: Vec<(u64, &str)> = program
            .imports
            .iter()
            .map(|import| (import.slot, import.name.as_str()))
            .collect();
        let mut labels: Vec<(u64, &str)> = program
            .symbols
            .iter()
            .map(|symbol| (symbol.address, program.symbol_name(symbol)))
            .collect();
        labels.dedup_by_key(|entry| entry.0);
        let mut sized: Vec<(u64, u64, &str)> = program
            .symbols
            .iter()
            .filter(|symbol| !symbol.is_function)
            .filter_map(|symbol| Some((symbol.address, symbol.size?, program.symbol_name(symbol))))
            .filter(|entry| entry.1 > 1)
            .collect();
        sized.sort_unstable();
        let exported: Vec<u64> = program
            .symbols
            .iter()
            .filter(|symbol| symbol.from_export)
            .map(|symbol| symbol.address)
            .collect();
        let main = flow
            .program_main()
            .filter(|main| labels.iter().all(|label| label.0 != *main));
        let mut derived = generated_names(program);
        derived.extend(main);
        derived.sort_unstable();
        let mut names = Names {
            labels,
            exported,
            derived,
            functions: Vec::new(),
            thunks: Vec::new(),
            imports,
            sized,
            program,
        };
        if let Some(main) = main {
            names.labels.push((main, "main"));
            names.labels.sort_unstable();
        }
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

    pub(super) fn inside(&self, address: u64) -> Option<(&'p str, u64)> {
        let after = self.sized.partition_point(|entry| entry.0 <= address);
        let &(start, size, name) = self.sized.get(after.checked_sub(1)?)?;
        let offset = address - start;
        (offset > 0 && offset < size).then_some((name, offset))
    }

    pub(super) fn label(&self, address: u64) -> Option<Label<'p>> {
        if let Ok(found) = self.labels.binary_search_by_key(&address, |entry| entry.0) {
            return Some(Label::Symbol(self.labels[found].1));
        }
        self.functions
            .binary_search(&address)
            .ok()
            .map(|_| Label::Function(address))
    }

    pub(super) fn first_name_from(&self, address: u64) -> usize {
        self.labels.partition_point(|entry| entry.0 < address)
    }

    pub(super) fn name_at(&self, cursor: &mut usize, address: u64) -> Option<&'p str> {
        while self
            .labels
            .get(*cursor)
            .is_some_and(|entry| entry.0 < address)
        {
            *cursor += 1;
        }
        let entry = self.labels.get(*cursor)?;
        (entry.0 == address).then_some(entry.1)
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
        let unnamed = self
            .labels
            .binary_search_by_key(&address, |entry| entry.0)
            .is_err();
        if unnamed || self.derived.binary_search(&address).is_ok() {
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
        let shown = self.shown_labels();
        let exact = shown.iter().find(|entry| entry.1 == name);
        let import = || shown.iter().find(|entry| bare_import(&entry.1) == name);
        let named = exact.or_else(import).map(|entry| entry.0);
        named
            .or_else(|| self.raw_symbol(name))
            .or_else(|| self.unnamed_function(name))
            .or_else(|| c_decorated(&shown, name))
            .or_else(|| without_parameters(&shown, name))
    }

    fn shown_labels(&self) -> Vec<(u64, Cow<'p, str>)> {
        self.labels
            .iter()
            .map(|&(address, raw)| (address, shown_name(raw)))
            .collect()
    }

    fn raw_symbol(&self, name: &str) -> Option<u64> {
        let symbol = self
            .program
            .symbols
            .iter()
            .find(|symbol| self.program.symbol_name(symbol) == name)?;
        Some(symbol.address)
    }

    fn unnamed_function(&self, name: &str) -> Option<u64> {
        let entry = u64::from_str_radix(name.strip_prefix("sub_")?, 16).ok()?;
        self.functions.binary_search(&entry).ok().map(|_| entry)
    }

    pub(super) fn short_imports(&self) -> FastMap<&'p str, &'p str> {
        let imports = &self.program.imports;
        let imported: FastSet<&str> = imports.iter().map(|import| import.name.as_str()).collect();
        let mut uses: FastMap<&str, usize> = FastMap::default();
        for &raw in &imported {
            *uses.entry(bare_import(raw)).or_default() += 1;
        }
        for &(_, raw) in self
            .labels
            .iter()
            .filter(|label| !imported.contains(label.1))
        {
            *uses.entry(bare_import(raw)).or_default() += 2;
        }
        imports
            .iter()
            .map(|import| (import.name.as_str(), bare_import(&import.name)))
            .filter(|(raw, bare)| {
                raw != bare && !bare.starts_with('#') && uses.get(bare) == Some(&1)
            })
            .collect()
    }

    pub(super) fn import_slot(&self, name: &str) -> Option<u64> {
        let matches = |entry: &(u64, &str)| {
            let shown = shown_name(entry.1);
            shown == name || bare_import(&shown) == name
        };
        let raw = || {
            self.program
                .imports
                .iter()
                .find(|import| import.name == name || bare_import(&import.name) == name)
                .map(|import| import.slot)
        };
        self.imports
            .iter()
            .find(|entry| matches(entry))
            .map(|entry| entry.0)
            .or_else(raw)
    }

    pub(super) fn similar(&self, name: &str, most: usize) -> Vec<Cow<'p, str>> {
        let needle = name.to_ascii_lowercase();
        let matching = self
            .shown_labels()
            .into_iter()
            .filter(|entry| entry.1.to_ascii_lowercase().contains(&needle));
        matching.take(most).map(|entry| entry.1).collect()
    }
}

fn c_decorated(shown: &[(u64, Cow<'_, str>)], name: &str) -> Option<u64> {
    shown
        .iter()
        .find(|entry| entry.1.strip_prefix('_') == Some(name))
        .map(|entry| entry.0)
}

fn without_parameters(shown: &[(u64, Cow<'_, str>)], name: &str) -> Option<u64> {
    let call = format!("{name}(");
    let spaced = format!(" {call}");
    let mut matching = shown
        .iter()
        .filter(|entry| entry.1.starts_with(&call) || entry.1.contains(&spaced));
    let first = matching.next()?;
    matching.next().is_none().then_some(first.0)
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
