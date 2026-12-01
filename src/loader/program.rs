use crate::loader::image::Image;
use crate::loader::overview::Overview;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FileFormat {
    Pe,
    Elf,
    Raw,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum RootKind {
    Entry,
    Export,
    Symbol,
    TlsCallback,
    InitRoutine,
    UnwindStart,
    ExceptionHandler,
    ScopeTarget,
    GuardCfTarget,
    SafeSehHandler,
}

impl RootKind {
    pub(crate) fn starts_function(self) -> bool {
        self != RootKind::ScopeTarget
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Root {
    pub(crate) address: u64,
    pub(crate) kind: RootKind,
}

pub(crate) struct Symbol {
    pub(crate) address: u64,
    pub(crate) name: String,
    pub(crate) is_function: bool,
    pub(crate) from_export: bool,
}

pub(crate) struct Import {
    pub(crate) slot: u64,
    pub(crate) name: String,
}

pub(crate) struct Program {
    pub(crate) format: FileFormat,
    pub(crate) image: Image,
    pub(crate) entry: Option<u64>,
    pub(crate) roots: Vec<Root>,
    pub(crate) symbols: Vec<Symbol>,
    pub(crate) imports: Vec<Import>,
    pub(crate) pointer_slots: Vec<u64>,
    pub(crate) relocatable: bool,
    pub(crate) il_only: bool,
    pub(crate) overview: Option<Overview>,
}

impl Program {
    pub(super) fn new(format: FileFormat, image: Image) -> Self {
        Program {
            format,
            image,
            entry: None,
            roots: Vec::new(),
            symbols: Vec::new(),
            imports: Vec::new(),
            pointer_slots: Vec::new(),
            relocatable: false,
            il_only: false,
            overview: None,
        }
    }

    pub(super) fn add_root(&mut self, address: u64, kind: RootKind) {
        self.roots.push(Root { address, kind });
    }

    pub(super) fn add_symbol(&mut self, address: u64, name: String, is_function: bool) {
        self.push_symbol(Symbol {
            address,
            name,
            is_function,
            from_export: false,
        });
    }

    pub(super) fn add_export_name(&mut self, address: u64, name: String) {
        self.push_symbol(Symbol {
            address,
            name,
            is_function: false,
            from_export: true,
        });
    }

    fn push_symbol(&mut self, symbol: Symbol) {
        if !symbol.name.is_empty() {
            self.symbols.push(symbol);
        }
    }
}
