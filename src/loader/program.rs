use crate::loader::fields::printable_char;
use crate::loader::image::Image;
use crate::loader::overview::Overview;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FileFormat {
    Pe,
    Elf,
    MachO,
    Raw,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    File,
    Unpacked,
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
    ResumeTarget,
    GuardCfTarget,
    SafeSehHandler,
    LandingPad,
    UnwindPart,
}

impl RootKind {
    pub(crate) fn starts_function(self) -> bool {
        !matches!(
            self,
            RootKind::ScopeTarget
                | RootKind::ResumeTarget
                | RootKind::LandingPad
                | RootKind::UnwindPart
        )
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Root {
    pub(crate) address: u64,
    pub(crate) kind: RootKind,
    pub(crate) end: Option<u64>,
}

pub(crate) const RANK_LOADER: u8 = 0;
pub(crate) const RANK_TABLE: u8 = 1;
pub(crate) const RANK_RECOVERED: u8 = 2;
pub(crate) const RANK_GENERATED: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct NameSpan {
    start: u32,
    len: u32,
}

pub(crate) struct Symbol {
    pub(crate) address: u64,
    pub(crate) name: NameSpan,
    pub(crate) is_function: bool,
    pub(crate) from_export: bool,
    pub(crate) rank: u8,
    #[expect(dead_code, reason = "items 51 and 55 read the known size")]
    pub(crate) size: Option<u64>,
}

pub(crate) struct Import {
    pub(crate) slot: u64,
    pub(crate) name: String,
}

pub(crate) fn bare_import(name: &str) -> &str {
    let function = name.rsplit('!').next().unwrap_or(name);
    if function.starts_with('?') {
        return function;
    }
    function.split('@').next().unwrap_or(function)
}

fn span_text(names: &str, span: NameSpan) -> &str {
    let start = usize::try_from(span.start).unwrap_or(usize::MAX);
    let end = start.saturating_add(usize::try_from(span.len).unwrap_or(0));
    names.get(start..end).unwrap_or_default()
}

pub(crate) struct Program {
    pub(crate) format: FileFormat,
    pub(crate) image: Image,
    pub(crate) entry: Option<u64>,
    pub(crate) roots: Vec<Root>,
    pub(crate) startup: Vec<u64>,
    pub(crate) resolvers: Vec<u64>,
    pub(crate) symbols: Vec<Symbol>,
    names: String,
    pub(crate) imports: Vec<Import>,
    pub(crate) weak_imports: Vec<u64>,
    pub(crate) pointer_slots: Vec<u64>,
    pub(crate) attached: Vec<(u64, u64)>,
    pub(crate) relocatable: bool,
    pub(crate) il_only: bool,
    pub(crate) origin: Origin,
    pub(crate) user_mode: bool,
    pub(crate) offset_table: Option<u64>,
    pub(crate) overview: Option<Overview>,
    pub(crate) source: Option<std::path::PathBuf>,
    pub(crate) debug: Option<crate::loader::debug::DebugInfo>,
    pub(crate) debug_notes: Vec<String>,
}

impl Program {
    pub(super) fn new(format: FileFormat, image: Image) -> Self {
        Program {
            format,
            image,
            entry: None,
            roots: Vec::new(),
            startup: Vec::new(),
            resolvers: Vec::new(),
            symbols: Vec::new(),
            names: String::new(),
            imports: Vec::new(),
            weak_imports: Vec::new(),
            pointer_slots: Vec::new(),
            attached: Vec::new(),
            relocatable: false,
            il_only: false,
            origin: Origin::File,
            user_mode: false,
            offset_table: None,
            overview: None,
            source: None,
            debug: None,
            debug_notes: Vec::new(),
        }
    }

    pub(super) fn finish(&mut self) {
        self.roots
            .sort_unstable_by_key(|root| (root.address, root.kind));
        let names = &self.names;
        self.symbols.sort_unstable_by(|left, right| {
            let key = |symbol: &Symbol| {
                let name = span_text(names, symbol.name);
                (symbol.address, !symbol.is_function, symbol.rank, name)
            };
            key(left).cmp(&key(right))
        });
        self.imports.sort_by_key(|import| import.slot);
        self.imports.dedup_by_key(|import| import.slot);
        self.resolvers.sort_unstable();
        self.resolvers.dedup();
        self.pointer_slots.sort_unstable();
        self.pointer_slots.dedup();
        self.symbols.shrink_to_fit();
        self.names.shrink_to_fit();
    }

    pub(super) fn add_root(&mut self, address: u64, kind: RootKind) {
        self.add_root_spanning(address, kind, None);
    }

    pub(super) fn add_root_spanning(&mut self, address: u64, kind: RootKind, end: Option<u64>) {
        self.roots.push(Root { address, kind, end });
    }

    pub(crate) fn symbol_name(&self, symbol: &Symbol) -> &str {
        span_text(&self.names, symbol.name)
    }

    pub(super) fn name_text(&self, span: NameSpan) -> &str {
        span_text(&self.names, span)
    }

    fn store(&mut self, text: &str) -> Option<NameSpan> {
        let start = u32::try_from(self.names.len()).ok()?;
        let len = u32::try_from(text.len()).ok()?;
        start.checked_add(len)?;
        self.names.push_str(text);
        Some(NameSpan { start, len })
    }

    pub(super) fn store_file_text(&mut self, at: usize, len: usize) -> Option<NameSpan> {
        let start = u32::try_from(self.names.len()).ok()?;
        let count = u32::try_from(len).ok()?;
        start.checked_add(count)?;
        let raw = self.image.file().get(at..at.checked_add(len)?)?;
        self.names
            .extend(raw.iter().map(|&byte| printable_char(byte)));
        Some(NameSpan { start, len: count })
    }

    pub(super) fn merge_duplicates(&mut self) {
        let names = &self.names;
        self.symbols.sort_by(|left, right| {
            let key = |symbol: &Symbol| {
                (
                    symbol.address,
                    span_text(names, symbol.name),
                    !symbol.is_function,
                )
            };
            key(left).cmp(&key(right))
        });
        self.symbols.dedup_by(|later, kept| {
            later.address == kept.address
                && span_text(names, later.name) == span_text(names, kept.name)
        });
        self.roots.sort_by_key(|root| (root.address, root.kind));
        self.roots
            .dedup_by(|later, kept| later.address == kept.address && later.kind == kept.kind);
    }

    pub(super) fn add_symbol(&mut self, address: u64, name: &str, is_function: bool) {
        self.add_ranked_symbol(address, name, (is_function, None), RANK_TABLE);
    }

    pub(super) fn add_ranked_symbol(
        &mut self,
        address: u64,
        name: &str,
        shape: (bool, Option<u64>),
        rank: u8,
    ) {
        if let Some(span) = self.store(name) {
            self.add_spanned_symbol(address, span, shape, rank);
        }
    }

    pub(super) fn add_spanned_symbol(
        &mut self,
        address: u64,
        name: NameSpan,
        (is_function, size): (bool, Option<u64>),
        rank: u8,
    ) {
        self.push_symbol(Symbol {
            address,
            name,
            is_function,
            from_export: false,
            rank,
            size,
        });
    }

    pub(super) fn add_export_name(&mut self, address: u64, name: &str) {
        let Some(name) = self.store(name) else {
            return;
        };
        self.push_symbol(Symbol {
            address,
            name,
            is_function: false,
            from_export: true,
            rank: RANK_LOADER,
            size: None,
        });
    }

    fn push_symbol(&mut self, symbol: Symbol) {
        if symbol.name.len > 0 {
            self.symbols.push(symbol);
        }
    }
}
