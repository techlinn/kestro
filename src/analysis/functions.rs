use iced_x86::{Mnemonic, OpKind};

use crate::analysis::Disassembly;
use crate::analysis::code_map::{Evidence, Flag, Place};
use crate::analysis::flow::Note;
use crate::analysis::names::{Label, NameSource};
use crate::loader::RootKind;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Kind {
    Entry,
    TlsCallback,
    InitRoutine,
    ExceptionHandler,
    Export,
    ImportThunk,
    JumpThunk,
    Function,
}

pub(crate) struct Function<'p> {
    pub(crate) address: u64,
    pub(crate) size: Option<u64>,
    pub(crate) bytes: u64,
    pub(crate) kind: Kind,
    pub(crate) source: NameSource,
    pub(crate) section: &'p str,
    pub(crate) evidence: Evidence,
    pub(crate) name: Label<'p>,
}

impl<'p> Disassembly<'p> {
    pub(crate) fn functions(&self) -> Vec<Function<'p>> {
        let image = &self.program.image;
        let entries: Vec<u64> = self.flow.calls().entries().collect();
        let walked: Vec<_> = entries
            .iter()
            .map(|&entry| self.walked_entry(entry))
            .collect();
        let starts: Vec<u64> = entries
            .iter()
            .zip(&walked)
            .filter_map(|(&entry, walk)| walk.map(|_| entry))
            .collect();
        let extents = self.flow.map().owned_code(image, &entries, &starts);
        let roots = self.root_kinds();

        let mut functions = Vec::new();
        for (id, &entry) in entries.iter().enumerate() {
            let Some((evidence, owner)) = walked[id] else {
                continue;
            };
            let code = extents[id];
            let own = u32::try_from(id).is_ok_and(|id| id == owner);
            let extent = (own && code.end > entry).then(|| code.end - entry);
            let thunk = self.names.thunk_end(entry).map(|end| end - entry);
            let size = self.known_size(entry).or(extent).or(thunk);
            functions.push(Function {
                address: entry,
                size,
                bytes: code.bytes,
                kind: self.kind(entry, &roots, (code.bytes, size)),
                source: self.names.source(entry),
                section: self
                    .program
                    .image
                    .region_at(entry)
                    .map_or("", |region| region.name.as_str()),
                evidence,
                name: self.names.function(entry),
            });
        }
        functions.sort_by_key(|function| function.address);
        functions
    }

    fn root_kinds(&self) -> Vec<(u64, Kind)> {
        let mut roots: Vec<(u64, Kind)> = self
            .program
            .roots
            .iter()
            .filter_map(|root| Some((root.address, root_kind(root.kind)?)))
            .collect();
        let handlers = self.flow.notes().values().filter_map(|note| match note {
            Note::SehHandler(handler) | Note::FaultsTo(handler) | Note::Handler(handler) => {
                Some((*handler, Kind::ExceptionHandler))
            }
            _ => None,
        });
        roots.extend(handlers);
        roots.sort_unstable();
        roots
    }

    fn known_size(&self, entry: u64) -> Option<u64> {
        let roots = &self.program.roots;
        let first = roots.partition_point(|root| root.address < entry);
        roots[first..]
            .iter()
            .take_while(|root| root.address == entry)
            .filter_map(|root| root.end)
            .filter(|&end| end > entry)
            .max()
            .map(|end| end - entry)
    }

    fn walked_entry(&self, entry: u64) -> Option<(Evidence, u32)> {
        if self.flow.merged().binary_search(&entry).is_ok() {
            return None;
        }
        let map = self.flow.map();
        let place = Place::at(&self.program.image, entry)?;
        let evidence = map.start_evidence(place);
        let walked = evidence != Evidence::None && map.marks(place).has(Flag::FunctionEntry);
        walked.then(|| (evidence, map.owner(place)))
    }

    fn kind(&self, entry: u64, roots: &[(u64, Kind)], extent: (u64, Option<u64>)) -> Kind {
        let first = roots.partition_point(|root| root.0 < entry);
        let from_roots = roots[first..]
            .iter()
            .take_while(|root| root.0 == entry)
            .map(|root| root.1)
            .min();
        let thunk = self
            .names
            .is_import_thunk(entry)
            .then_some(Kind::ImportThunk);
        let jump = self.jumps_on(entry, extent).then_some(Kind::JumpThunk);
        from_roots
            .into_iter()
            .chain(thunk)
            .chain(jump)
            .min()
            .unwrap_or(Kind::Function)
    }

    fn jumps_on(&self, entry: u64, (bytes, size): (u64, Option<u64>)) -> bool {
        let Some(jump) = self.decode(entry) else {
            return false;
        };
        let direct = jump.mnemonic() == Mnemonic::Jmp
            && matches!(
                jump.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            );
        let target = jump.near_branch_target();
        let inside = size.is_some_and(|size| (entry..entry.saturating_add(size)).contains(&target));
        direct
            && !inside
            && u64::try_from(jump.len()).is_ok_and(|len| len == bytes)
            && target != entry
            && self.flow.function_owner(target).is_some()
    }
}

fn root_kind(kind: RootKind) -> Option<Kind> {
    match kind {
        RootKind::Entry => Some(Kind::Entry),
        RootKind::Export => Some(Kind::Export),
        RootKind::TlsCallback => Some(Kind::TlsCallback),
        RootKind::InitRoutine => Some(Kind::InitRoutine),
        RootKind::ExceptionHandler | RootKind::SafeSehHandler => Some(Kind::ExceptionHandler),
        RootKind::Symbol
        | RootKind::UnwindStart
        | RootKind::ScopeTarget
        | RootKind::ResumeTarget
        | RootKind::GuardCfTarget
        | RootKind::LandingPad
        | RootKind::UnwindPart => None,
    }
}
