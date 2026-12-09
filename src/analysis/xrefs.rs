use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind};

use crate::analysis::code_map::{NO_OWNER, Place};
use crate::analysis::pairs::{PairMarks, Pairs, Sorted};
use crate::loader::{Image, header_string, string_at};

pub(super) const KINDS: usize = 5;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum Reference {
    Call,
    Jump,
    Branch,
    Read,
    Pointer,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) struct CrossReference {
    pub(super) to: u64,
    pub(super) from: u64,
    pub(super) kind: Reference,
}

const ALL_KINDS: [Reference; KINDS] = [
    Reference::Call,
    Reference::Jump,
    Reference::Branch,
    Reference::Read,
    Reference::Pointer,
];

pub(super) struct ReferenceTable {
    by_kind: [Pairs; KINDS],
}

impl ReferenceTable {
    pub(super) fn new(image: &Image) -> Self {
        ReferenceTable {
            by_kind: std::array::from_fn(|_| Pairs::new(image)),
        }
    }

    pub(super) fn empty_like(&self) -> Self {
        ReferenceTable {
            by_kind: self.by_kind.each_ref().map(Pairs::empty_like),
        }
    }

    fn push(&mut self, reference: CrossReference) {
        self.by_kind[reference.kind as usize].push(reference.to, reference.from);
    }

    pub(super) fn lengths(&self) -> [PairMarks; KINDS] {
        self.by_kind.each_ref().map(Pairs::marks)
    }

    pub(super) fn truncate(&mut self, lengths: [PairMarks; KINDS]) {
        for (pairs, length) in self.by_kind.iter_mut().zip(lengths) {
            pairs.truncate(length);
        }
    }

    pub(super) fn settle(&mut self, keep: impl Fn(u64) -> bool) {
        for pairs in &mut self.by_kind {
            pairs.retain(|_, from| keep(from));
            pairs.settle();
            pairs.shrink();
        }
    }

    pub(super) fn absorb(&mut self, other: ReferenceTable) {
        for (pairs, extra) in self.by_kind.iter_mut().zip(other.by_kind) {
            pairs.absorb(&extra);
        }
    }

    pub(super) fn of(&self, kind: Reference) -> Sorted<'_> {
        self.by_kind[kind as usize].iter()
    }

    fn sources(&self, kind: Reference, target: u64) -> impl Iterator<Item = u64> + '_ {
        self.by_kind[kind as usize]
            .with_first(target)
            .map(|(_, from)| from)
    }

    fn merged(&self, kinds: &[Reference]) -> Vec<CrossReference> {
        let mut all: Vec<CrossReference> = kinds
            .iter()
            .flat_map(|&kind| {
                self.of(kind)
                    .map(move |(to, from)| CrossReference { to, from, kind })
            })
            .collect();
        all.sort_unstable();
        all
    }
}

pub(super) fn instruction_references(
    image: &Image,
    instruction: &Instruction,
    from: u64,
    references: &mut ReferenceTable,
) {
    let branch = match instruction.flow_control() {
        FlowControl::Call => Some(Reference::Call),
        FlowControl::UnconditionalBranch => Some(Reference::Jump),
        FlowControl::ConditionalBranch => Some(Reference::Branch),
        _ => None,
    };
    let near = matches!(
        instruction.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    );
    if let Some(kind) = branch.filter(|_| near) {
        let to = instruction.near_branch_target();
        references.push(CrossReference { to, from, kind });
    }
    for operand in 0..instruction.op_count() {
        if let Some((to, kind)) = operand_target(image, instruction, operand) {
            references.push(CrossReference { to, from, kind });
        }
    }
}

fn operand_target(
    image: &Image,
    instruction: &Instruction,
    operand: u32,
) -> Option<(u64, Reference)> {
    let (to, kind) = match instruction.op_kind(operand) {
        OpKind::Memory if instruction.is_ip_rel_memory_operand() => (
            instruction.ip_rel_memory_address(),
            memory_kind(instruction),
        ),
        OpKind::Memory
            if instruction.memory_base() == iced_x86::Register::None
                && instruction.memory_index() == iced_x86::Register::None =>
        {
            (
                instruction.memory_displacement64(),
                memory_kind(instruction),
            )
        }
        OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64 => {
            (instruction.immediate(operand), Reference::Pointer)
        }
        _ => return None,
    };
    image.is_backed(to).then_some((to, kind))
}

fn memory_kind(instruction: &Instruction) -> Reference {
    if instruction.mnemonic() == Mnemonic::Lea {
        Reference::Pointer
    } else {
        Reference::Read
    }
}

impl crate::analysis::Disassembly<'_> {
    pub(crate) fn code_reference_pairs(&self) -> Vec<(u64, u64)> {
        self.flow
            .references()
            .merged(&ALL_KINDS)
            .iter()
            .map(|reference| (reference.to, reference.from))
            .collect()
    }

    pub(crate) fn reference_index(&self) -> ReferenceIndex<'_> {
        ReferenceIndex {
            table: self.flow.references(),
        }
    }

    pub(crate) fn string_uses(&self) -> Vec<StringUse> {
        let image = &self.program.image;
        let table = self.flow.references();
        let mut pairs: Vec<(u64, u64, bool)> = table
            .of(Reference::Pointer)
            .map(|(to, from)| (to, from, true))
            .chain(
                table
                    .of(Reference::Read)
                    .map(|(to, from)| (to, from, false)),
            )
            .collect();
        pairs.sort_unstable();
        let mut found = Vec::new();
        for group in pairs.chunk_by(|left, right| left.0 == right.0) {
            let address = group[0].0;
            let pointed = group.iter().any(|pair| pair.2);
            let text = if pointed {
                string_at(image, address)
            } else {
                header_string(image, address)
            };
            let Some(text) = text else {
                continue;
            };
            let mut users: Vec<String> = group
                .iter()
                .filter(|pair| pair.2 == pointed)
                .map(|&(_, from, _)| self.owner_name(from))
                .collect();
            users.sort_unstable();
            users.dedup();
            found.push(StringUse {
                address,
                text,
                users,
            });
        }
        found
    }

    pub(crate) fn owner_entry(&self, address: u64) -> Option<u64> {
        let map = self.flow.map();
        Place::at(&self.program.image, address)
            .and_then(|place| map.instruction_containing(place))
            .map(|place| map.owner(place))
            .filter(|&owner| owner != NO_OWNER)
            .and_then(|owner| self.flow.calls().entry(owner))
    }

    fn owner_name(&self, address: u64) -> String {
        self.owner_entry(address).map_or_else(
            || format!("{address:#x}"),
            |entry| self.names.function(entry).to_string(),
        )
    }

    pub(crate) fn code_references_to(&self, target: u64) -> Vec<u64> {
        let table = self.flow.references();
        let mut found: Vec<(u64, Reference)> = ALL_KINDS
            .iter()
            .filter(|&&kind| kind != Reference::Pointer)
            .flat_map(|&kind| table.sources(kind, target).map(move |from| (from, kind)))
            .collect();
        found.sort_unstable();
        found.into_iter().map(|(from, _)| from).collect()
    }

    pub(crate) fn selection_entry(&self, selection: crate::analysis::Selection) -> Option<u64> {
        match selection {
            crate::analysis::Selection::Function(owner) => self.flow.calls().entry(owner),
            crate::analysis::Selection::Span(start, _) => Some(start),
            _ => None,
        }
    }
}

pub(crate) struct Reach {
    pub(crate) from: u64,
    pub(crate) to: u64,
    pub(crate) kind: &'static str,
}

fn kind_name(kind: Reference) -> &'static str {
    match kind {
        Reference::Call => "call",
        Reference::Jump => "jump",
        Reference::Branch => "branch",
        Reference::Read => "read",
        Reference::Pointer => "pointer",
    }
}

impl crate::analysis::Disassembly<'_> {
    pub(crate) fn references_to(&self, targets: &[u64]) -> Vec<Reach> {
        let table = self.flow.references();
        let mut found: Vec<Reach> = targets
            .iter()
            .flat_map(|&to| {
                ALL_KINDS.iter().flat_map(move |&kind| {
                    table.sources(kind, to).map(move |from| Reach {
                        from,
                        to,
                        kind: kind_name(kind),
                    })
                })
            })
            .collect();
        found.sort_unstable_by_key(|reach| (reach.from, reach.to));
        found
    }

    pub(crate) fn references_from(&self, entry: u64) -> Vec<Reach> {
        let inside = |address: u64| self.owner_entry(address) == Some(entry);
        let mut found: Vec<Reach> = self
            .flow
            .references()
            .merged(&ALL_KINDS)
            .into_iter()
            .filter(|reference| inside(reference.from))
            .filter(|reference| match reference.kind {
                Reference::Jump | Reference::Branch => !inside(reference.to),
                Reference::Pointer => self.meaningful(reference.to),
                Reference::Call | Reference::Read => true,
            })
            .map(|reference| Reach {
                from: reference.from,
                to: reference.to,
                kind: kind_name(reference.kind),
            })
            .collect();
        found.sort_unstable_by_key(|reach| (reach.from, reach.to));
        found
    }

    fn meaningful(&self, address: u64) -> bool {
        self.import(address).is_some()
            || self.label(address).is_some()
            || self.owner_entry(address).is_some()
            || string_at(&self.program.image, address).is_some()
    }

    pub(crate) fn reference_targets(
        &self,
        query: &str,
        as_address: Option<u64>,
    ) -> Result<(String, Vec<u64>), String> {
        match self.select(query, as_address) {
            Ok(crate::analysis::Selection::ImportUses(slot, thunk)) => Ok((
                query.to_string(),
                std::iter::once(slot).chain(thunk).collect(),
            )),
            Ok(selection) => {
                let entry = self.selection_entry(selection).ok_or("no target")?;
                Ok((self.place_name(entry), vec![entry]))
            }
            Err(error) => {
                let address = self.names.address_of(query).or(as_address).ok_or(error)?;
                Ok((self.target_name(address), vec![address]))
            }
        }
    }

    pub(crate) fn inner_jumps(&self) -> Vec<(u64, u64)> {
        let table = self.flow.references();
        table
            .of(Reference::Jump)
            .chain(table.of(Reference::Branch))
            .filter(|&(to, from)| {
                let owner = self.owner_entry(from);
                owner.is_some() && owner == self.owner_entry(to)
            })
            .map(|(to, from)| (from, to))
            .collect()
    }

    pub(crate) fn place_name(&self, address: u64) -> String {
        match self.owner_entry(address) {
            Some(entry) if entry == address => self.names.function(entry).to_string(),
            Some(entry) => format!("{}+{:#x}", self.names.function(entry), address - entry),
            None => format!("{address:#x}"),
        }
    }

    pub(crate) fn target_name(&self, address: u64) -> String {
        if let Some(import) = self.import(address) {
            return crate::loader::shown_name(import).into_owned();
        }
        if let Some(label) = self.label(address) {
            return label.to_string();
        }
        if let Some(text) = string_at(&self.program.image, address) {
            return text;
        }
        self.place_name(address)
    }
}

pub(crate) struct ReferenceIndex<'t> {
    table: &'t ReferenceTable,
}

impl ReferenceIndex<'_> {
    pub(crate) fn sources(&self, target: u64) -> impl Iterator<Item = u64> {
        let mut found: Vec<u64> = ALL_KINDS
            .iter()
            .filter(|&&kind| kind != Reference::Pointer)
            .flat_map(|&kind| self.table.sources(kind, target))
            .collect();
        found.sort_unstable();
        found.dedup();
        found.into_iter()
    }
}

pub(crate) struct StringUse {
    pub(crate) address: u64,
    pub(crate) text: String,
    pub(crate) users: Vec<String>,
}
