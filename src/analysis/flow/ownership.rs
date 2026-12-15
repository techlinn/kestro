use iced_x86::{FlowControl, Mnemonic, OpKind};

use crate::analysis::code_map::{Evidence, Flag, NO_OWNER, Place, PlaceBits};
use crate::analysis::flow::Flow;
use crate::analysis::hashing::{FastMap, FastSet};
use crate::analysis::xrefs::Reference;
use crate::loader::{Bitness, FileFormat, RootKind};

const MOST_INSTRUCTION_LEN: u64 = 15;

struct Flood {
    entry: u64,
    id: u32,
    entries: PlaceBits,
    sources: PlaceBits,
    claimed: PlaceBits,
    shared: PlaceBits,
    passed: FastSet<u64>,
    pending: Vec<u64>,
}

fn nearness(entry: u64, address: u64) -> (bool, u64) {
    if entry <= address {
        (true, entry)
    } else {
        (false, u64::MAX - entry)
    }
}

impl Flow<'_> {
    pub(in crate::analysis) fn assign_owners(&mut self) {
        let mut entries: Vec<(u64, u32)> = self
            .calls
            .entries()
            .zip(0..)
            .filter(|&(entry, _)| self.walked_entry(entry))
            .collect();
        entries.sort_unstable();
        for target in self.thunk_targets(&entries) {
            let id = self.calls.function_id(target);
            if id != NO_OWNER {
                self.map.set_at(self.image, target, Flag::FunctionEntry);
                entries.push((target, id));
            }
        }
        entries.sort_unstable();
        for &(pad, function) in &self.program.attached {
            self.edges.push(function, pad);
        }
        self.edges.settle();
        self.edges.shrink();
        self.flood_all(&entries);

        let mut parts = self.cold_parts(&entries);
        parts.extend(self.fallen_into(&entries));
        parts.sort_unstable();
        let shared = self.shared_targets(&entries, &parts);
        self.merged = parts
            .iter()
            .filter_map(|&(cold, _)| self.calls.entry(cold))
            .collect();
        self.merged.sort_unstable();
        if self.merged.is_empty() && shared.is_empty() {
            return;
        }
        for target in shared {
            let id = self.calls.function_id(target);
            self.map.set_at(self.image, target, Flag::FunctionEntry);
            entries.push((target, id));
        }
        entries.retain(|entry| self.merged.binary_search(&entry.0).is_err());
        entries.sort_unstable();
        self.flood_all(&entries);
    }

    fn shared_targets(&self, entries: &[(u64, u32)], parts: &[(u32, u32)]) -> Vec<u64> {
        let parents: FastMap<u32, u32> = parts.iter().copied().collect();
        let jumps = [Reference::Jump, Reference::Branch]
            .into_iter()
            .flat_map(|kind| self.references.of(kind));
        let mut owners: Vec<(u64, u32)> = jumps
            .filter(|&(to, _)| entries.binary_search_by_key(&to, |entry| entry.0).is_err())
            .filter_map(|(to, from)| {
                let owner = self.owner_at(from);
                let owner = parents.get(&owner).copied().unwrap_or(owner);
                let entry = self.calls.entry(owner)?;
                let outside = self.outside_extent(owner, to) == Some(true);
                (outside && self.is_established(entry)).then_some((to, owner))
            })
            .collect();
        owners.sort_unstable();
        owners.dedup();
        let mut shared: Vec<u64> = owners
            .windows(2)
            .filter(|pair| pair[0].0 == pair[1].0)
            .map(|pair| pair[0].0)
            .filter(|&target| self.starts_instruction(target))
            .collect();
        shared.dedup();
        shared
    }

    fn thunk_targets(&mut self, entries: &[(u64, u32)]) -> Vec<u64> {
        if self.program.format != FileFormat::Pe {
            return Vec::new();
        }
        let mode = self.image.bitness;
        let jumps: Vec<(u64, u64)> = entries
            .iter()
            .filter_map(|&(entry, _)| Some((entry, self.decoding.decode(mode, entry)?)))
            .filter(|(_, instruction)| {
                instruction.mnemonic() == Mnemonic::Jmp
                    && matches!(
                        instruction.op0_kind(),
                        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                    )
            })
            .map(|(entry, instruction)| (entry, instruction.near_branch_target()))
            .collect();
        let mut targets: Vec<u64> = jumps
            .into_iter()
            .filter(|&(entry, target)| target != entry)
            .map(|(_, target)| target)
            .filter(|&target| {
                entries
                    .binary_search_by_key(&target, |entry| entry.0)
                    .is_err()
            })
            .filter(|&target| self.starts_instruction(target))
            .collect();
        targets.sort_unstable();
        targets.dedup();
        targets
    }

    fn is_established(&self, entry: u64) -> bool {
        let roots = &self.program.roots;
        let first = roots.partition_point(|root| root.address < entry);
        let rooted = roots[first..]
            .iter()
            .take_while(|root| root.address == entry)
            .any(|root| root.kind.starts_function());
        rooted || self.called.contains(&entry)
    }

    fn starts_instruction(&self, address: u64) -> bool {
        Place::at(self.image, address)
            .is_some_and(|place| self.map.start_evidence(place) != Evidence::None)
    }

    pub(in crate::analysis) fn merged(&self) -> &[u64] {
        &self.merged
    }

    fn flood_all(&mut self, entries: &[(u64, u32)]) {
        self.map.clear_owners();
        let mut flood = Flood {
            entry: 0,
            id: 0,
            entries: self.places_of(entries.iter().map(|entry| entry.0)),
            sources: self.places_of(self.edges.iter().map(|edge| edge.0)),
            claimed: self.map.place_bits(),
            shared: self.map.place_bits(),
            passed: FastSet::default(),
            pending: Vec::new(),
        };
        for &(entry, id) in entries {
            flood.entry = entry;
            flood.id = id;
            flood.passed.clear();
            flood.pending.push(entry);
            while let Some(address) = flood.pending.pop() {
                self.flood_run(address, &mut flood);
            }
        }
        self.shared_code = flood.shared.count();
        self.map.keep_owners_of(flood.claimed);
    }

    pub(in crate::analysis) fn shared_code(&self) -> u64 {
        self.shared_code
    }

    fn places_of(&self, addresses: impl Iterator<Item = u64>) -> PlaceBits {
        let mut bits = self.map.place_bits();
        for place in addresses.filter_map(|address| Place::at(self.image, address)) {
            bits.insert(place);
        }
        bits
    }

    fn cold_parts(&mut self, entries: &[(u64, u32)]) -> Vec<(u32, u32)> {
        let candidates: FastMap<u64, (u32, bool)> = entries
            .iter()
            .filter_map(|&(entry, id)| Some((entry, (id, self.cold_shape(entry)?))))
            .collect();
        let mut parents: FastMap<u32, Option<u32>> = FastMap::default();
        let into_cold: Vec<(u64, u32, bool)> = self
            .edges
            .iter()
            .filter_map(|(from, to)| {
                let &(cold, needs_branch) = candidates.get(&to)?;
                Some((from, cold, needs_branch))
            })
            .collect();
        for (from, cold, needs_branch) in into_cold {
            let owner = Some(self.owner_at(from)).filter(|&owner| {
                owner != cold
                    && self.calls.entry(owner).is_some()
                    && (!needs_branch || self.branches_from(from))
            });
            let parent = parents.entry(cold).or_insert(owner);
            if *parent != owner {
                *parent = None;
            }
        }
        let mut merged: Vec<(u32, u32)> = parents
            .into_iter()
            .filter_map(|(cold, parent)| Some((cold, parent?)))
            .collect();
        merged.sort_unstable();
        merged
    }

    // Tiny C puts .pdata starts after the prologue
    fn fallen_into(&mut self, entries: &[(u64, u32)]) -> Vec<(u32, u32)> {
        if self.program.format != FileFormat::Pe {
            return Vec::new();
        }
        let targets: FastSet<u64> = [Reference::Jump, Reference::Branch]
            .into_iter()
            .flat_map(|kind| self.references.of(kind))
            .map(|(to, _)| to)
            .collect();
        let candidates: Vec<(u64, u32)> = entries
            .iter()
            .copied()
            .filter(|&(entry, _)| !targets.contains(&entry) && self.only_unwind_start(entry))
            .collect();
        candidates
            .into_iter()
            .filter_map(|(entry, id)| {
                let before = self.plain_before(entry)?;
                let parent = self.owner_at(before);
                (parent != id && self.calls.entry(parent).is_some()).then_some((id, parent))
            })
            .collect()
    }

    fn only_unwind_start(&self, entry: u64) -> bool {
        if self.called.contains(&entry) || self.program.entry == Some(entry) {
            return false;
        }
        let roots = &self.program.roots;
        let first = roots.partition_point(|root| root.address < entry);
        let mut kinds = roots[first..]
            .iter()
            .take_while(|root| root.address == entry)
            .map(|root| root.kind)
            .peekable();
        kinds.peek().is_some() && kinds.all(|kind| kind == RootKind::UnwindStart)
    }

    fn plain_before(&mut self, entry: u64) -> Option<u64> {
        let mode = self.image.bitness;
        let start = (1..=MOST_INSTRUCTION_LEN)
            .map(|back| entry.wrapping_sub(back))
            .find(|&start| self.starts_instruction(start))?;
        let instruction = self.decoding.decode(mode, start)?;
        let filler = matches!(instruction.mnemonic(), Mnemonic::Nop | Mnemonic::Int3);
        let plain = instruction.flow_control() == FlowControl::Next && !filler;
        (plain && instruction.next_ip() == entry).then_some(start)
    }

    // Some(true): a plain unwind start that every way in must reach by a branch
    fn cold_shape(&self, entry: u64) -> Option<bool> {
        if self.called.contains(&entry) || self.program.entry == Some(entry) {
            return None;
        }
        let roots = &self.program.roots;
        let first = roots.partition_point(|root| root.address < entry);
        let kinds: Vec<RootKind> = roots[first..]
            .iter()
            .take_while(|root| root.address == entry)
            .map(|root| root.kind)
            .collect();
        let allowed = |kind: &RootKind| {
            matches!(
                kind,
                RootKind::UnwindPart | RootKind::UnwindStart | RootKind::Symbol
            )
        };
        if kinds.is_empty() || !kinds.iter().all(allowed) {
            return None;
        }
        if kinds.contains(&RootKind::Symbol) && !self.named_cold(entry) {
            return None;
        }
        if kinds.contains(&RootKind::UnwindPart) {
            return Some(false);
        }
        if self.program.format == FileFormat::Pe {
            return None;
        }
        kinds.contains(&RootKind::UnwindStart).then_some(true)
    }

    fn named_cold(&self, entry: u64) -> bool {
        let symbols = &self.program.symbols;
        let first = symbols.partition_point(|symbol| symbol.address < entry);
        symbols[first..]
            .iter()
            .take_while(|symbol| symbol.address == entry)
            .any(|symbol| self.program.symbol_name(symbol).contains(".cold"))
    }

    fn branches_from(&mut self, address: u64) -> bool {
        let mode = self.image.bitness;
        self.decoding
            .decode(mode, address)
            .is_some_and(|instruction| instruction.flow_control() == FlowControl::ConditionalBranch)
    }

    fn owner_at(&self, address: u64) -> u32 {
        Place::at(self.image, address).map_or(NO_OWNER, |place| self.map.owner(place))
    }

    fn walked_entry(&self, entry: u64) -> bool {
        Place::at(self.image, entry).is_some_and(|place| {
            self.map.start_evidence(place) != Evidence::None
                && self.map.marks(place).has(Flag::FunctionEntry)
        })
    }

    fn flood_run(&mut self, address: u64, flood: &mut Flood) {
        let mut next = Place::at(self.image, address).map(|place| (address, place));
        while let Some((address, place)) = next {
            next = self.flood_into(address, place, flood);
        }
    }

    fn flood_into(
        &mut self,
        address: u64,
        place: Place,
        flood: &mut Flood,
    ) -> Option<(u64, Place)> {
        let other_entry = address != flood.entry && flood.entries.has(place);
        if other_entry || self.map.start_evidence(place) == Evidence::None {
            return None;
        }
        if flood.claimed.insert(place) {
            self.map.set_owner(place, flood.id);
            return self.expand(place, address, flood);
        }

        let owner = self.map.owner(place);
        if owner == flood.id || !flood.passed.insert(address) {
            return None;
        }
        flood.shared.insert(place);
        let other = self.calls.entry(owner).unwrap_or(u64::MAX);
        if nearness(flood.entry, address) > nearness(other, address) {
            self.map.set_owner(place, flood.id);
        }
        self.expand(place, address, flood)
    }

    fn expand(&self, place: Place, address: u64, flood: &mut Flood) -> Option<(u64, Place)> {
        if flood.sources.has(place) {
            flood
                .pending
                .extend(self.edges.with_first(address).map(|edge| edge.1));
        }
        let marks = self.map.marks(place);
        if !marks.has(Flag::Steps) {
            return None;
        }
        let mode = if marks.has(Flag::WideMode) {
            Bitness::Bits64
        } else {
            self.image.bitness
        };
        let len = self.map.instruction_len(place);
        let next = mode.wrap(address.wrapping_add(len as u64));
        let offset = place.offset + len;
        if next == address + len as u64 && offset < self.image.span_bytes(place.span).len() {
            let span = place.span;
            return Some((next, Place { span, offset }));
        }
        Place::at(self.image, next).map(|place| (next, place))
    }
}
