use crate::analysis::code_map::{Evidence, Flag, Place};
use crate::analysis::flow::Flow;
use crate::analysis::xrefs::{ReferenceTable, instruction_references};
use crate::loader::Bitness;

impl Flow<'_> {
    pub(in crate::analysis) fn settle_references(&mut self) {
        let mut odd = std::mem::take(&mut self.odd_references);
        odd.sort_unstable();
        odd.dedup();
        let (image, map) = (self.image, &self.map);
        let starts = |address: u64| {
            Place::at(image, address).filter(|&place| map.start_evidence(place) != Evidence::None)
        };
        self.references
            .settle(|from| starts(from).is_some() && odd.binary_search(&from).is_err());
        let mut redone = self.references.empty_like();
        for &address in &odd {
            let Some(place) = starts(address) else {
                continue;
            };
            let mode = if map.marks(place).has(Flag::WideMode) {
                Bitness::Bits64
            } else {
                image.bitness
            };
            if let Some(instruction) = self.decoding.decode(mode, address) {
                instruction_references(image, &instruction, address, &mut redone);
            }
        }
        self.references.absorb(redone);
    }

    pub(in crate::analysis) fn references(&self) -> &ReferenceTable {
        &self.references
    }
}
