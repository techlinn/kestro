use iced_x86::FlowControl;

use crate::analysis::code_map::{Evidence, Flag, Place};
use crate::analysis::decoder::InstructionDecoding;
use crate::analysis::flow::{Flow, Note};
use crate::analysis::sweep::padding_len;
use crate::loader::{Bitness, Image};

const LONGEST_JUNK: u64 = 64;
const BRANCH_SEARCH: u64 = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum GapKind {
    Padding,
    Junk,
    Unreached,
}

pub(super) struct JunkSearch<'s, 'f, 'd> {
    pub(super) flow: &'s Flow<'f>,
    pub(super) image: &'s Image,
    pub(super) decoding: &'s mut InstructionDecoding<'d>,
}

impl JunkSearch<'_, '_, '_> {
    pub(super) fn classify_gap(&mut self, start: u64, end: u64) -> GapKind {
        if self.is_padding(start, end) {
            return GapKind::Padding;
        }
        if self.skipped_until(start) == Some(end) {
            return GapKind::Junk;
        }
        GapKind::Unreached
    }

    fn is_padding(&mut self, start: u64, end: u64) -> bool {
        let mut address = start;
        while address < end {
            let Some(len) = padding_len(self.decoding, address) else {
                return false;
            };
            address += len;
        }
        address == end
    }

    pub(super) fn skipped_until(&mut self, gap_start: u64) -> Option<u64> {
        let place = Place::at(self.image, gap_start)?;
        let before = self.flow.map().instruction_ending_at(place)?;
        let proven = self.flow.map().start_evidence(before) == Evidence::Flow;
        if !proven || self.flow.map().marks(before).has(Flag::FallsThrough) {
            return None;
        }

        let earliest = gap_start.saturating_sub(BRANCH_SEARCH);
        for branch in (earliest..gap_start).rev() {
            let Some(target) = self.branch_target(branch) else {
                continue;
            };
            let near = target > gap_start && target - gap_start <= LONGEST_JUNK;
            if near && self.desynchronizes(gap_start, target) {
                return Some(target);
            }
        }
        None
    }

    fn branch_target(&mut self, branch: u64) -> Option<u64> {
        if self.flow.map().evidence_at(self.image, branch) != Evidence::Flow {
            return None;
        }
        if let Some(Note::Target(target) | Note::ReturnsTo(target)) = self.flow.notes().get(&branch)
        {
            return Some(*target);
        }

        let wide = self
            .flow
            .map()
            .marks_at(self.image, branch)
            .has(Flag::WideMode);
        let mode = if wide {
            Bitness::Bits64
        } else {
            self.image.bitness
        };
        let instruction = self.decoding.decode(mode, branch)?;
        let branches = matches!(
            instruction.flow_control(),
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch
        );
        branches.then(|| instruction.near_branch_target())
    }

    fn desynchronizes(&mut self, start: u64, end: u64) -> bool {
        let mut address = start;
        while address < end {
            let Some(instruction) = self.decoding.decode(self.image.bitness, address) else {
                return true;
            };
            address = instruction.next_ip();
        }
        address != end
    }
}
