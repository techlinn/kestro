use iced_x86::{FlowControl, Instruction};

use crate::analysis::xrefs::instruction_references;

use crate::analysis::code_map::{Evidence, Flag, LABEL_OWNER, NO_OWNER, Place};
use crate::analysis::flow::machine_state::MachineState;

use crate::analysis::flow::{Flow, LONGEST_TRACKED_RUN, Note, Run};

impl Flow<'_> {
    pub(super) fn adopts(&self, place: Place, run: &Run) -> bool {
        run.evidence == Evidence::Flow
            && run.owner != NO_OWNER
            && run.owner != LABEL_OWNER
            && self.map.owner(place) == LABEL_OWNER
            && self.map.start_evidence(place) == Evidence::Flow
    }

    pub(super) fn rewalks(&self, place: Place, run: &mut Run) -> bool {
        let mark = self.map.marks(place);
        let joins_head = mark.has(Flag::RunHead) && self.trail.len() == run.head;
        let inside_span = mark.has(Flag::DecisionSpan) && !joins_head;
        if !inside_span || self.trail.len() >= LONGEST_TRACKED_RUN {
            return false;
        }
        if self.trail[run.head..].contains(&run.address) {
            run.head_pending = true;
            run.seed = None;
        }
        true
    }

    pub(super) fn join(&mut self, place: Place, run: &Run, enters_function: bool) {
        let provider = self.map.owner(place);
        if enters_function {
            self.map.set(place, Flag::FunctionEntry);
        }
        if provider != NO_OWNER && provider != run.owner {
            self.calls
                .returns_like(run.owner, provider, &mut self.resumes);
        }
    }

    pub(super) fn claim(&mut self, place: Place, instruction: &Instruction, run: &Run) -> bool {
        let len = instruction.len();
        if run.evidence == Evidence::Sweep && self.map.crosses_text(run.address, len) {
            return false;
        }
        let overlap = self.map.strongest_overlap(place, len);
        let weak = run.evidence != Evidence::Flow;
        let zero_fill = self.image.zero_fill_at(place.span, place.offset);
        if weak && (overlap >= run.evidence || instruction.is_privileged() || zero_fill) {
            return false;
        }
        if overlap != Evidence::None && overlap < run.evidence {
            self.evict_weaker(place, len, run.evidence);
        }

        self.map
            .record_instruction(place, len, run.evidence, run.owner);
        instruction_references(self.image, instruction, run.address, &mut self.references);
        if run.mode != self.image.bitness {
            self.map.set(place, Flag::WideMode);
            self.odd_references.push(run.address);
        }
        if weak {
            self.claimed.push(place);
        }
        true
    }

    pub(crate) fn claim_trap(&mut self, place: Place, len: usize) {
        let owner = self
            .map
            .instruction_ending_at(place)
            .map_or(LABEL_OWNER, |before| self.map.owner(before));
        self.map
            .record_instruction(place, len, Evidence::Sweep, owner);
    }

    pub(super) fn evict_weaker(&mut self, place: Place, len: usize, evidence: Evidence) {
        let first = place.offset.saturating_sub(14);
        let last = (place.offset + len).min(self.image.span_bytes(place.span).len());

        for offset in first..last {
            let other = Place {
                span: place.span,
                offset,
            };
            let other_evidence = self.map.start_evidence(other);
            let reaches = offset + self.map.instruction_len(other) > place.offset;
            if other_evidence != Evidence::None && other_evidence < evidence && reaches {
                self.map.erase_instruction(other);
            }
        }
    }

    pub(super) fn begin_instruction(
        &mut self,
        place: Place,
        run: &mut Run,
        instruction: &Instruction,
    ) {
        if self.trail.len() - run.head >= LONGEST_TRACKED_RUN {
            run.head_pending = true;
            run.seed = None;
        }
        if run.head_pending {
            let seed = run.seed.take();
            let keeps_head = seed.as_ref().is_some_and(|seed| seed.keeps_head);
            run.state = seed.map_or_else(|| self.fresh_state(run), |seed| seed.state);
            run.head_pending = false;
            if run.carry_consumed {
                run.state.forget_return_address();
                run.carry_consumed = false;
            }
            if !keeps_head {
                run.head = self.trail.len();
                self.map.set(place, Flag::RunHead);
            }
        }

        run.current = run.address;
        self.push_trail(run.address, instruction);
    }

    fn fresh_state(&self, run: &Run) -> MachineState {
        let at_entry = self.trail.is_empty() && self.calls.entry(run.owner) == Some(run.address);
        let mut state = if at_entry {
            MachineState::at_entry(run.mode)
        } else {
            MachineState::at_join(run.mode)
        };
        state.began_at_function_entry = at_entry && run.evidence == Evidence::Flow;
        let started = [self.program.entry, self.program_main].contains(&Some(run.address));
        if at_entry && started {
            state.handler = self.startup_handler;
        }
        state
    }

    pub(super) fn set_note(&mut self, address: u64, note: Note) {
        let old = self.notes.insert(address, note);
        if let Some(journal) = &mut self.run_journal {
            journal.notes.push((address, old));
        }
    }

    pub(super) fn lift_flow_note(&mut self, instruction: &Instruction, run: &mut Run) {
        run.lifted = None;
        let is_call = matches!(
            instruction.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        );
        if !run.revisiting || is_call {
            return;
        }
        let note = self.notes.get(&run.current).copied();
        if let Some(Note::Target(_) | Note::ReturnsTo(_) | Note::LongMode) = note {
            run.lifted = note;
            self.drop_note(run.current);
        }
    }

    pub(super) fn set_flow_note(&mut self, run: &Run, note: Note) {
        if !run.revisiting || run.lifted == Some(note) {
            self.set_note(run.current, note);
        }
    }

    pub(super) fn drop_note(&mut self, address: u64) {
        let old = self.notes.remove(&address);
        if let Some(journal) = &mut self.run_journal {
            journal.notes.push((address, old));
        }
    }

    pub(super) fn mark_decision(&mut self, run: &mut Run) {
        for index in run.head.max(run.marked)..self.trail.len() {
            self.map
                .set_at(self.image, self.trail[index], Flag::DecisionSpan);
        }
        run.marked = self.trail.len();
    }
}
