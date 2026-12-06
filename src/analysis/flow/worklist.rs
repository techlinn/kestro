use iced_x86::OpKind;

use crate::analysis::code_map::{Evidence, Flag, Place};
use crate::analysis::flow::call_returns::{Exit, REWRITTEN_RETURN, Resume, frame_return_words};
use crate::analysis::flow::data_score::DataCounts;
use crate::analysis::flow::faults::ILLEGAL_INSTRUCTION;
use crate::analysis::flow::machine_state::MachineState;
use crate::analysis::return_site;
use crate::loader::Bitness;

const LONGEST_SKIP: u64 = 256;

use crate::analysis::flow::{Flow, Note, Run, RunJournal, Source, Staged, Step, Task};

impl Flow<'_> {
    pub(super) fn drain_tasks(&mut self) {
        while let Some(task) = self.tasks.pop() {
            if self.steps_left == 0 {
                self.tasks.clear();
                return;
            }
            self.walk_run(task);
            self.wake_callers();
        }
    }

    pub(super) fn wake_callers(&mut self) {
        while let Some(resume) = self.resumes.pop() {
            let Some(caller) = self.claimed_call(resume.call) else {
                continue;
            };
            if let Some(words) = frame_return_words(resume.shift) {
                self.wake_through_frame(&resume, words, caller.owner);
                continue;
            }
            let Some(address) = self.resume_address(&resume, caller.address) else {
                continue;
            };
            if self.image.is_zero_fill(address) {
                continue;
            }
            if address == caller.address {
                self.map.set_at(self.image, resume.call, Flag::FallsThrough);
            } else {
                self.set_note(resume.call, Note::ReturnsTo(address));
                self.mark_skipped(caller.address, address);
            }

            self.map.set_at(self.image, address, Flag::BranchTarget);
            self.tasks.push(Task {
                address,
                enters_function: false,
                return_consumed: self.consumed_calls.contains(&resume.call),
                ..caller
            });
        }
    }

    fn wake_through_frame(&mut self, resume: &Resume, words: usize, owner: u32) {
        let shift = self
            .call_frames
            .get(&resume.call)
            .and_then(|frame| frame.get(words).copied().flatten());
        if let Some(shift) = shift {
            self.calls
                .record_return(owner, shift, Exit::Reset, &mut self.resumes);
        }
    }

    fn mark_skipped(&mut self, from: u64, to: u64) {
        let Some(len) = to.checked_sub(from).filter(|&len| len <= LONGEST_SKIP) else {
            return;
        };
        let claimed = (from..to).any(|address| {
            Place::at(self.image, address)
                .is_some_and(|place| self.map.start_evidence(place) != Evidence::None)
        });
        if !claimed {
            self.map.set_range(self.image, from, len, Flag::TableData);
        }
    }

    fn resume_address(&mut self, resume: &Resume, back: u64) -> Option<u64> {
        if resume.shift == REWRITTEN_RETURN {
            return self.rewritten_return(resume.call, back);
        }
        Some(
            self.image
                .bitness
                .wrap(back.wrapping_add_signed(resume.shift)),
        )
    }

    fn rewritten_return(&mut self, call: u64, back: u64) -> Option<u64> {
        let instruction = self.decoding.decode(self.image.bitness, call)?;
        let direct = matches!(
            instruction.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        );
        if !direct {
            return Some(back);
        }
        Some(return_site(self.image, instruction.near_branch_target(), back).unwrap_or(back))
    }

    pub(super) fn claimed_call(&self, call: u64) -> Option<Task> {
        let place = Place::at(self.image, call)?;
        let evidence = self.map.start_evidence(place);
        if evidence == Evidence::None {
            return None;
        }

        let wide = self.map.marks(place).has(Flag::WideMode);
        let mode = if wide {
            Bitness::Bits64
        } else {
            self.image.bitness
        };
        let fallthrough = mode.wrap(call.wrapping_add(self.map.instruction_len(place) as u64));
        Some(Task {
            address: fallthrough,
            owner: self.map.owner(place),
            evidence,
            mode,
            enters_function: false,
            return_consumed: false,
            fresh_function: false,
            from: Some(Source {
                address: call,
                end: fallthrough,
                place,
            }),
        })
    }

    pub(super) fn walk_run(&mut self, task: Task) {
        let seed = self.call_seed(&task).or_else(|| self.edge_seed(&task));
        let mut run = Run {
            address: task.address,
            current: task.address,
            owner: task.owner,
            evidence: task.evidence,
            mode: task.mode,
            state: MachineState::at_join(task.mode),
            head: 0,
            marked: 0,
            head_pending: true,
            revisiting: false,
            lifted: None,
            last: task.from,
            runs: (0, 0),
            carry_consumed: task.return_consumed,
            seed,
        };
        self.clear_trail();
        self.staged.clear();
        self.claimed.clear();
        self.checkpointed = false;
        self.unbalanced_return = false;
        self.data_counts = DataCounts::default();
        self.stack_bytes.clear();
        if task.evidence != Evidence::Flow {
            self.begin_journals();
        }
        if task.enters_function {
            self.map
                .set_at(self.image, task.address, Flag::BranchTarget);
        }

        let mut outcome = Step::Next(task.address);
        while let Step::Next(address) = outcome {
            run.address = address;
            outcome =
                self.walk_instruction(&mut run, task.enters_function && self.trail.is_empty());
        }

        self.end_segment();
        let looks_like_data = run.evidence == Evidence::Sweep && self.looks_like_data();
        if (matches!(outcome, Step::Reject) || looks_like_data) && run.evidence != Evidence::Flow {
            self.discard_run(&task);
        } else {
            self.end_journals();
            self.commit_run();
        }
    }

    pub(super) fn walk_instruction(&mut self, run: &mut Run, enters_function: bool) -> Step {
        let Some(place) = self.place_of(run) else {
            return Step::Reject;
        };
        if !self.runs_here(run) {
            return Step::Reject;
        }
        if self.steps_left == 0 {
            return Step::Stop;
        }
        self.steps_left -= 1;
        self.link(run.last.take(), run.address);

        let walked = self.map.start_evidence(place) >= run.evidence;
        let visited = walked && !self.adopts(place, run);
        if visited && !self.rewalks(place, run) {
            self.join(place, run, enters_function);
            return Step::Stop;
        }
        let Some(instruction) = self.decoding.decode_at(run.mode, place, run.address) else {
            return self.undecodable(place, run);
        };
        if !visited && !self.claim(place, &instruction, run) {
            return Step::Reject;
        }
        run.last = Some(Source {
            address: run.address,
            end: run.mode.wrap(instruction.next_ip()),
            place,
        });
        if enters_function {
            self.map.set(place, Flag::FunctionEntry);
        }

        run.revisiting = walked;
        self.begin_instruction(place, run, &instruction);
        self.note_segment(&instruction, run);
        if run.evidence == Evidence::Sweep {
            self.count_data(&instruction, run.address);
        }
        self.lift_flow_note(&instruction, run);
        self.transfer(&instruction, run)
    }

    fn place_of(&self, run: &Run) -> Option<Place> {
        let stepped = run
            .last
            .filter(|from| from.end == run.address)
            .and_then(|from| {
                let length = usize::try_from(from.end.checked_sub(from.address)?).ok()?;
                let offset = from.place.offset.checked_add(length)?;
                let backed = self.image.span_bytes(from.place.span).len();
                (offset < backed).then_some(Place {
                    span: from.place.span,
                    offset,
                })
            });
        stepped.or_else(|| Place::at(self.image, run.address))
    }

    fn runs_here(&self, run: &mut Run) -> bool {
        if (run.runs.0..run.runs.1).contains(&run.address) {
            return true;
        }
        let Some(range) = self.image.executable_range(run.address) else {
            return false;
        };
        run.runs = range;
        true
    }

    fn undecodable(&mut self, place: Place, run: &mut Run) -> Step {
        let faults = run.evidence == Evidence::Flow && run.state.handler.is_some();
        if !faults || self.map.start_evidence(place) != Evidence::None {
            return Step::Reject;
        }
        run.current = run.address;
        self.fault(run.address, ILLEGAL_INSTRUCTION, run)
    }

    pub(super) fn link(&mut self, last: Option<Source>, address: u64) {
        match last {
            Some(from) if from.end == address => self.map.set(from.place, Flag::Steps),
            Some(from) => self.add_edge(from.address, address),
            None => {}
        }
    }

    pub(super) fn add_edge(&mut self, from: u64, to: u64) {
        if self.edges.len() >= self.edge_limit && self.run_journal.is_none() {
            self.edges.settle();
            self.edge_limit = self.edge_limit.max(self.edges.len().saturating_mul(2));
        }
        self.edges.push(from, to);
    }

    pub(super) fn begin_journals(&mut self) {
        self.map.begin_journal();
        self.calls.begin_journal();
        self.run_journal = Some(RunJournal {
            code_pointers: self.code_pointers.len(),
            resumes: self.resumes.len(),
            edges: self.edges.marks(),
            references: self.references.lengths(),
            ..RunJournal::default()
        });
    }

    pub(super) fn end_journals(&mut self) {
        self.map.end_journal();
        self.calls.end_journal();
        self.run_journal = None;
    }

    pub(super) fn checkpoint_run(&mut self) {
        if self.run_journal.is_none() {
            return;
        }
        self.end_journals();
        self.commit_run();
        self.begin_journals();
        self.checkpointed = true;
    }

    pub(super) fn discard_run(&mut self, task: &Task) {
        self.map.undo_journal();
        self.calls.undo_journal();
        if task.fresh_function && !self.checkpointed {
            self.calls.forget_newest(task.owner);
        }
        if let Some(journal) = self.run_journal.take() {
            self.undo_run_journal(journal);
        }
        self.staged.clear();
    }

    pub(super) fn undo_run_journal(&mut self, journal: RunJournal) {
        for (address, note) in journal.notes.into_iter().rev() {
            match note {
                Some(note) => self.notes.insert(address, note),
                None => self.notes.remove(&address),
            };
        }
        for call in journal.consumed {
            self.consumed_calls.remove(&call);
        }
        self.code_pointers.truncate(journal.code_pointers);
        self.resumes.truncate(journal.resumes);
        self.edges.truncate(journal.edges);
        self.references.truncate(journal.references);
    }

    pub(super) fn commit_run(&mut self) {
        for staged in self.staged.drain(..) {
            match staged {
                Staged::Walk(task) => self.tasks.push(task),
                Staged::Wait(callee, call) => self.calls.wait_for_return(callee, call),
            }
        }
    }

    pub(super) fn stage_branch(&mut self, target: u64, run: &Run) {
        let target = run.mode.wrap(target);
        self.map.set_at(self.image, target, Flag::BranchTarget);
        self.staged.push(Staged::Walk(Task {
            address: target,
            owner: run.owner,
            evidence: run.evidence,
            mode: run.mode,
            enters_function: false,
            return_consumed: false,
            fresh_function: false,
            from: run.last,
        }));
    }

    pub(super) fn stage_function(&mut self, entry: u64, run: &Run) -> u32 {
        let known = self.calls.known_function(entry);
        let callee = self.calls.function_id(entry);
        if known.is_none() {
            self.staged.push(Staged::Walk(Task {
                address: entry,
                owner: callee,
                evidence: run.evidence,
                mode: run.mode,
                enters_function: true,
                return_consumed: false,
                fresh_function: false,
                from: None,
            }));
        }
        callee
    }
}
