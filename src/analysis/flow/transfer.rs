use iced_x86::{ConditionCode, FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::analysis::code_map::{Evidence, Flag, Place};
use crate::analysis::flow::call_returns::{
    Exit, FRAME_RETURN, FRAME_WORDS, REWRITTEN_RETURN, Resume, frame_return_words,
};
use crate::analysis::flow::faults::{ACCESS_VIOLATION, DIVIDE_ERROR, SINGLE_STEP, proven_fault};
use crate::analysis::flow::jump_table::{
    Dispatch, EXCLUSION_WINDOW, JumpTable, LONGEST_DISPATCH, enumerate_cases, excluded_cases,
    with_offset_table,
};
use crate::analysis::flow::kernel_entry::{kernel_writes, sysexit_return_slots};
use crate::analysis::flow::machine_state::{HandlerKind, IndexBound, MachineState, Trap, Value};
use crate::analysis::flow::noreturn_imports::never_returns;
use crate::analysis::flow::seh_frame::installed_handler;
use crate::analysis::flow::subtracted_bound::{LOOK_BACK, subtracted_bound};
use crate::analysis::flow::value_sets::track_members;
use crate::analysis::flow::value_tracking::{
    CellStore, Memory, add, memory_address, operand_value, track,
};
use crate::analysis::handler_resume;
use crate::analysis::sweep::is_filler;
use crate::loader::Bitness;
use crate::loader::FileFormat;

use crate::analysis::flow::{
    COMPAT_MODE_SELECTOR, FAST_FAIL_VECTOR, Flow, LINUX_EXIT_CALLS_32, LINUX_EXIT_CALLS_64,
    LONG_MODE_SELECTOR, Note, Run, Staged, Step,
};

fn returning_interrupt(instruction: &Instruction) -> bool {
    instruction.mnemonic() == Mnemonic::Int
        && !matches!(instruction.immediate(0), 3 | FAST_FAIL_VECTOR)
}

fn narrow_address(instruction: &Instruction, mode: Bitness) -> bool {
    [instruction.memory_base(), instruction.memory_index()]
        .into_iter()
        .find(|register| register.is_gpr())
        .is_some_and(|register| {
            u32::try_from(register.size() * 8).is_ok_and(|bits| bits < mode.bits())
        })
}

fn writes_memory(instruction: &Instruction) -> bool {
    use iced_x86::OpAccess;
    instruction.op0_kind() == OpKind::Memory
        && matches!(
            iced_x86::InstructionInfoFactory::new()
                .info(instruction)
                .op0_access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        )
}
fn only_addresses(mnemonic: Mnemonic) -> bool {
    matches!(
        mnemonic,
        Mnemonic::Lea
            | Mnemonic::Nop
            | Mnemonic::Prefetch
            | Mnemonic::Prefetchw
            | Mnemonic::Prefetchnta
            | Mnemonic::Prefetcht0
            | Mnemonic::Prefetcht1
            | Mnemonic::Prefetcht2
            | Mnemonic::Clflush
            | Mnemonic::Clflushopt
    )
}

fn rewrote_return(state: &MachineState, top: Value) -> bool {
    state.began_at_function_entry
        && state.depth() == Some(0)
        && !matches!(top, Value::ReturnAddress(_) | Value::Const(_))
}

impl<'a> Flow<'a> {
    pub(super) fn transfer(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        if let Some(code) =
            proven_fault(instruction, &run.state, self.image, self.program.user_mode)
        {
            if matches!(code, ACCESS_VIOLATION | DIVIDE_ERROR) {
                self.mark_decision(run);
            }
            let swept = run.evidence == Evidence::Sweep && run.branched_from.is_none();
            if swept && code == ACCESS_VIOLATION && narrow_address(instruction, run.mode) {
                return Step::Reject;
            }
            return self.fault(run.current, code, run);
        }
        if run.state.trap == Trap::Armed && instruction.flow_control() == FlowControl::Next {
            run.state.trap = Trap::Clear;
            self.apply(instruction, run);
            return self.fault(run.mode.wrap(instruction.next_ip()), SINGLE_STEP, run);
        }
        match instruction.flow_control() {
            FlowControl::Next => self.straight(instruction, run),
            FlowControl::UnconditionalBranch => self.direct_jump(instruction, run),
            FlowControl::ConditionalBranch => self.conditional(instruction, run),
            FlowControl::IndirectBranch => self.indirect_jump(instruction, run),
            FlowControl::Call if instruction.is_call_near() => self.direct_call(instruction, run),
            FlowControl::Call if instruction.is_call_far() => {
                self.far_transfer(instruction, run, true)
            }
            FlowControl::Call => self.system_call(instruction, run),
            FlowControl::IndirectCall => self.indirect_call(instruction, run),
            FlowControl::Return => self.near_or_far_return(instruction, run),
            FlowControl::Interrupt => self.interrupt(instruction, run),
            FlowControl::XbeginXabortXend => self.transaction(instruction, run),
            FlowControl::Exception => Step::Stop,
        }
    }

    pub(super) fn fault(&mut self, address: u64, code: u64, run: &mut Run) -> Step {
        let Some((handler, kind)) = run.state.handler else {
            return Step::Stop;
        };
        self.add_edge(run.current, handler);
        self.stage_function(handler, run);
        let resume = handler_resume(self.image, handler, kind, address, code)
            .filter(|&resume| self.image.is_executable(resume));
        let Some(resume) = resume else {
            self.set_note(run.current, Note::FaultsTo(handler));
            return Step::Stop;
        };
        self.set_note(run.current, Note::ResumesAt(resume));
        self.mark_decision(run);
        self.stage_branch(resume, run);
        Step::Stop
    }

    pub(super) fn memory(&self) -> Memory<'a> {
        Memory {
            image: self.image,
            reads_tables: false,
        }
    }

    pub(super) fn apply(&mut self, instruction: &Instruction, run: &mut Run) {
        self.collect_code_pointers(instruction);
        self.mark_data_read_from_code(instruction, run);
        let stored = if run.state.holds_sets() {
            track_members(&mut run.state, &self.memory(), instruction, &mut self.info)
        } else {
            track(&mut run.state, &self.memory(), instruction, &mut self.info)
        };
        let Some(CellStore {
            value: Value::Const(pointer),
            replaces_return_address,
        }) = stored
        else {
            return;
        };

        if replaces_return_address && self.image.is_backed(pointer) {
            self.set_flow_note(run, Note::ReturnsTo(pointer));
            self.stage_branch(pointer, run);
        } else if !self.program.relocatable {
            self.keep_code_pointer(pointer);
        }
    }

    pub(super) fn mark_data_read_from_code(&mut self, instruction: &Instruction, run: &Run) {
        let reads_memory = !only_addresses(instruction.mnemonic())
            && (0..instruction.op_count())
                .any(|operand| instruction.op_kind(operand) == OpKind::Memory);
        if !reads_memory || run.evidence != Evidence::Flow {
            return;
        }
        let Value::Const(address) = memory_address(&run.state, instruction) else {
            return;
        };

        if !instruction.is_ip_rel_memory_operand()
            && (instruction.memory_base() != Register::None
                || instruction.memory_index() != Register::None)
            && self.image.is_mapped(address)
        {
            use crate::analysis::xrefs::{CrossReference, Reference};
            let kind = if writes_memory(instruction) {
                Reference::Write
            } else {
                Reference::Read
            };
            self.references.push(CrossReference {
                to: address,
                from: run.current,
                kind,
            });
        }
        let len = instruction.memory_size().size() as u64;
        if !self.image.is_executable(address) {
            return;
        }
        if writes_memory(instruction) {
            self.note_emulation_root(run, true);
            self.set_note(run.current, Note::WritesCode(address));
            return;
        }
        if instruction
            .cpuid_features()
            .contains(&iced_x86::CpuidFeature::FPU)
        {
            self.note_emulation_root(run, false);
        }
        if self.map.evidence_at(self.image, address) == Evidence::None {
            self.map
                .set_range(self.image, address, len.min(64), Flag::TableData);
        }
    }

    pub(super) fn collect_code_pointers(&mut self, instruction: &Instruction) {
        if self.program.relocatable && !instruction.is_ip_rel_memory_operand() {
            return;
        }
        if instruction.mnemonic() == Mnemonic::Lea && instruction.memory_index() == Register::None {
            let no_base = matches!(
                instruction.memory_base(),
                Register::None | Register::RIP | Register::EIP
            );
            if no_base {
                self.keep_code_pointer(instruction.memory_displacement64());
            }
            return;
        }

        for operand in 0..instruction.op_count() {
            let wide_immediate = matches!(
                instruction.op_kind(operand),
                OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64
            );
            if wide_immediate {
                self.keep_code_pointer(instruction.immediate(operand));
            }
        }
    }

    pub(super) fn keep_code_pointer(&mut self, value: u64) {
        let (lowest, highest) = self.executable_span;
        if (lowest..highest).contains(&value) && self.image.is_executable(value) {
            self.code_pointers.push(value);
        }
    }

    pub(super) fn fall_through(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let next = run.mode.wrap(instruction.next_ip());
        if self.runs_into_next_function(instruction, next, run) {
            return Step::Stop;
        }
        self.map.set_at(self.image, run.current, Flag::FallsThrough);

        let mark = self.map.marks_at(self.image, next);
        let unvisited = self.map.evidence_at(self.image, next) < run.evidence;
        if unvisited && mark.has(Flag::BranchTarget) {
            run.head_pending = true;
        }
        Step::Next(next)
    }

    pub(super) fn runs_into_next_function(
        &self,
        instruction: &Instruction,
        next: u64,
        run: &Run,
    ) -> bool {
        let leaves = is_filler(instruction)
            || matches!(
                instruction.flow_control(),
                FlowControl::Call | FlowControl::IndirectCall
            );
        leaves
            && run.evidence == Evidence::Flow
            && self.calls.known_function(next).is_some()
            && self.calls.entry(run.owner) != Some(next)
    }

    pub(super) fn straight(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        if let Some(handler) = installed_handler(&run.state, instruction) {
            self.set_note(run.current, Note::SehHandler(handler));
            self.stage_function(handler, run);
            run.state.handler = Some((handler, HandlerKind::Frame));
        }
        self.apply(instruction, run);

        if instruction.mnemonic() == Mnemonic::Hlt {
            return Step::Stop;
        }
        self.fall_through(instruction, run)
    }

    pub(super) fn stop_on_state(&mut self, run: &mut Run) -> Step {
        self.mark_decision(run);
        Step::Stop
    }

    pub(super) fn jump_in_place(&mut self, target: u64, run: &mut Run) -> Step {
        let target = run.mode.wrap(target);
        if !self.image.is_backed(target) {
            return Step::Reject;
        }
        let mark = self.map.marks_at(self.image, target);
        let unvisited = self.map.evidence_at(self.image, target) < run.evidence;
        self.map.set_at(self.image, target, Flag::BranchTarget);

        let known_entry =
            mark.has(Flag::FunctionEntry) || self.calls.known_function(target).is_some();
        if unvisited && known_entry || self.leaves_extent(run, target) {
            return self.tail_call(target, run);
        }
        let loops_back =
            !unvisited && mark.has(Flag::DecisionSpan) && self.trail[run.head..].contains(&target);
        if unvisited && mark.has(Flag::BranchTarget) || loops_back {
            run.head_pending = true;
        }
        Step::Next(target)
    }

    pub(super) fn direct_jump(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let far = matches!(
            instruction.op0_kind(),
            OpKind::FarBranch32 | OpKind::FarBranch16
        );
        if far {
            return self.far_transfer(instruction, run, false);
        }

        let target = run.mode.wrap(instruction.near_branch_target());
        let is_thunk =
            self.calls.entry(run.owner) == Some(run.current) && self.image.is_backed(target);
        if is_thunk && target != run.current {
            let callee = self.stage_function(target, run);
            self.add_edge(run.current, target);
            self.map.set_at(self.image, target, Flag::BranchTarget);
            self.calls
                .returns_like(run.owner, callee, &mut self.resumes);
            return Step::Stop;
        }
        self.link_flattened(target, run);
        self.jump_in_place(target, run)
    }

    pub(super) fn conditional(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let condition = instruction.condition_code();
        let target = instruction.near_branch_target();
        let holds = if instruction.is_jcc_short_or_near() {
            run.state
                .condition(condition)
                .or_else(|| self.low_bits_verdict(condition, run))
                .or_else(|| self.linear_mba_verdict(condition, run))
        } else {
            self.counter_branch(instruction, run)
        };
        let holds = match holds {
            Some(taken) if run.revisiting => self.same_verdict(run.current, taken),
            holds => holds,
        };

        match holds {
            Some(true) => {
                self.set_note(run.current, Note::AlwaysTaken);
                self.mark_decision(run);
                self.bound_on_path(instruction, condition, true, run);
                self.jump_in_place(target, run)
            }
            Some(false) => {
                self.set_note(run.current, Note::NeverTaken);
                self.mark_decision(run);
                self.bound_on_path(instruction, condition, false, run);
                self.fall_through(instruction, run)
            }
            None => self.both_ways(instruction, condition, run),
        }
    }

    fn bound_on_path(
        &mut self,
        instruction: &Instruction,
        condition: ConditionCode,
        taken: bool,
        run: &mut Run,
    ) {
        if !instruction.is_jcc_short_or_near() {
            return;
        }
        let trail_len = self.trail.len();
        if taken {
            if let Some((index, largest)) = run.state.taken_bound(condition) {
                run.state.bound = Some(run.state.bounded(index, largest, trail_len));
            }
        } else {
            self.refute_on_trail(instruction, condition, run);
        }
        if run
            .state
            .bound
            .is_some_and(|bound| bound.trail_len == trail_len)
        {
            self.state_at_bound.clone_from(&run.state);
        }
    }

    pub(super) fn same_verdict(&self, branch: u64, taken: bool) -> Option<bool> {
        match self.notes.get(&branch) {
            Some(Note::AlwaysTaken) if taken => Some(true),
            Some(Note::NeverTaken) if !taken => Some(false),
            _ => None,
        }
    }

    pub(super) fn both_ways(
        &mut self,
        instruction: &Instruction,
        condition: ConditionCode,
        run: &mut Run,
    ) -> Step {
        let target = run.mode.wrap(instruction.near_branch_target());
        if !self.image.is_backed(target) && run.evidence != Evidence::Flow {
            return Step::Reject;
        }
        if matches!(
            self.notes.get(&run.current),
            Some(Note::AlwaysTaken | Note::NeverTaken)
        ) {
            self.drop_note(run.current);
        }

        let near = instruction.is_jcc_short_or_near();
        let windows = self.program.format == FileFormat::Pe;
        if near && windows && self.image.is_backed(target) && self.leaves_extent(run, target) {
            let callee = self.stage_function(target, run);
            self.add_edge(run.current, target);
            self.calls
                .returns_like(run.owner, callee, &mut self.resumes);
        } else {
            self.stage_branch(target, run);
        }
        if near {
            self.keep_edge_facts(instruction, condition, run);
            let trail_len = self.trail.len();
            self.refute_on_trail(instruction, condition, run);
            if run
                .state
                .bound
                .is_some_and(|bound| bound.trail_len == trail_len)
            {
                self.state_at_bound.clone_from(&run.state);
            }
        }
        self.fall_through(instruction, run)
    }

    fn refute_on_trail(
        &mut self,
        instruction: &Instruction,
        condition: ConditionCode,
        run: &mut Run,
    ) {
        let trail_len = self.trail.len();
        run.state.refute(condition, trail_len);
        let fresh = run
            .state
            .bound
            .is_some_and(|bound| bound.trail_len == trail_len);
        if fresh || !matches!(condition, ConditionCode::a | ConditionCode::ae) {
            return;
        }
        let recent = &self.trail_code[self.trail_code.len().saturating_sub(LOOK_BACK)..];
        if recent
            .last()
            .is_none_or(|last| last.ip() != instruction.ip())
        {
            return;
        }
        if let Some((index, largest)) = subtracted_bound(recent, condition) {
            run.state.bound = Some(run.state.bounded(index, largest, trail_len));
        }
    }

    pub(super) fn import_operand(
        &self,
        state: &MachineState,
        instruction: &Instruction,
    ) -> Option<usize> {
        if instruction.op0_kind() != OpKind::Memory {
            return None;
        }
        match memory_address(state, instruction) {
            Value::Const(slot) => self.import_at(slot),
            _ => None,
        }
    }

    pub(super) fn indirect_jump(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let import = self.import_operand(&run.state, instruction);
        let value = operand_value(&mut run.state, &self.memory(), instruction, 0);
        let value = self.through_read_only(value, instruction, &run.state);
        match (value, import) {
            (_, Some(import)) => self.import_tail(import, run),
            (Value::Const(target), _) if self.image.is_backed(target) => {
                self.set_flow_note(run, Note::Target(target));
                self.mark_decision(run);
                self.jump_in_place(target, run)
            }
            (Value::ReturnAddress(shift), _) => {
                let exit = Self::exit_at_return(run, instruction, run.state.word());
                self.returns_with(shift, exit, run)
            }
            _ => self.table_jump(instruction, run),
        }
    }

    pub(super) fn import_tail(&mut self, import: usize, run: &mut Run) -> Step {
        if self.import_never_returns(import) {
            return Step::Stop;
        }
        let exit = if run.state.depth() == Some(0) {
            self.import_exit(run.mode)
        } else {
            Exit::Reset
        };
        self.returns_with(0, exit, run)
    }

    pub(super) fn import_never_returns(&self, import: usize) -> bool {
        self.silent_imports.contains(&import) || never_returns(&self.program.imports[import].name)
    }

    pub(super) fn function_returns(&mut self, shift: i64, run: &mut Run) -> Step {
        self.returns_with(shift, Exit::Reset, run)
    }

    pub(super) fn returns_with(&mut self, shift: i64, exit: Exit, run: &mut Run) -> Step {
        if shift != 0 {
            self.mark_decision(run);
        }
        self.calls
            .record_return(run.owner, shift, exit, &mut self.resumes);
        Step::Stop
    }

    pub(super) fn returns_on_state(&mut self, run: &mut Run) -> Step {
        self.mark_decision(run);
        self.function_returns(0, run)
    }

    pub(super) fn table_jump(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let constant_index = instruction.op0_kind() == OpKind::Memory
            && instruction.memory_index() != Register::None
            && matches!(
                run.state.register(instruction.memory_index()),
                Value::Const(_)
            );
        let Some(bound) = run.state.bound.filter(|_| !constant_index) else {
            if let Some(step) = self.jump_otherwise(instruction, run, constant_index) {
                return step;
            }
            if self.walk_case_labels(instruction, run) {
                self.mark_decision(run);
                return Step::Stop;
            }
            return self.returns_on_state(run);
        };
        let Some(table) = self.dispatch_cases(instruction, bound, run) else {
            if let Some(step) = self.jump_otherwise(instruction, run, false) {
                return step;
            }
            self.keep_hoisted_table(instruction, bound, run);
            return self.returns_on_state(run);
        };

        self.set_note(run.current, Note::JumpTable(table.targets.len()));
        self.mark_decision(run);
        for &(cell, len) in &table.cells {
            self.map
                .set_range(self.image, cell, u64::from(len), Flag::TableData);
        }
        if let [target] = table.targets[..]
            && let [(_, len)] = table.cells[..]
            && usize::from(len) == self.image.pointer_width.pointer_bytes()
        {
            return self.tail_call(target, run);
        }
        for &target in &table.targets {
            self.stage_branch(target, run);
        }
        Step::Stop
    }

    fn tail_call(&mut self, target: u64, run: &mut Run) -> Step {
        let callee = self.stage_function(target, run);
        self.add_edge(run.current, target);
        self.calls
            .returns_like(run.owner, callee, &mut self.resumes);
        Step::Stop
    }

    fn leaves_extent(&self, run: &Run, target: u64) -> bool {
        self.outside_extent(run.owner, target)
            .or_else(|| self.outside_range_of(run.current, target))
            == Some(true)
            && !self.inside_known_range(target)
            && !self.starts_attached(target)
    }

    pub(super) fn direct_call(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let target = run.mode.wrap(instruction.near_branch_target());
        let next = run.mode.wrap(instruction.next_ip());
        if target == next {
            run.state.push(Value::Const(next));
            return self.fall_through(instruction, run);
        }
        if let Some(import) = self.thunk_import(target) {
            self.stage_runtime_callback(import, run);
        }
        self.call(target, instruction, run)
    }

    pub(super) fn call(&mut self, target: u64, instruction: &Instruction, run: &mut Run) -> Step {
        self.note_local_call(target, run);
        if !self.image.is_backed(target) {
            return if run.evidence == Evidence::Flow {
                self.resume_after_call(instruction, run)
            } else {
                Step::Reject
            };
        }
        let callee = self.stage_function(target, run);
        self.called.insert(target);
        self.staged.push(Staged::Wait(callee, run.current));
        if run.state.consumed_return_address()
            && self.consumed_calls.insert(run.current)
            && let Some(journal) = &mut self.run_journal
        {
            journal.consumed.push(run.current);
        }

        let mut returns_here = false;
        let shifts = self.calls.return_shifts(callee).len();
        if shifts == 0 {
            self.keep_call_frame(run);
        }
        for index in 0..shifts {
            let shift = self.calls.return_shifts(callee)[index];
            returns_here |= shift == 0;
            if let Some(words) = frame_return_words(shift) {
                self.return_through_frame(
                    run.state.stack_word(i64::try_from(words).unwrap_or(0)),
                    run,
                );
            } else if shift != 0 {
                self.resumes.push(Resume {
                    call: run.current,
                    shift,
                });
            }
        }
        if returns_here {
            let proven = Place::at(self.image, target)
                .is_some_and(|place| self.map.start_evidence(place) >= run.evidence);
            if run.evidence != Evidence::Flow && proven {
                self.checkpoint_run();
            }
            let next = run.mode.wrap(instruction.next_ip());
            self.seed_after_call(self.calls.exit(callee), run, next);
            self.resume_after_call(instruction, run)
        } else {
            self.keep_call_state(callee, run);
            Step::Stop
        }
    }

    fn keep_call_frame(&mut self, run: &Run) {
        let mut words = [None; FRAME_WORDS];
        for (index, word) in (0i64..).zip(words.iter_mut()) {
            if let Value::ReturnAddress(shift) = run.state.stack_word(index) {
                *word = Some(shift);
            }
        }
        if words.iter().any(Option::is_some) {
            self.call_frames.insert(run.current, words);
        }
    }

    fn return_through_frame(&mut self, word: Value, run: &mut Run) {
        if let Value::ReturnAddress(shift) = word {
            self.mark_decision(run);
            self.calls
                .record_return(run.owner, shift, Exit::Reset, &mut self.resumes);
        }
    }

    pub(super) fn frame_words(state: &MachineState) -> Option<i64> {
        let depth = state.depth()?;
        let word = state.word();
        let consumed = state.consumed_return_address() && depth > 0 && depth % word == 0;
        let words = depth / word - 1;
        let limit = i64::try_from(FRAME_WORDS).unwrap_or(0);
        (consumed && words < limit).then_some(words)
    }

    pub(super) fn resume_after_call(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        if self
            .image
            .is_zero_fill(run.mode.wrap(instruction.next_ip()))
        {
            return Step::Stop;
        }
        run.head_pending = true;
        run.carry_consumed = run.state.consumed_return_address();
        self.fall_through(instruction, run)
    }

    pub(super) fn indirect_call(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let import = self.import_operand(&run.state, instruction);
        if import.is_none()
            && run.state.holds_sets()
            && let Some(targets) = self.state_targets(instruction, &run.state)
        {
            return self.call_members(&targets, instruction, run);
        }
        let value = operand_value(&mut run.state, &self.memory(), instruction, 0);
        let value = self.through_read_only(value, instruction, &run.state);
        if let Some(import) = import {
            self.stage_runtime_callback(import, run);
        }
        match (value, import) {
            (_, Some(import)) if self.import_never_returns(import) => Step::Stop,
            (Value::Const(target), None) if self.image.is_backed(target) => {
                use crate::analysis::xrefs::{CrossReference, Reference};
                self.references.push(CrossReference {
                    to: target,
                    from: run.current,
                    kind: Reference::Call,
                });
                self.call(target, instruction, run)
            }
            (_, Some(import)) => {
                self.note_import_call(import, run);
                let next = run.mode.wrap(instruction.next_ip());
                self.seed_after_call(self.import_exit(run.mode), run, next);
                self.resume_after_call(instruction, run)
            }
            _ => self.resume_after_call(instruction, run),
        }
    }

    pub(super) fn system_call(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let exits = self.program.format == FileFormat::Elf
            && instruction.mnemonic() == Mnemonic::Syscall
            && matches!(run.state.full_register(0), Value::Const(number) if LINUX_EXIT_CALLS_64.contains(&number));
        if exits {
            return self.stop_on_state(run);
        }
        if instruction.mnemonic() == Mnemonic::Sysenter {
            return self.return_through_sysexit(instruction, run);
        }
        self.resume_after_kernel(instruction, run)
    }

    pub(super) fn return_through_sysexit(
        &mut self,
        instruction: &Instruction,
        run: &mut Run,
    ) -> Step {
        let words: Vec<Value> = sysexit_return_slots(self.program.format)
            .iter()
            .map(|&(base, offset)| {
                let slot = add(run.state.register(base), Value::Const(offset), 32);
                run.state.load_stack(slot)
            })
            .collect();
        self.apply(instruction, run);
        let proven = run.evidence == Evidence::Flow;
        if run.mode != Bitness::Bits32 {
            return if proven { Step::Stop } else { Step::Reject };
        }

        let mut resumes = false;
        for word in words {
            resumes |= self.resume_at(word, run);
        }
        match (resumes, proven) {
            (true, _) => Step::Stop,
            (false, false) => Step::Reject,
            (false, true) if run.state.consumed_return_address() => Step::Stop,
            (false, true) => self.function_returns(0, run),
        }
    }

    pub(super) fn resume_at(&mut self, word: Value, run: &mut Run) -> bool {
        match word {
            Value::Const(target) if self.image.is_backed(target) => {
                self.set_flow_note(run, Note::Target(target));
                self.mark_decision(run);
                self.stage_branch(target, run);
                true
            }
            Value::ReturnAddress(shift) => {
                self.function_returns(shift, run);
                true
            }
            _ => false,
        }
    }

    pub(super) fn resume_after_kernel(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        self.apply(instruction, run);
        for &register in kernel_writes(self.program.format, instruction) {
            run.state.set_register(register, Value::Unknown);
        }
        run.state.forget_flags();
        self.fall_through(instruction, run)
    }

    pub(super) fn interrupt(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let vector = if instruction.mnemonic() == Mnemonic::Int {
            instruction.immediate(0)
        } else {
            3
        };
        let linux_exit = self.program.format == FileFormat::Elf
            && vector == 0x80
            && matches!(run.state.full_register(0), Value::Const(number) if LINUX_EXIT_CALLS_32.contains(&number));
        if linux_exit || !returning_interrupt(instruction) {
            return Step::Stop;
        }
        self.resume_after_kernel(instruction, run)
    }

    pub(super) fn transaction(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        if instruction.mnemonic() == Mnemonic::Xbegin {
            self.stage_branch(instruction.near_branch_target(), run);
        }
        self.fall_through(instruction, run)
    }

    pub(super) fn near_or_far_return(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let top = run.state.stack_word(0);
        let above = run.state.stack_word(1);
        if instruction.mnemonic() == Mnemonic::Retf {
            return self.far_return(top, above, run);
        }
        if instruction.mnemonic() != Mnemonic::Ret {
            return Step::Stop;
        }
        let frame = Self::frame_words(&run.state);
        let pops = run.state.depth().filter(|&depth| depth != 0);
        self.unbalanced_return |= run.evidence != Evidence::Flow
            && !run.state.began_at_function_entry
            && pops.is_some_and(|depth| depth < 0);

        match (top, above) {
            (Value::Const(target), _) if self.image.is_backed(target) => {
                self.set_flow_note(run, Note::Target(target));
                self.mark_decision(run);
                self.apply(instruction, run);
                self.jump_in_place(target, run)
            }
            (Value::ReturnAddress(shift), _) => {
                let exit = Self::exit_at_return(run, instruction, 0);
                self.returns_with(shift, exit, run)
            }
            (Value::Unknown, Value::ReturnAddress(shift)) => {
                self.mark_decision(run);
                self.function_returns(shift, run)
            }
            _ if rewrote_return(&run.state, top) => {
                self.mark_decision(run);
                self.returns_with(REWRITTEN_RETURN, Exit::Reset, run)
            }
            _ if frame.is_some() => {
                self.mark_decision(run);
                self.returns_with(FRAME_RETURN + frame.unwrap_or(0), Exit::Reset, run)
            }
            _ if run.state.consumed_return_address() => self.stop_on_state(run),
            _ => self.returns_on_state(run),
        }
    }

    pub(super) fn far_return(&mut self, target: Value, selector: Value, run: &mut Run) -> Step {
        let (Value::Const(target), Value::Const(selector)) = (target, selector) else {
            return self.function_returns(0, run);
        };
        self.switch_mode(target, selector, run)
    }

    pub(super) fn far_transfer(
        &mut self,
        instruction: &Instruction,
        run: &mut Run,
        is_call: bool,
    ) -> Step {
        let selector = u64::from(instruction.far_branch_selector());
        let target = u64::from(instruction.far_branch32());
        let switched = self.switch_mode(target, selector, run);
        if !is_call || matches!(switched, Step::Next(_)) {
            return switched;
        }
        self.resume_after_call(instruction, run)
    }

    pub(super) fn switch_mode(&mut self, target: u64, selector: u64, run: &mut Run) -> Step {
        let narrow_image = self.image.bitness == Bitness::Bits32;
        let mode = match selector {
            LONG_MODE_SELECTOR if narrow_image => Bitness::Bits64,
            COMPAT_MODE_SELECTOR if narrow_image => Bitness::Bits32,
            _ => return Step::Stop,
        };
        if !self.image.is_backed(target) {
            return Step::Stop;
        }

        self.set_flow_note(
            run,
            if mode == Bitness::Bits64 {
                Note::LongMode
            } else {
                Note::Target(target)
            },
        );
        self.mark_decision(run);
        run.mode = mode;
        run.head_pending = true;
        self.map.set_at(self.image, target, Flag::BranchTarget);
        Step::Next(target)
    }

    fn dispatch_cases(
        &mut self,
        instruction: &Instruction,
        bound: IndexBound,
        run: &Run,
    ) -> Option<JumpTable> {
        let last = self.trail.len() - 1;
        let start = bound.trail_len.min(last);
        if last - start > LONGEST_DISPATCH {
            return None;
        }
        let since_bound = self.trail_instructions(start, last, run.mode);
        let window = start.saturating_sub(EXCLUSION_WINDOW);
        let before = self.trail_instructions(window, start, run.mode);
        let excluded = excluded_cases(&before, bound.index);
        let dispatch = Dispatch {
            image: self.image,
            bound,
            state_at_bound: &self.state_at_bound,
            since_bound: &since_bound,
            jump: instruction,
            excluded: &excluded,
        };
        enumerate_cases(&dispatch, &mut self.info).or_else(|| {
            let table = self.program.offset_table?;
            with_offset_table(&dispatch, table, &mut self.info)
        })
    }
}
