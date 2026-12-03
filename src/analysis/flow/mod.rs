mod call_returns;
mod jump_table;
mod kernel_entry;
mod machine_state;
mod noreturn_imports;
mod seh_frame;
mod value_tracking;

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{
    ConditionCode, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpKind, Register,
};

use crate::analysis::code_map::{CodeMap, Evidence, Flag, NO_OWNER, Place};
use crate::analysis::decoder::{CpuVendor, InstructionDecoding};
use crate::analysis::flow::call_returns::{CallReturns, Resume};
use crate::analysis::flow::jump_table::{Dispatch, enumerate_cases};
use crate::analysis::flow::kernel_entry::{kernel_writes, sysexit_return_slots};
use crate::analysis::flow::machine_state::{MachineState, Value};
use crate::analysis::flow::noreturn_imports::never_returns;
use crate::analysis::flow::seh_frame::installed_handler;
use crate::analysis::flow::value_tracking::{
    CellStore, Memory, add, memory_address, operand_value, track,
};
use crate::analysis::sweep::is_filler;
use crate::loader::{Bitness, Image};
use crate::loader::{FileFormat, Program};

const LONGEST_TRACKED_RUN: usize = 1024;
const STEPS_PER_BYTE: u64 = 64;
const LONG_MODE_SELECTOR: u64 = 0x33;
const COMPAT_MODE_SELECTOR: u64 = 0x23;
const FAST_FAIL_VECTOR: u64 = 0x29;
const LINUX_EXIT_CALLS_64: [u64; 2] = [60, 231];
const LINUX_EXIT_CALLS_32: [u64; 2] = [1, 252];
const PROGRAM_MAIN_CALLER: &str = "__libc_start_main";
const FIRST_ARGUMENT_REGISTER: usize = 7; // rdi

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Note {
    AlwaysTaken,
    NeverTaken,
    Target(u64),
    ReturnsTo(u64),
    JumpTable(usize),
    SehHandler(u64),
    LongMode,
}

#[derive(Clone, Copy)]
struct Task {
    address: u64,
    owner: u32,
    evidence: Evidence,
    mode: Bitness,
    enters_function: bool,
    return_consumed: bool,
}

enum Staged {
    Walk(Task),
    Wait(u32, u64),
}

enum Step {
    Next(u64),
    Stop,
    Reject,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "independent switches of one walk"
)]
struct Run {
    address: u64,
    current: u64,
    owner: u32,
    evidence: Evidence,
    mode: Bitness,
    state: MachineState,
    head: usize,
    head_pending: bool,
    rewalking: bool,
    revisiting: bool,
    carry_consumed: bool,
}

pub(super) struct Flow<'a> {
    program: &'a Program,
    image: &'a Image,
    decoding: InstructionDecoding<'a>,
    import_slots: Vec<(u64, usize)>,
    map: CodeMap,
    calls: CallReturns,
    notes: BTreeMap<u64, Note>,
    code_pointers: Vec<u64>,
    tasks: Vec<Task>,
    staged: Vec<Staged>,
    claimed: Vec<Place>,
    trail: Vec<u64>,
    resumes: Vec<Resume>,
    state_at_bound: MachineState,
    info: InstructionInfoFactory,
    steps_left: u64,
    consumed_calls: BTreeSet<u64>,
}

impl<'a> Flow<'a> {
    pub(super) fn new(program: &'a Program, vendor: CpuVendor) -> Self {
        let image = &program.image;
        let mut import_slots: Vec<(u64, usize)> = program
            .imports
            .iter()
            .enumerate()
            .map(|(index, import)| (import.slot, index))
            .collect();
        import_slots.sort_unstable();
        import_slots.dedup_by_key(|entry| entry.0);

        Flow {
            program,
            image,
            decoding: InstructionDecoding::new(&program.image, vendor),
            import_slots,
            map: CodeMap::new(image),
            calls: CallReturns::new(),
            notes: BTreeMap::new(),
            code_pointers: Vec::new(),
            tasks: Vec::new(),
            staged: Vec::new(),
            claimed: Vec::new(),
            trail: Vec::new(),
            resumes: Vec::new(),
            consumed_calls: BTreeSet::new(),
            state_at_bound: MachineState::at_join(image.bitness),
            info: InstructionInfoFactory::new(),
            steps_left: (image.file_len() as u64).saturating_mul(STEPS_PER_BYTE),
        }
    }

    pub(super) fn map(&self) -> &CodeMap {
        &self.map
    }

    pub(super) fn calls(&self) -> &CallReturns {
        &self.calls
    }

    pub(super) fn notes(&self) -> &BTreeMap<u64, Note> {
        &self.notes
    }

    pub(super) fn decoding(&mut self) -> &mut InstructionDecoding<'a> {
        &mut self.decoding
    }

    pub(super) fn take_code_pointers(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.code_pointers)
    }

    fn import_at(&self, slot: u64) -> Option<usize> {
        let found = self
            .import_slots
            .binary_search_by_key(&slot, |entry| entry.0)
            .ok()?;
        Some(self.import_slots[found].1)
    }

    pub(super) fn expect_function(&mut self, entry: u64) {
        self.calls.function_id(entry);
    }

    pub(super) fn walk_function(&mut self, entry: u64, evidence: Evidence) {
        let owner = self.calls.function_id(entry);
        self.tasks.push(Task {
            address: entry,
            owner,
            evidence,
            mode: self.image.bitness,
            enters_function: true,
            return_consumed: false,
        });
        self.drain_tasks();
    }

    pub(super) fn walk_label(&mut self, address: u64, evidence: Evidence) {
        self.tasks.push(Task {
            address,
            owner: NO_OWNER,
            evidence,
            mode: self.image.bitness,
            enters_function: false,
            return_consumed: false,
        });
        self.drain_tasks();
    }

    fn drain_tasks(&mut self) {
        while let Some(task) = self.tasks.pop() {
            if self.steps_left == 0 {
                self.tasks.clear();
                return;
            }
            self.walk_run(task);
            self.wake_callers();
        }
    }

    fn wake_callers(&mut self) {
        while let Some(resume) = self.resumes.pop() {
            let Some(caller) = self.claimed_call(resume.call) else {
                continue;
            };
            let address = self
                .image
                .bitness
                .wrap(caller.address.wrapping_add_signed(resume.shift));
            if self.image.is_zero_fill(address) {
                continue;
            }
            if resume.shift == 0 {
                self.map.set_at(self.image, resume.call, Flag::FallsThrough);
            } else {
                self.notes.insert(resume.call, Note::ReturnsTo(address));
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

    fn claimed_call(&self, call: u64) -> Option<Task> {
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
        })
    }

    fn walk_run(&mut self, task: Task) {
        let mut run = Run {
            address: task.address,
            current: task.address,
            owner: task.owner,
            evidence: task.evidence,
            mode: task.mode,
            state: MachineState::at_join(task.mode),
            head: 0,
            head_pending: true,
            rewalking: false,
            revisiting: false,
            carry_consumed: task.return_consumed,
        };
        self.trail.clear();
        self.staged.clear();
        self.claimed.clear();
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

        if matches!(outcome, Step::Reject) && run.evidence != Evidence::Flow {
            self.discard_run();
        } else {
            self.commit_run();
        }
    }

    fn walk_instruction(&mut self, run: &mut Run, enters_function: bool) -> Step {
        let Some(place) = Place::at(self.image, run.address) else {
            return Step::Reject;
        };
        if self.steps_left == 0 {
            return Step::Stop;
        }
        self.steps_left -= 1;

        let visited = self.map.start_evidence(place) >= run.evidence;
        if visited && !self.rewalks(place, run) {
            self.join(place, run, enters_function);
            return Step::Stop;
        }
        let Some(instruction) = self.decoding.decode(run.mode, run.address) else {
            return Step::Reject;
        };
        if !visited && !self.claim(place, &instruction, run) {
            return Step::Reject;
        }
        if enters_function {
            self.map.set(place, Flag::FunctionEntry);
        }

        run.revisiting = visited;
        self.begin_instruction(place, run);
        self.transfer(&instruction, run)
    }

    fn rewalks(&mut self, place: Place, run: &mut Run) -> bool {
        let mark = self.map.marks(place);
        let inside_span = mark.has(Flag::DecisionSpan) && !mark.has(Flag::RunHead);
        if !inside_span || self.trail.len() >= LONGEST_TRACKED_RUN {
            return false;
        }

        if !run.rewalking {
            run.rewalking = true;
            run.head_pending = true;
        }
        true
    }

    fn join(&mut self, place: Place, run: &Run, enters_function: bool) {
        let provider = self.map.owner(place);
        if enters_function {
            self.map.set(place, Flag::FunctionEntry);
        }
        if provider != NO_OWNER && provider != run.owner {
            self.calls
                .returns_like(run.owner, provider, &mut self.resumes);
        }
    }

    fn claim(&mut self, place: Place, instruction: &Instruction, run: &Run) -> bool {
        let len = instruction.len();
        let overlap = self.map.strongest_overlap(place, len);
        let weak = run.evidence != Evidence::Flow;
        let zero_fill = self.image.is_zero_fill(run.address);
        if weak && (overlap >= run.evidence || instruction.is_privileged() || zero_fill) {
            return false;
        }
        if overlap != Evidence::None && overlap < run.evidence {
            self.evict_weaker(place, len, run.evidence);
        }

        self.map
            .record_instruction(place, len, run.evidence, run.owner);
        if run.mode != self.image.bitness {
            self.map.set(place, Flag::WideMode);
        }
        if weak {
            self.claimed.push(place);
        }
        true
    }

    fn evict_weaker(&mut self, place: Place, len: usize, evidence: Evidence) {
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

    fn begin_instruction(&mut self, place: Place, run: &mut Run) {
        if self.trail.len() - run.head >= LONGEST_TRACKED_RUN {
            run.head_pending = true;
        }
        if run.head_pending {
            let at_entry =
                self.trail.is_empty() && self.calls.entry(run.owner) == Some(run.address);
            run.state = if at_entry {
                MachineState::at_entry(run.mode)
            } else {
                MachineState::at_join(run.mode)
            };
            run.state.began_at_function_entry = at_entry && run.evidence == Evidence::Flow;
            run.head = self.trail.len();
            run.head_pending = false;
            if run.carry_consumed {
                run.state.forget_return_address();
                run.carry_consumed = false;
            }
            self.map.set(place, Flag::RunHead);
        }

        run.current = run.address;
        self.trail.push(run.address);
    }

    fn discard_run(&mut self) {
        for index in 0..self.claimed.len() {
            self.map.erase_instruction(self.claimed[index]);
        }
        self.staged.clear();
    }

    fn commit_run(&mut self) {
        for staged in self.staged.drain(..) {
            match staged {
                Staged::Walk(task) => self.tasks.push(task),
                Staged::Wait(callee, call) => self.calls.wait_for_return(callee, call),
            }
        }
    }

    fn transfer(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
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

    fn memory(&self) -> Memory<'a> {
        Memory {
            image: self.image,
            reads_tables: false,
        }
    }

    fn apply(&mut self, instruction: &Instruction, run: &mut Run) {
        self.collect_code_pointers(instruction);
        self.mark_data_read_from_code(instruction, run);
        let stored = track(&mut run.state, &self.memory(), instruction, &mut self.info);
        let Some(CellStore {
            value: Value::Const(pointer),
            replaces_return_address,
        }) = stored
        else {
            return;
        };

        if replaces_return_address && self.image.is_backed(pointer) {
            self.notes.insert(run.current, Note::ReturnsTo(pointer));
            self.stage_branch(pointer, run);
        } else if !self.program.relocatable {
            self.code_pointers.push(pointer);
        }
    }

    fn mark_data_read_from_code(&mut self, instruction: &Instruction, run: &Run) {
        let reads_memory = instruction.mnemonic() != Mnemonic::Lea
            && (0..instruction.op_count())
                .any(|operand| instruction.op_kind(operand) == OpKind::Memory);
        if !reads_memory || run.evidence != Evidence::Flow {
            return;
        }
        let Value::Const(address) = memory_address(&run.state, instruction) else {
            return;
        };

        let len = instruction.memory_size().size() as u64;
        if self.image.is_executable(address)
            && self.map.evidence_at(self.image, address) == Evidence::None
        {
            self.map
                .set_range(self.image, address, len.min(64), Flag::TableData);
        }
    }

    fn collect_code_pointers(&mut self, instruction: &Instruction) {
        if self.program.relocatable && !instruction.is_ip_rel_memory_operand() {
            return;
        }
        if instruction.mnemonic() == Mnemonic::Lea && instruction.memory_index() == Register::None {
            let no_base = matches!(
                instruction.memory_base(),
                Register::None | Register::RIP | Register::EIP
            );
            self.code_pointers
                .extend(no_base.then_some(instruction.memory_displacement64()));
            return;
        }

        for operand in 0..instruction.op_count() {
            let wide_immediate = matches!(
                instruction.op_kind(operand),
                OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64
            );
            if wide_immediate {
                self.code_pointers.push(instruction.immediate(operand));
            }
        }
    }

    fn fall_through(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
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

    fn runs_into_next_function(&self, instruction: &Instruction, next: u64, run: &Run) -> bool {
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

    fn straight(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        if let Some(handler) = installed_handler(&run.state, instruction) {
            self.notes.insert(run.current, Note::SehHandler(handler));
            self.stage_function(handler, run);
        }
        self.apply(instruction, run);

        if instruction.mnemonic() == Mnemonic::Hlt {
            return Step::Stop;
        }
        self.fall_through(instruction, run)
    }

    fn mark_decision(&mut self, run: &Run) {
        for index in run.head..self.trail.len() {
            self.map
                .set_at(self.image, self.trail[index], Flag::DecisionSpan);
        }
    }

    fn stage_branch(&mut self, target: u64, run: &Run) {
        let target = run.mode.wrap(target);
        self.map.set_at(self.image, target, Flag::BranchTarget);
        self.staged.push(Staged::Walk(Task {
            address: target,
            owner: run.owner,
            evidence: run.evidence,
            mode: run.mode,
            enters_function: false,
            return_consumed: false,
        }));
    }

    fn stage_function(&mut self, entry: u64, run: &Run) -> u32 {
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
            }));
        }
        callee
    }

    fn jump_in_place(&mut self, target: u64, run: &mut Run) -> Step {
        let target = run.mode.wrap(target);
        if !self.image.is_backed(target) {
            return Step::Reject;
        }
        let mark = self.map.marks_at(self.image, target);
        let unvisited = self.map.evidence_at(self.image, target) < run.evidence;
        self.map.set_at(self.image, target, Flag::BranchTarget);

        if unvisited
            && (mark.has(Flag::FunctionEntry) || self.calls.known_function(target).is_some())
        {
            let callee = self.stage_function(target, run);
            self.calls
                .returns_like(run.owner, callee, &mut self.resumes);
            return Step::Stop;
        }
        let loops_back =
            !unvisited && mark.has(Flag::DecisionSpan) && self.trail[run.head..].contains(&target);
        if unvisited && mark.has(Flag::BranchTarget) || loops_back {
            run.head_pending = true;
        }
        Step::Next(target)
    }

    fn direct_jump(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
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
            self.map.set_at(self.image, target, Flag::BranchTarget);
            self.calls
                .returns_like(run.owner, callee, &mut self.resumes);
            return Step::Stop;
        }
        self.jump_in_place(target, run)
    }

    fn conditional(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let condition = instruction.condition_code();
        let target = instruction.near_branch_target();
        let holds = if instruction.is_jcc_short_or_near() {
            run.state.condition(condition)
        } else {
            None
        };
        let holds = match holds {
            Some(taken) if run.revisiting => self.same_verdict(run.current, taken),
            holds => holds,
        };

        match holds {
            Some(true) => {
                self.notes.insert(run.current, Note::AlwaysTaken);
                self.mark_decision(run);
                self.jump_in_place(target, run)
            }
            Some(false) => {
                self.notes.insert(run.current, Note::NeverTaken);
                self.mark_decision(run);
                self.fall_through(instruction, run)
            }
            None => self.both_ways(instruction, condition, run),
        }
    }

    fn same_verdict(&self, branch: u64, taken: bool) -> Option<bool> {
        match self.notes.get(&branch) {
            Some(Note::AlwaysTaken) if taken => Some(true),
            Some(Note::NeverTaken) if !taken => Some(false),
            _ => None,
        }
    }

    fn both_ways(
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
            self.notes.remove(&run.current);
        }

        self.stage_branch(target, run);
        if instruction.is_jcc_short_or_near() {
            run.state.refute(condition, self.trail.len());
            if run.state.bound.is_some() {
                self.state_at_bound.clone_from(&run.state);
            }
        }
        self.fall_through(instruction, run)
    }

    fn import_operand(&self, state: &MachineState, instruction: &Instruction) -> Option<usize> {
        if instruction.op0_kind() != OpKind::Memory {
            return None;
        }
        match memory_address(state, instruction) {
            Value::Const(slot) => self.import_at(slot),
            _ => None,
        }
    }

    fn indirect_jump(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let import = self.import_operand(&run.state, instruction);
        let value = operand_value(&mut run.state, &self.memory(), instruction, 0);
        match (value, import) {
            (_, Some(import)) => self.import_tail(import, run),
            (Value::Const(target), _) if self.image.is_backed(target) => {
                self.notes.insert(run.current, Note::Target(target));
                self.mark_decision(run);
                self.jump_in_place(target, run)
            }
            (Value::ReturnAddress(shift), _) => self.function_returns(shift, run),
            _ => self.table_jump(instruction, run),
        }
    }

    fn import_tail(&mut self, import: usize, run: &mut Run) -> Step {
        if never_returns(&self.program.imports[import].name) {
            return Step::Stop;
        }
        self.function_returns(0, run)
    }

    fn function_returns(&mut self, shift: i64, run: &mut Run) -> Step {
        if shift != 0 {
            self.mark_decision(run);
        }
        self.calls
            .record_return(run.owner, shift, &mut self.resumes);
        Step::Stop
    }

    fn table_jump(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let Some(bound) = run.state.bound else {
            return self.function_returns(0, run);
        };
        let since_bound =
            &self.trail[bound.trail_len.min(self.trail.len() - 1)..self.trail.len() - 1];
        let dispatch = Dispatch {
            image: self.image,
            bound,
            state_at_bound: &self.state_at_bound,
            since_bound,
            jump: instruction,
        };
        let Some(table) = enumerate_cases(&dispatch, &mut self.decoding, &mut self.info) else {
            return self.function_returns(0, run);
        };

        self.notes
            .insert(run.current, Note::JumpTable(table.targets.len()));
        self.mark_decision(run);
        for &(cell, len) in &table.cells {
            self.map
                .set_range(self.image, cell, u64::from(len), Flag::TableData);
        }
        for &target in &table.targets {
            self.stage_branch(target, run);
        }
        Step::Stop
    }

    fn direct_call(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let target = run.mode.wrap(instruction.near_branch_target());
        let next = run.mode.wrap(instruction.next_ip());
        if target == next {
            run.state.push(Value::Const(next));
            return self.fall_through(instruction, run);
        }
        self.call(target, instruction, run)
    }

    fn call(&mut self, target: u64, instruction: &Instruction, run: &mut Run) -> Step {
        if !self.image.is_backed(target) {
            return if run.evidence == Evidence::Flow {
                self.resume_after_call(instruction, run)
            } else {
                Step::Reject
            };
        }
        let callee = self.stage_function(target, run);
        self.staged.push(Staged::Wait(callee, run.current));
        if run.state.consumed_return_address() {
            self.consumed_calls.insert(run.current);
        }

        let mut returns_here = false;
        for index in 0..self.calls.return_shifts(callee).len() {
            let shift = self.calls.return_shifts(callee)[index];
            returns_here |= shift == 0;
            if shift != 0 {
                self.resumes.push(Resume {
                    call: run.current,
                    shift,
                });
            }
        }
        if returns_here {
            self.resume_after_call(instruction, run)
        } else {
            Step::Stop
        }
    }

    fn resume_after_call(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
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

    fn indirect_call(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let import = self.import_operand(&run.state, instruction);
        let value = operand_value(&mut run.state, &self.memory(), instruction, 0);
        if let Some(import) = import {
            self.stage_runtime_callback(import, run);
        }
        match (value, import) {
            (_, Some(import)) if never_returns(&self.program.imports[import].name) => Step::Stop,
            (Value::Const(target), None) if self.image.is_backed(target) => {
                self.call(target, instruction, run)
            }
            _ => self.resume_after_call(instruction, run),
        }
    }

    fn stage_runtime_callback(&mut self, import: usize, run: &Run) {
        if self.program.imports[import].name != PROGRAM_MAIN_CALLER {
            return;
        }
        let first_argument = match run.mode {
            Bitness::Bits32 => run.state.stack_word(0),
            Bitness::Bits64 => run.state.full_register(FIRST_ARGUMENT_REGISTER),
        };
        if let Value::Const(main) = first_argument
            && self.image.is_backed(main)
        {
            self.stage_function(main, run);
        }
    }

    fn system_call(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let exits = self.program.format == FileFormat::Elf
            && instruction.mnemonic() == Mnemonic::Syscall
            && matches!(run.state.full_register(0), Value::Const(number) if LINUX_EXIT_CALLS_64.contains(&number));
        if exits {
            return Step::Stop;
        }
        if instruction.mnemonic() == Mnemonic::Sysenter {
            return self.return_through_sysexit(instruction, run);
        }
        self.resume_after_kernel(instruction, run)
    }

    fn return_through_sysexit(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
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

    fn resume_at(&mut self, word: Value, run: &mut Run) -> bool {
        match word {
            Value::Const(target) if self.image.is_backed(target) => {
                self.notes.insert(run.current, Note::Target(target));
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

    fn resume_after_kernel(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        self.apply(instruction, run);
        for &register in kernel_writes(self.program.format, instruction) {
            run.state.set_register(register, Value::Unknown);
        }
        run.state.forget_flags();
        self.fall_through(instruction, run)
    }

    fn interrupt(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let vector = if instruction.mnemonic() == Mnemonic::Int {
            instruction.immediate(0)
        } else {
            3
        };
        let linux_exit = self.program.format == FileFormat::Elf
            && vector == 0x80
            && matches!(run.state.full_register(0), Value::Const(number) if LINUX_EXIT_CALLS_32.contains(&number));
        if vector == 3
            || vector == FAST_FAIL_VECTOR
            || linux_exit
            || instruction.mnemonic() == Mnemonic::Int1
        {
            return Step::Stop;
        }
        self.resume_after_kernel(instruction, run)
    }

    fn transaction(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        if instruction.mnemonic() == Mnemonic::Xbegin {
            self.stage_branch(instruction.near_branch_target(), run);
        }
        self.fall_through(instruction, run)
    }

    fn near_or_far_return(&mut self, instruction: &Instruction, run: &mut Run) -> Step {
        let top = run.state.stack_word(0);
        let above = run.state.stack_word(1);
        if instruction.mnemonic() == Mnemonic::Retf {
            return self.far_return(top, above, run);
        }
        if instruction.mnemonic() != Mnemonic::Ret {
            return Step::Stop;
        }

        match (top, above) {
            (Value::Const(target), _) if self.image.is_backed(target) => {
                self.notes.insert(run.current, Note::Target(target));
                self.mark_decision(run);
                self.apply(instruction, run);
                self.jump_in_place(target, run)
            }
            (Value::ReturnAddress(shift), _) | (Value::Unknown, Value::ReturnAddress(shift)) => {
                self.function_returns(shift, run)
            }
            _ if run.state.consumed_return_address() => Step::Stop,
            _ => self.function_returns(0, run),
        }
    }

    fn far_return(&mut self, target: Value, selector: Value, run: &mut Run) -> Step {
        let (Value::Const(target), Value::Const(selector)) = (target, selector) else {
            return self.function_returns(0, run);
        };
        self.switch_mode(target, selector, run)
    }

    fn far_transfer(&mut self, instruction: &Instruction, run: &mut Run, is_call: bool) -> Step {
        let selector = u64::from(instruction.far_branch_selector());
        let target = u64::from(instruction.far_branch32());
        let switched = self.switch_mode(target, selector, run);
        if !is_call || matches!(switched, Step::Next(_)) {
            return switched;
        }
        self.resume_after_call(instruction, run)
    }

    fn switch_mode(&mut self, target: u64, selector: u64, run: &mut Run) -> Step {
        let narrow_image = self.image.bitness == Bitness::Bits32;
        let mode = match selector {
            LONG_MODE_SELECTOR if narrow_image => Bitness::Bits64,
            COMPAT_MODE_SELECTOR if narrow_image => Bitness::Bits32,
            _ => return Step::Stop,
        };
        if !self.image.is_backed(target) {
            return Step::Stop;
        }

        self.notes.insert(
            run.current,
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
}
