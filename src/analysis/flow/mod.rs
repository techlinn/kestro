mod api_hashes;
mod call_returns;
mod call_state;
mod callbacks;
mod case_labels;
mod claim;
mod constant_jumps;
mod counter_branch;
mod data_score;
mod dead_code;
mod edge_facts;
mod faults;
mod flattening;
mod hoisted_tables;
mod jump_table;
mod kernel_entry;
mod known_bits;
mod linear_mba;
mod low_bits;
mod machine_state;
mod noreturn_evidence;
mod noreturn_imports;
mod ownership;
mod program_main;
mod read_only_pointers;
mod references;
mod replay;
mod seh_frame;
mod stack_strings;
mod subtracted_bound;
mod system_calls;
mod transfer;
mod value_sets;
mod value_tracking;
mod worklist;

use crate::analysis::hashing::{FastMap, FastSet};
use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{Instruction, InstructionInfoFactory};

use crate::analysis::code_map::{CodeMap, Evidence, LABEL_OWNER, Place};
use crate::analysis::decoder::{CpuVendor, InstructionDecoding};
use crate::analysis::flow::call_returns::{CallReturns, FRAME_WORDS, Resume};
use crate::analysis::flow::data_score::DataCounts;
use crate::analysis::flow::edge_facts::EdgeFact;
use crate::analysis::flow::hoisted_tables::HoistedTable;
use crate::analysis::flow::machine_state::{HandlerKind, MachineState};
use crate::analysis::pairs::{PairMarks, Pairs};
use crate::analysis::xrefs::{KINDS, ReferenceTable};
use crate::loader::Program;
use crate::loader::{Bitness, FileFormat, Image};

const LONGEST_TRACKED_RUN: usize = 1024;
const TRAIL_WINDOW: usize = 1024;
const NEAREST_RANGES: usize = 8;
const COMPACT_EDGES: usize = 1 << 16;
const STEPS_PER_BYTE: u64 = 64;
const LONG_MODE_SELECTOR: u64 = 0x33;
const COMPAT_MODE_SELECTOR: u64 = 0x23;
const FAST_FAIL_VECTOR: u64 = 0x29;
const LINUX_EXIT_CALLS_64: [u64; 2] = [60, 231];
const LINUX_EXIT_CALLS_32: [u64; 2] = [1, 252];
const PROGRAM_MAIN_CALLER: &str = "__libc_start_main";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SystemTable {
    Linux64,
    Linux32,
    Windows,
}

pub(crate) use system_calls::linux_system_call;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Note {
    AlwaysTaken,
    NeverTaken,
    Target(u64),
    ReturnsTo(u64),
    JumpTable(usize),
    SehHandler(u64),
    FaultsTo(u64),
    Handler(u64),
    ResumesAt(u64),
    WritesCode(u64),
    SystemCall(u64, SystemTable),
    Flattened(u64),
    BytecodeDispatch(usize),
    NoEffect,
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
    fresh_function: bool,
    from: Option<Source>,
}

#[derive(Clone, Copy)]
struct Source {
    address: u64,
    end: u64,
    place: Place,
}

#[derive(Default)]
struct RunJournal {
    notes: Vec<(u64, Option<Note>)>,
    consumed: Vec<u64>,
    code_pointers: usize,
    resumes: usize,
    edges: PairMarks,
    references: [PairMarks; KINDS],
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

struct Run {
    address: u64,
    current: u64,
    owner: u32,
    evidence: Evidence,
    mode: Bitness,
    state: MachineState,
    head: usize,
    marked: usize,
    head_pending: bool,
    revisiting: bool,
    lifted: Option<Note>,
    last: Option<Source>,
    runs: (u64, u64),
    carry_consumed: bool,
    seed: Option<Seed>,
}

struct Seed {
    state: MachineState,
    keeps_head: bool,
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
    executable_span: (u64, u64),
    tasks: Vec<Task>,
    staged: Vec<Staged>,
    claimed: Vec<Place>,
    trail: Vec<u64>,
    trail_code: Vec<Instruction>,
    trail_base: usize,
    references: ReferenceTable,
    odd_references: Vec<u64>,
    resumes: Vec<Resume>,
    after_calls: FastMap<u64, (u32, MachineState)>,
    call_frames: FastMap<u64, [Option<i64>; FRAME_WORDS]>,
    hoisted: Vec<HoistedTable>,
    edge_facts: FastMap<(u64, u64), EdgeFact>,
    state_at_bound: MachineState,
    info: InstructionInfoFactory,
    steps_left: u64,
    consumed_calls: BTreeSet<u64>,
    run_journal: Option<RunJournal>,
    edges: Pairs,
    edge_limit: usize,
    called: FastSet<u64>,
    merged: Vec<u64>,
    silent_imports: FastSet<usize>,
    attached_starts: Vec<u64>,
    checkpointed: bool,
    unbalanced_return: bool,
    data_counts: DataCounts,
    code_writers: Vec<u64>,
    code_reads: Vec<(u64, u64)>,
    string_references: Vec<(u64, u64)>,
    stack_bytes: BTreeMap<i64, (u8, u64)>,
    stack_strings: BTreeMap<u64, String>,
    decoder_calls: Vec<(u64, u64, Vec<u64>)>,
    hash_compares: Vec<(u64, u64, u64)>,
    hash_names: BTreeMap<u64, String>,
    pending_writes: Vec<(u64, u16, usize)>,
    dead_count: usize,
    program_main: Option<u64>,
    main_setup: Option<u64>,
    shared_code: u64,
    in_startup: bool,
    startup_handler: Option<(u64, HandlerKind)>,
}

const MOST_CODE_WRITERS: usize = 16;
const MOST_CODE_READS: usize = 64;

fn import_slots(program: &Program) -> Vec<(u64, usize)> {
    program
        .imports
        .iter()
        .enumerate()
        .map(|(index, import)| (import.slot, index))
        .collect()
}

impl<'a> Flow<'a> {
    pub(in crate::analysis) fn release_walk_state(&mut self) {
        self.tasks = Vec::new();
        self.staged = Vec::new();
        self.claimed = Vec::new();
        self.trail = Vec::new();
        self.trail_code = Vec::new();
        self.resumes = Vec::new();
        self.after_calls = FastMap::default();
        self.call_frames = FastMap::default();
        self.hoisted = Vec::new();
        self.edge_facts = FastMap::default();
        self.consumed_calls = BTreeSet::new();
        self.run_journal = None;
        self.pending_writes = Vec::new();
        self.stack_bytes = BTreeMap::new();
        self.code_pointers = Vec::new();
        self.decoder_calls = Vec::new();
        self.hash_compares = Vec::new();
        self.odd_references = Vec::new();
        self.calls.release_walk_state();
    }

    pub(in crate::analysis) fn release_ownership_state(&mut self) {
        self.edges = Pairs::new(self.image);
        self.called = FastSet::default();
    }

    pub(in crate::analysis) fn code_writers(&self) -> &[u64] {
        &self.code_writers
    }

    fn note_code_writer(&mut self, run: &Run) {
        let Some(entry) = self.calls.entry(run.owner) else {
            return;
        };
        if self.code_writers.len() < MOST_CODE_WRITERS && !self.code_writers.contains(&entry) {
            self.code_writers.push(entry);
        }
    }

    fn note_code_read(&mut self, reader: u64, address: u64) {
        if self.code_reads.len() < MOST_CODE_READS {
            self.code_reads.push((reader, address));
        }
    }

    pub(in crate::analysis) fn own_code_reader(&self) -> Option<u64> {
        self.code_reads
            .iter()
            .find(|&&(_, address)| self.map.evidence_at(self.image, address) == Evidence::Flow)
            .map(|&(reader, _)| reader)
    }

    pub(in crate::analysis) fn string_references(&self) -> &[(u64, u64)] {
        &self.string_references
    }

    pub(in crate::analysis) fn hash_count(&self) -> usize {
        self.hash_names.len()
    }

    pub(super) fn new(program: &'a Program, vendor: CpuVendor) -> Self {
        let image = &program.image;
        let mut flow = Flow {
            program,
            image,
            decoding: InstructionDecoding::new(&program.image, vendor),
            import_slots: import_slots(program),
            map: CodeMap::new(image),
            calls: CallReturns::new(),
            notes: BTreeMap::new(),
            code_pointers: Vec::new(),
            executable_span: executable_span(image),
            tasks: Vec::new(),
            staged: Vec::new(),
            claimed: Vec::new(),
            trail: Vec::new(),
            trail_code: Vec::new(),
            trail_base: 0,
            references: ReferenceTable::new(image),
            odd_references: Vec::new(),
            resumes: Vec::new(),
            after_calls: FastMap::default(),
            call_frames: FastMap::default(),
            hoisted: Vec::new(),
            edge_facts: FastMap::default(),
            consumed_calls: BTreeSet::new(),
            run_journal: None,
            edges: Pairs::new(image),
            edge_limit: COMPACT_EDGES,
            called: FastSet::default(),
            merged: Vec::new(),
            silent_imports: FastSet::default(),
            attached_starts: attached_starts(program),
            checkpointed: false,
            unbalanced_return: false,
            data_counts: DataCounts::default(),
            code_writers: Vec::new(),
            code_reads: Vec::new(),
            string_references: Vec::new(),
            stack_bytes: BTreeMap::new(),
            stack_strings: BTreeMap::new(),
            decoder_calls: Vec::new(),
            hash_compares: Vec::new(),
            hash_names: BTreeMap::new(),
            pending_writes: Vec::new(),
            dead_count: 0,
            program_main: None,
            main_setup: None,
            shared_code: 0,
            in_startup: false,
            startup_handler: None,
            state_at_bound: MachineState::at_join(image.bitness),
            info: InstructionInfoFactory::new(),
            steps_left: (image.file_len() as u64).saturating_mul(STEPS_PER_BYTE),
        };
        flow.silent_imports = flow.scan_silent_imports();
        flow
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

    fn inside_known_range(&self, target: u64) -> bool {
        let roots = &self.program.roots;
        let after = roots.partition_point(|root| root.address <= target);
        roots[..after]
            .iter()
            .rev()
            .take(NEAREST_RANGES)
            .any(|root| root.address < target && root.end.is_some_and(|end| target < end))
    }

    fn starts_attached(&self, target: u64) -> bool {
        self.attached_starts.binary_search(&target).is_ok()
    }

    fn known_end(&self, entry: u64) -> Option<u64> {
        let roots = &self.program.roots;
        let first = roots.partition_point(|root| root.address < entry);
        roots[first..]
            .iter()
            .take_while(|root| root.address == entry)
            .filter_map(|root| root.end)
            .max()
    }

    fn outside_range_of(&self, site: u64, target: u64) -> Option<bool> {
        if self.program.format != FileFormat::Pe {
            return None;
        }
        let roots = &self.program.roots;
        let after = roots.partition_point(|root| root.address <= site);
        let mut low = None;
        for root in roots[..after].iter().rev().take(NEAREST_RANGES) {
            match root.end {
                Some(end) if site < end => return Some(target < root.address || target >= end),
                Some(end) => low = low.max(Some(end)),
                None => {}
            }
        }
        let complete =
            self.program.format == FileFormat::Pe && self.image.bitness == Bitness::Bits64;
        if !complete {
            return None;
        }
        let high = roots[after..]
            .iter()
            .find(|root| root.end.is_some())?
            .address;
        Some(target < low? || target >= high)
    }

    fn outside_extent(&self, owner: u32, target: u64) -> Option<bool> {
        let entry = self.calls.entry(owner)?;
        let end = self.known_end(entry)?;
        Some(target < entry || target > end)
    }

    pub(super) fn expect_function(&mut self, entry: u64) {
        self.calls.function_id(entry);
    }

    pub(in crate::analysis) fn function_owner(&self, entry: u64) -> Option<u32> {
        self.calls.known_function(entry)
    }

    pub(super) fn set_startup(&mut self, walking: bool) {
        self.in_startup = walking;
    }

    pub(super) fn walk_function(&mut self, entry: u64, evidence: Evidence) {
        if evidence == Evidence::Pointer {
            self.called.insert(entry);
        }
        let fresh_function = self.calls.known_function(entry).is_none();
        let owner = self.calls.function_id(entry);
        self.tasks.push(Task {
            address: entry,
            owner,
            evidence,
            mode: self.image.bitness,
            enters_function: true,
            return_consumed: false,
            fresh_function,
            from: None,
        });
        self.drain_tasks();
    }

    pub(super) fn walk_label(&mut self, address: u64, evidence: Evidence) {
        self.tasks.push(Task {
            address,
            owner: LABEL_OWNER,
            evidence,
            mode: self.image.bitness,
            enters_function: false,
            return_consumed: false,
            fresh_function: false,
            from: None,
        });
        self.drain_tasks();
    }
}

fn executable_span(image: &Image) -> (u64, u64) {
    let executable = image.regions().iter().filter(|region| region.executable);
    let lowest = executable.clone().map(|region| region.start).min();
    let highest = executable.map(|region| region.end).max();
    lowest.zip(highest).unwrap_or((0, 0))
}

fn attached_starts(program: &Program) -> Vec<u64> {
    let mut starts: Vec<u64> = program.attached.iter().map(|&(start, _)| start).collect();
    starts.sort_unstable();
    starts.dedup();
    starts
}

impl Flow<'_> {
    fn push_trail(&mut self, address: u64, instruction: &Instruction) {
        self.trail.push(address);
        self.trail_code.push(*instruction);
        if self.trail_code.len() >= 2 * TRAIL_WINDOW {
            self.trail_code.drain(..TRAIL_WINDOW);
            self.trail_base += TRAIL_WINDOW;
        }
    }

    fn clear_trail(&mut self) {
        self.trail.clear();
        self.trail_code.clear();
        self.trail_base = 0;
    }

    fn trail_instructions(&mut self, start: usize, end: usize, mode: Bitness) -> Vec<Instruction> {
        let kept = start
            .checked_sub(self.trail_base)
            .and_then(|from| self.trail_code.get(from..end.checked_sub(self.trail_base)?));
        if let Some(kept) = kept {
            return kept.to_vec();
        }
        let addresses = self.trail.get(start..end).unwrap_or_default();
        addresses
            .iter()
            .filter_map(|&address| self.decoding.decode(mode, address))
            .collect()
    }
}
