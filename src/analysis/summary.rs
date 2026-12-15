use iced_x86::{FlowControl, OpKind};

use crate::analysis::flow::Note;
use crate::analysis::{Disassembly, Evidence, Line, LineKind, Selection};
use crate::loader::{Image, LayoutRow, counted_noun};

const MOST_TAIL_JUMPS: usize = 4;

#[derive(Default)]
pub(crate) struct CodeSummary {
    pub(crate) functions: usize,
    pub(crate) instructions: u64,
    pub(crate) junk_runs: u64,
    pub(crate) junk_bytes: u64,
    pub(crate) overlapping: u64,
    pub(crate) constant_branches: u64,
    pub(crate) return_edits: u64,
    pub(crate) computed_targets: u64,
    pub(crate) jump_tables: u64,
    pub(crate) exception_handlers: u64,
    pub(crate) mode_switches: u64,
    pub(crate) code_writes: u64,
    pub(crate) shared_code: u64,
    pub(crate) tail_jumps: Vec<(u64, u64)>,
}

impl Disassembly<'_> {
    pub(crate) fn code_summary(&self, also: &mut dyn FnMut(&Line<'_>)) -> CodeSummary {
        let mut summary = CodeSummary {
            functions: self.functions().len(),
            shared_code: self.flow.shared_code(),
            ..CodeSummary::default()
        };
        let mut junk_end = None;
        let sections = Sections::new(self);
        for part in self.parts(Selection::Everything) {
            self.each_line_in(part, Selection::Everything, &mut |line| {
                summary.count(line, &mut junk_end, &sections);
                also(line);
            });
        }
        summary
    }
}

impl CodeSummary {
    fn count(&mut self, line: &Line<'_>, junk_end: &mut Option<u64>, sections: &Sections<'_>) {
        match line.kind {
            LineKind::Code => {
                self.note_tail_jump(line, sections);
                self.count_code(line);
            }
            LineKind::Junk => self.count_junk(line, junk_end),
            _ => {}
        }
    }

    fn count_junk(&mut self, line: &Line<'_>, junk_end: &mut Option<u64>) {
        if *junk_end != Some(line.address) {
            self.junk_runs += 1;
        }
        self.junk_bytes += line.bytes.len() as u64;
        *junk_end = Some(line.address + line.bytes.len() as u64);
    }

    fn note_tail_jump(&mut self, line: &Line<'_>, sections: &Sections<'_>) {
        let Some(instruction) = line.instruction.filter(|_| line.evidence == Evidence::Flow) else {
            return;
        };
        let direct = matches!(
            instruction.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        );
        let target = match (instruction.flow_control(), line.note) {
            (
                FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Return,
                Some(Note::Target(target)),
            ) => target,
            (FlowControl::UnconditionalBranch, _) if direct => instruction.near_branch_target(),
            _ => return,
        };
        let computed = line.note.is_some();
        let from = sections.row(line.address).map(|row| row.address);
        let to = sections.row(target).map(|row| row.address);
        let empty = !sections.image.is_backed(target);
        let crosses = to.is_some() && from != to && (computed || empty);
        if crosses && self.tail_jumps.len() < MOST_TAIL_JUMPS {
            self.tail_jumps.push((line.address, target));
        }
    }

    fn count_code(&mut self, line: &Line<'_>) {
        self.instructions += 1;
        if line.inside.is_some() {
            self.overlapping += 1;
        }
        let Some(note) = line.note else {
            return;
        };
        match note {
            Note::AlwaysTaken | Note::NeverTaken => self.constant_branches += 1,
            Note::ReturnsTo(_) => self.return_edits += 1,
            Note::WritesCode(_) => self.code_writes += 1,
            Note::Target(_) | Note::Flattened(_) => self.computed_targets += 1,
            Note::JumpTable(_) | Note::BytecodeDispatch(_) => self.jump_tables += 1,
            Note::SehHandler(_) | Note::FaultsTo(_) | Note::Handler(_) | Note::ResumesAt(_) => {
                self.exception_handlers += 1;
            }
            Note::LongMode => self.mode_switches += 1,
        }
    }

    pub(crate) fn tricks(&self) -> Vec<String> {
        let counted = [
            (self.junk_runs, "junk byte run", "junk byte runs"),
            (
                self.overlapping,
                "overlapping instruction",
                "overlapping instructions",
            ),
            (
                self.return_edits,
                "edited return address",
                "edited return addresses",
            ),
            (
                self.mode_switches,
                "switch to 64-bit code",
                "switches to 64-bit code",
            ),
            (self.code_writes, "write into code", "writes into code"),
        ];
        nonzero(&counted)
    }

    pub(crate) fn flow_notes(&self) -> Vec<String> {
        let counted = [
            (
                self.constant_branches,
                "constant-condition branch",
                "constant-condition branches",
            ),
            (
                self.computed_targets,
                "jump or return to a constant address",
                "jumps or returns to constant addresses",
            ),
            (
                self.exception_handlers,
                "SEH handler installed in code",
                "SEH handlers installed in code",
            ),
            (
                self.jump_tables,
                "jump table resolved",
                "jump tables resolved",
            ),
            (
                self.shared_code,
                "instruction shared by several functions",
                "instructions shared by several functions",
            ),
        ];
        nonzero(&counted)
    }
}

fn nonzero(counted: &[(u64, &str, &str)]) -> Vec<String> {
    counted
        .iter()
        .filter(|entry| entry.0 > 0)
        .map(|&(count, one, many)| counted_noun(count, one, many))
        .collect()
}

pub(crate) struct Sections<'a> {
    pub(crate) image: &'a Image,
    rows: &'a [LayoutRow],
}

impl<'a> Sections<'a> {
    pub(crate) fn new(disassembly: &Disassembly<'a>) -> Self {
        let program = disassembly.program;
        let rows = program
            .overview
            .as_ref()
            .map_or(&[][..], |overview| overview.layout.as_slice());
        Sections {
            image: &program.image,
            rows,
        }
    }

    pub(crate) fn row(&self, address: u64) -> Option<&'a LayoutRow> {
        self.rows.iter().find(|row| {
            row.address != 0 && address >= row.address && address - row.address < row.memory_size
        })
    }
}
