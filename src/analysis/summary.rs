use crate::analysis::flow::Note;
use crate::analysis::{Disassembly, Line, LineKind, Selection};
use crate::loader::counted_noun;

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
}

impl Disassembly<'_> {
    pub(crate) fn code_summary(&self) -> CodeSummary {
        let mut summary = CodeSummary {
            functions: self.functions().len(),
            ..CodeSummary::default()
        };
        let mut junk_end = None;
        for part in self.parts(Selection::Everything) {
            self.each_line_in(part, Selection::Everything, &mut |line| {
                summary.count(line, &mut junk_end);
            });
        }
        summary
    }
}

impl CodeSummary {
    fn count(&mut self, line: &Line<'_>, junk_end: &mut Option<u64>) {
        match line.kind {
            LineKind::Code => self.count_code(line),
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
            Note::Target(_) => self.computed_targets += 1,
            Note::JumpTable(_) => self.jump_tables += 1,
            Note::SehHandler(_) => self.exception_handlers += 1,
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
