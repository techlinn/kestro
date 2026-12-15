use crate::analysis::code_map::Evidence;
use crate::analysis::flow::{Flow, Run};
use crate::loader::bare_import;

const MAIN_SETUP_IMPORTS: [&str; 6] = [
    "__p___argv",
    "__p___wargv",
    "__getmainargs",
    "__wgetmainargs",
    "_get_initial_narrow_environment",
    "_get_initial_wide_environment",
];
const LONGEST_SETUP: u64 = 64;

impl Flow<'_> {
    pub(in crate::analysis) fn program_main(&self) -> Option<u64> {
        self.program_main
    }

    pub(super) fn note_main(&mut self, main: u64) {
        if self.program_main.is_none() {
            self.program_main = Some(main);
        }
    }

    pub(super) fn note_import_call(&mut self, import: usize, run: &Run) {
        let name = self.program.imports[import].name.as_str();
        let bare = bare_import(name);
        let bare = bare.strip_prefix("_o_").unwrap_or(bare);
        let setup = MAIN_SETUP_IMPORTS.contains(&bare);
        if setup && run.evidence == Evidence::Flow {
            self.main_setup = Some(run.current);
        }
    }

    pub(super) fn note_local_call(&mut self, target: u64, run: &Run) {
        if let Some(import) = self.thunk_import(target) {
            self.note_import_call(import, run);
            return;
        }
        let near = self
            .main_setup
            .is_some_and(|at| run.current > at && run.current - at <= LONGEST_SETUP);
        if near && run.evidence == Evidence::Flow {
            self.note_main(target);
            self.main_setup = None;
        }
    }
}
