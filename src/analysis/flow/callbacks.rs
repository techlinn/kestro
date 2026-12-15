use crate::analysis::flow::machine_state::{HandlerKind, Value};
use crate::analysis::flow::{Flow, Note, PROGRAM_MAIN_CALLER, Run};
use crate::loader::bare_import;
use crate::loader::{Bitness, FileFormat};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Callback {
    Main,
    Handler,
}

// imports that take code to run later, with the argument that holds it
const CALLBACKS: [(&str, usize, Callback); 7] = [
    (PROGRAM_MAIN_CALLER, 0, Callback::Main),
    ("AddVectoredExceptionHandler", 1, Callback::Handler),
    ("RtlAddVectoredExceptionHandler", 1, Callback::Handler),
    ("AddVectoredContinueHandler", 1, Callback::Handler),
    ("SetUnhandledExceptionFilter", 0, Callback::Handler),
    ("signal", 1, Callback::Handler),
    ("sysv_signal", 1, Callback::Handler),
];

const WINDOWS_ARGUMENTS: [usize; 4] = [1, 2, 8, 9];
const SYSTEM_V_ARGUMENTS: [usize; 4] = [7, 6, 2, 1];

impl Flow<'_> {
    pub(super) fn argument(&self, run: &Run, index: usize) -> Value {
        let registers = match self.program.format {
            FileFormat::Pe => WINDOWS_ARGUMENTS,
            _ => SYSTEM_V_ARGUMENTS,
        };
        match run.mode {
            Bitness::Bits32 => run.state.stack_word(i64::try_from(index).unwrap_or(0)),
            Bitness::Bits64 => registers.get(index).map_or(Value::Unknown, |&register| {
                run.state.full_register(register)
            }),
        }
    }

    pub(super) fn stage_runtime_callback(&mut self, import: usize, run: &mut Run) {
        let name = self.program.imports[import].name.as_str();
        let short = bare_import(name);
        let Some(&(_, index, kind)) = CALLBACKS.iter().find(|entry| entry.0 == short) else {
            return;
        };
        self.mark_decision(run);
        let Value::Const(target) = self.argument(run, index) else {
            return;
        };
        if !self.image.is_backed(target) {
            return;
        }
        if kind == Callback::Main {
            self.note_main(target);
        } else {
            self.set_note(run.current, Note::Handler(target));
            let vectored = short.contains("Vectored") || short.starts_with("SetUnhandled");
            let kind = if vectored {
                HandlerKind::Vectored
            } else {
                HandlerKind::Other
            };
            run.state.handler = Some((target, kind));
            if self.in_startup {
                self.startup_handler = run.state.handler;
            }
        }
        self.stage_function(target, run);
        self.called.insert(target);
    }
}
