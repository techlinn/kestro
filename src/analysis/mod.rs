mod code_map;
mod decoder;
mod flow;
mod functions;
mod junk;
mod listing;
mod names;
mod roots;
mod summary;
mod sweep;

use crate::analysis::flow::Flow;
use crate::analysis::names::Names;
use crate::loader::Program;

pub(crate) use code_map::Evidence;
pub(crate) use decoder::CpuVendor;
pub(crate) use flow::Note;
pub(crate) use functions::{Function, Kind};
pub(crate) use listing::{Line, LineKind, Part, Selection};
pub(crate) use names::{Label, NameSource};
pub(crate) use summary::CodeSummary;

pub(super) struct Disassembly<'p> {
    program: &'p Program,
    vendor: CpuVendor,
    flow: Flow<'p>,
    names: Names<'p>,
}

pub(super) fn analyze(program: &Program, vendor: CpuVendor) -> Disassembly<'_> {
    let mut flow = Flow::new(program, vendor);

    let demoted = roots::walk_named_roots(&mut flow, program);
    roots::walk_pointer_roots(&mut flow, program, demoted);
    if !program.il_only {
        sweep::sweep_unreached_code(&mut flow, &program.image);
    }

    let names = Names::collect(program, &mut flow);
    Disassembly {
        program,
        vendor,
        flow,
        names,
    }
}

impl<'p> Disassembly<'p> {
    pub(super) fn program(&self) -> &'p Program {
        self.program
    }

    pub(super) fn label(&self, address: u64) -> Option<Label<'p>> {
        self.names.label(address)
    }

    pub(super) fn import(&self, slot: u64) -> Option<&'p str> {
        self.names.import(slot)
    }
}
