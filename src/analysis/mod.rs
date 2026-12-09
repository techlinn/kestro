mod code_map;
mod decoder;
mod emulator;
mod flow;
mod functions;
mod gap_start;
mod hashing;
mod junk;
mod listing;
mod names;
mod pairs;
mod patched_code;
mod protection;
mod resolvers;
mod roots;
mod summary;
mod sweep;
mod xrefs;

use crate::analysis::emulator::Emulation;
use crate::analysis::flow::Flow;
use crate::analysis::names::Names;
use crate::loader::{Origin, Program};

pub(crate) use code_map::Evidence;
pub(crate) use decoder::CpuVendor;
pub(crate) use emulator::{
    EmulatedRun, Halt, Layer, api_names, decoded_string, handler_resume, hash_of, return_site,
};
pub(crate) use flow::{Note, SystemTable, linux_system_call};
pub(crate) use functions::{Function, Kind};
pub(crate) use hashing::FastMap;
pub(crate) use listing::{Line, LineKind, Part, Selection};
pub(crate) use names::{Label, NameSource};
pub(crate) use summary::CodeSummary;
pub(crate) use xrefs::{Reach, ReferenceIndex, StringUse};

pub(super) struct Disassembly<'p> {
    program: &'p Program,
    vendor: CpuVendor,
    flow: Flow<'p>,
    names: Names<'p>,
    layers: Vec<Layer>,
    runs: Vec<EmulatedRun>,
}

pub(super) fn analyze(program: &Program, vendor: CpuVendor) -> Disassembly<'_> {
    let mut flow = walk_program(program, vendor);
    flow.release_walk_state();
    flow.assign_owners();
    flow.release_ownership_state();

    let names = Names::collect(program, &mut flow);
    let calls = emulator::ModelledCalls::new(program);
    let emulation = if program.il_only || program.origin == Origin::Unpacked {
        Emulation::default()
    } else {
        emulated_layers(program, &flow, &calls)
    };
    Disassembly {
        program,
        vendor,
        flow,
        names,
        layers: emulation.layers,
        runs: emulation.runs,
    }
}

fn layer_program(layer: &Layer) -> Option<Program> {
    crate::loader::load_code(
        layer.bytes.clone(),
        layer.mode,
        layer.start,
        (&layer.entries, &layer.executed),
        &layer.cells,
    )
    .ok()
}

fn emulated_layers(
    program: &Program,
    flow: &Flow<'_>,
    calls: &emulator::ModelledCalls<'_>,
) -> Emulation {
    let mut chain = roots::startup_order(program);
    chain.extend(program.entry);
    let mut emulation = emulator::emulate(&program.image, &chain, calls);
    let writers = flow
        .code_writers()
        .iter()
        .filter(|entry| !chain.contains(entry));
    for &start in writers {
        let more = emulator::emulate(&program.image, &[start], calls);
        emulation.layers.extend(more.layers);
        emulation.runs.extend(more.runs);
    }
    emulation.layers.sort_by_key(|layer| layer.start);
    emulation.layers.dedup_by_key(|layer| layer.start);
    emulation
}

fn walk_program(program: &Program, vendor: CpuVendor) -> Flow<'_> {
    let mut flow = Flow::new(program, vendor);
    let demoted = roots::walk_named_roots(&mut flow, program);
    roots::walk_pointer_roots(&mut flow, program, demoted);
    flow.resolve_hoisted_tables();
    flow.decode_strings();
    flow.name_hashes();
    if !program.il_only {
        sweep::sweep_unreached_code(&mut flow, &program.image);
    }
    flow.settle_references();
    flow
}

impl<'p> Disassembly<'p> {
    pub(super) fn program(&self) -> &'p Program {
        self.program
    }

    pub(super) fn layers(&self) -> &[Layer] {
        &self.layers
    }

    pub(crate) fn each_layer<E>(
        &self,
        mut visit: impl FnMut(usize, &Layer, Option<&Disassembly<'_>>) -> Result<(), E>,
    ) -> Result<(), E> {
        for (number, layer) in self.layers.iter().enumerate() {
            match layer_program(layer) {
                Some(program) => visit(number, layer, Some(&analyze(&program, self.vendor)))?,
                None => visit(number, layer, None)?,
            }
        }
        Ok(())
    }

    pub(crate) fn emulated_runs(&self) -> &[EmulatedRun] {
        &self.runs
    }

    pub(super) fn label(&self, address: u64) -> Option<Label<'p>> {
        self.names.label(address)
    }

    pub(super) fn import(&self, slot: u64) -> Option<&'p str> {
        self.names.import(slot)
    }

    pub(super) fn label_before(&self, address: u64) -> Option<(u64, &'p str)> {
        self.names.label_before(address)
    }

    pub(super) fn label_from(&self, address: u64) -> Option<(u64, &'p str)> {
        self.names.label_from(address)
    }
}
