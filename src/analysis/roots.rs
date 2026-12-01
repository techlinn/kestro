use iced_x86::FlowControl;

use crate::analysis::code_map::Evidence;
use crate::analysis::decoder::InstructionDecoding;
use crate::analysis::flow::Flow;
use crate::loader::{Image, Program, Root, RootKind};

const CHECKED_INSTRUCTIONS: usize = 16;
const POINTER_ROUNDS: usize = 32;

pub(super) fn walk_named_roots(flow: &mut Flow<'_>, program: &Program) -> Vec<u64> {
    let mut roots: Vec<Root> = program.roots.clone();
    roots.sort_by_key(|root| (root.kind != RootKind::Entry, root.address, root.kind));
    roots.dedup_by_key(|root| root.address);

    let mut demoted = Vec::new();
    let mut walkable = Vec::new();
    for root in roots {
        let trusted = root.kind == RootKind::Entry;
        if !trusted && !program.image.is_executable(root.address) {
            demoted.push(root.address);
            continue;
        }
        if trusted || decodes_as_code(flow.decoding(), root.address) {
            walkable.push(root);
        }
    }

    for root in walkable.iter().filter(|root| root.kind.starts_function()) {
        flow.expect_function(root.address);
    }
    for root in walkable {
        if root.kind.starts_function() {
            flow.walk_function(root.address, Evidence::Flow);
        } else {
            flow.walk_label(root.address, Evidence::Flow);
        }
    }
    demoted
}

pub(super) fn decodes_as_code(decoding: &mut InstructionDecoding<'_>, start: u64) -> bool {
    let image = decoding.image();
    if image.is_zero_fill(start) {
        return false;
    }

    let mut address = start;
    for _ in 0..CHECKED_INSTRUCTIONS {
        let Some(instruction) = decoding.decode(image.bitness, address) else {
            return false;
        };
        if instruction.is_privileged() {
            return false;
        }
        if instruction.flow_control() != FlowControl::Next {
            return true;
        }
        address = instruction.next_ip();
    }
    true
}

pub(super) fn walk_pointer_roots(flow: &mut Flow<'_>, program: &Program, demoted: Vec<u64>) {
    let image = &program.image;
    let mut candidates = demoted;
    candidates.extend(
        program
            .pointer_slots
            .iter()
            .filter_map(|&slot| image.load_pointer(slot)),
    );
    candidates.extend(image.relocated().iter().map(|entry| entry.1));
    let spans = if program.relocatable {
        0
    } else {
        image.spans().len()
    };
    for span in 0..spans {
        scan_span(flow, image, span, &mut candidates);
    }

    for _ in 0..POINTER_ROUNDS {
        candidates.append(&mut flow.take_code_pointers());
        if candidates.is_empty() {
            return;
        }
        candidates.sort_unstable();
        candidates.dedup();

        for &candidate in &candidates {
            walk_candidate(flow, image, candidate);
        }
        candidates.clear();
    }
}

fn scan_span(flow: &Flow<'_>, image: &Image, span: usize, candidates: &mut Vec<u64>) {
    let width = image.bitness.pointer_bytes();
    let bytes = image.span_bytes(span);
    let start = image.spans()[span].start;
    let lowest = image.spans().first().map_or(0, |first| first.start);
    let highest = image.mapped_end();

    for (index, cell) in bytes.chunks_exact(width).enumerate() {
        let mut wide = [0u8; 8];
        wide[..width].copy_from_slice(cell);
        let value = u64::from_le_bytes(wide);
        if value < lowest || value >= highest {
            continue;
        }

        let holder = start + (index * width) as u64;
        if flow.map().evidence_at(image, holder) == Evidence::None && image.is_executable(value) {
            candidates.push(value);
        }
    }
}

fn walk_candidate(flow: &mut Flow<'_>, image: &Image, candidate: u64) {
    let unclaimed = flow.map().evidence_at(image, candidate) == Evidence::None;
    if !unclaimed || !image.is_executable(candidate) || !decodes_as_code(flow.decoding(), candidate)
    {
        return;
    }
    flow.walk_function(candidate, Evidence::Pointer);
}
