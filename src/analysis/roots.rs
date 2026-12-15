use iced_x86::FlowControl;

use crate::analysis::code_map::{Evidence, Place};
use crate::analysis::decoder::InstructionDecoding;
use crate::analysis::flow::Flow;
use crate::loader::{Image, Program, Root, RootKind};

const CHECKED_INSTRUCTIONS: usize = 16;
const POINTER_ROUNDS: usize = 32;
const MOST_STARTUP: usize = 16;

pub(super) fn walk_named_roots(flow: &mut Flow<'_>, program: &Program) -> Vec<u64> {
    let mut roots: Vec<Root> = program.roots.clone();
    roots.sort_by_key(|root| root.kind != RootKind::Entry);
    roots.dedup_by_key(|root| root.address);

    let mut demoted = Vec::new();
    let mut walkable: Vec<Root> = Vec::new();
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
    let startup = startup_order(program);
    walkable.sort_by_key(|root| walk_rank(&startup, root));
    for root in walkable {
        flow.set_startup(walk_rank(&startup, &root) < startup.len());
        if root.kind.starts_function() {
            flow.walk_function(root.address, Evidence::Flow);
        } else {
            flow.walk_label(root.address, Evidence::Flow);
        }
    }
    flow.set_startup(false);
    demoted
}

pub(super) fn startup_order(program: &Program) -> Vec<u64> {
    let mut order: Vec<u64> = Vec::new();
    for &routine in &program.startup {
        if Some(routine) != program.entry && !order.contains(&routine) && order.len() < MOST_STARTUP
        {
            order.push(routine);
        }
    }
    order
}

fn walk_rank(startup: &[u64], root: &Root) -> usize {
    let entry = usize::from(root.kind != RootKind::Entry);
    startup
        .iter()
        .position(|&routine| routine == root.address)
        .unwrap_or(startup.len() + entry)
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
    let width = image.pointer_width.pointer_bytes();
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

fn may_hold_code(flow: &Flow<'_>, image: &Image, address: u64) -> bool {
    if image.is_code(address) {
        return true;
    }
    let region = image.region_at(address);
    image.is_executable(address)
        && region.is_some_and(|region| flow.map().has_code_between(image, region.start, region.end))
}

fn inline_text_len(image: &Image, address: u64) -> Option<u64> {
    let bytes = image.bytes_from(address)?;
    let end = bytes.iter().take(512).position(|&b| b == 0)?;
    crate::loader::whole_string(&bytes[..=end])?;
    u64::try_from(end + 1).ok()
}

fn walk_candidate(flow: &mut Flow<'_>, image: &Image, candidate: u64) {
    let unclaimed = Place::at(image, candidate)
        .is_some_and(|place| flow.map().strongest_overlap(place, 1) == Evidence::None)
        && flow.map().evidence_at(image, candidate) == Evidence::None;
    if !unclaimed || !may_hold_code(flow, image, candidate) {
        return;
    }
    let data = Place::at(image, candidate).is_some_and(|place| {
        flow.map()
            .marks(place)
            .has(crate::analysis::code_map::Flag::TableData)
    });
    if data && let Some(len) = inline_text_len(image, candidate) {
        flow.mark_inline_text(candidate, len);
        return;
    }
    if !decodes_as_code(flow.decoding(), candidate) {
        return;
    }
    flow.walk_function(candidate, Evidence::Pointer);
}
