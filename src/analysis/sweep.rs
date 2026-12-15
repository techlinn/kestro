use iced_x86::{CodeSize, Instruction, Mnemonic, OpKind, Register};

use crate::analysis::code_map::{Evidence, Flag, Place};
use crate::analysis::decoder::InstructionDecoding;
use crate::analysis::flow::Flow;
use crate::analysis::gap_start::{FUNCTION_SCORE, start_score};
use crate::analysis::junk::JunkSearch;
use crate::analysis::roots::decodes_as_code;
use crate::loader::{Image, Region};

const FUNCTION_ALIGNMENT: u64 = 16;
const FILL_ALIGNMENT: u64 = 4;

pub(super) fn sweep_unreached_code(flow: &mut Flow<'_>, image: &Image) {
    let mut decoding = InstructionDecoding::new(image, flow.decoding().vendor());
    for region in image.regions() {
        if region.code || flow.map().has_code_between(image, region.start, region.end) {
            sweep_region(flow, &mut decoding, region);
        }
    }
}

fn sweep_region(flow: &mut Flow<'_>, decoding: &mut InstructionDecoding<'_>, region: &Region) {
    let image = decoding.image();
    let mut address = region.start;

    while address < region.end {
        let Some(place) = Place::at(image, address) else {
            return;
        };
        address = match claimed_len(flow, place) {
            Some(len) => address + len,
            None => sweep_from(flow, decoding, address, region.end),
        };
    }
}

fn claimed_len(flow: &Flow<'_>, place: Place) -> Option<u64> {
    if flow.map().start_evidence(place) != Evidence::None {
        return Some(flow.map().instruction_len(place).max(1) as u64);
    }
    let occupied = flow.map().strongest_overlap(place, 1) != Evidence::None
        || flow.map().marks(place).has(Flag::TableData);
    occupied.then_some(1)
}

fn sweep_from(
    flow: &mut Flow<'_>,
    decoding: &mut InstructionDecoding<'_>,
    address: u64,
    region_end: u64,
) -> u64 {
    let image = decoding.image();
    let fill = fill_end(flow, decoding, address, region_end);
    if let Some(Fill::Padding(end)) = fill {
        return end;
    }
    let skipped = JunkSearch {
        flow,
        image,
        decoding,
    }
    .skipped_until(address);
    if let Some(end) = skipped {
        return end;
    }
    if let Some((place, len)) = trap_after_exit(flow, decoding, address) {
        flow.claim_trap(place, len);
        return address + len as u64;
    }
    if fill == Some(Fill::LoneZero) {
        let after = address + 1;
        return try_code(flow, decoding, after)
            .map(|len| after + len)
            .or_else(|| {
                follows_exit(flow, image, address)
                    .then(|| try_code(flow, decoding, address).map(|len| address + len))
                    .flatten()
            })
            .unwrap_or_else(|| next_start(image, after));
    }
    try_code(flow, decoding, address)
        .map_or_else(|| next_start(image, address), |len| address + len)
}

fn try_code(
    flow: &mut Flow<'_>,
    decoding: &mut InstructionDecoding<'_>,
    address: u64,
) -> Option<u64> {
    if !decodes_as_code(decoding, address) {
        return None;
    }
    if start_score(flow, decoding, address) >= FUNCTION_SCORE {
        flow.walk_function(address, Evidence::Sweep);
    } else {
        flow.walk_label(address, Evidence::Sweep);
    }
    let place = Place::at(decoding.image(), address)?;
    (flow.map().start_evidence(place) != Evidence::None)
        .then(|| flow.map().instruction_len(place).max(1) as u64)
}

fn is_claimed(flow: &Flow<'_>, image: &Image, address: u64) -> bool {
    Place::at(image, address).is_some_and(|place| claimed_len(flow, place).is_some())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fill {
    Padding(u64),
    LoneZero,
}

fn fill_end(
    flow: &Flow<'_>,
    decoding: &mut InstructionDecoding<'_>,
    address: u64,
    region_end: u64,
) -> Option<Fill> {
    let image = decoding.image();
    if image.bytes_at(address, 1) != Some(&[0]) {
        return padding_len(decoding, address).map(|len| Fill::Padding(address + len));
    }
    let mut end = address;
    while end < region_end && image.bytes_at(end, 1) == Some(&[0]) && !is_claimed(flow, image, end)
    {
        end += 1;
    }
    let bounded =
        end >= region_end || is_claimed(flow, image, end) || end.is_multiple_of(FILL_ALIGNMENT);
    match end - address {
        _ if bounded => Some(Fill::Padding(end)),
        1 => Some(Fill::LoneZero),
        len => Some(Fill::Padding(address + len - 1)),
    }
}

fn follows_exit(flow: &Flow<'_>, image: &Image, address: u64) -> bool {
    let before =
        Place::at(image, address).and_then(|place| flow.map().instruction_ending_at(place));
    before.is_some_and(|before| {
        flow.map().start_evidence(before) != Evidence::None
            && !flow.map().marks(before).has(Flag::FallsThrough)
    })
}

fn trap_after_exit(
    flow: &Flow<'_>,
    decoding: &mut InstructionDecoding<'_>,
    address: u64,
) -> Option<(Place, usize)> {
    let image = decoding.image();
    let instruction = decoding.decode(image.bitness, address)?;
    let halts = instruction.mnemonic() == Mnemonic::Hlt;
    (halts && follows_exit(flow, image, address))
        .then(|| Place::at(image, address).map(|place| (place, instruction.len())))
        .flatten()
}

fn next_start(image: &Image, address: u64) -> u64 {
    let boundary = (address + 1).next_multiple_of(FUNCTION_ALIGNMENT);
    let after_padding = |at: &u64| {
        let before = image.bytes_at(at - 1, 1).map(|byte| byte[0]);
        let here = image.bytes_at(*at, 1).map(|byte| byte[0]);
        matches!(before, Some(0xCC | 0x90)) && !matches!(here, Some(0xCC | 0x90 | 0))
    };
    (address + 2..boundary)
        .find(after_padding)
        .unwrap_or(boundary)
}

pub(super) fn padding_len(decoding: &mut InstructionDecoding<'_>, address: u64) -> Option<u64> {
    let image = decoding.image();
    if image.bytes_at(address, 1) == Some(&[0]) {
        return Some(1);
    }
    let instruction = decoding.decode(image.bitness, address)?;
    is_filler(&instruction).then_some(instruction.len() as u64)
}

pub(super) fn is_filler(instruction: &Instruction) -> bool {
    matches!(instruction.mnemonic(), Mnemonic::Nop | Mnemonic::Int3) || keeps_register(instruction)
}

fn keeps_register(instruction: &Instruction) -> bool {
    if instruction.op0_kind() != OpKind::Register {
        return false;
    }
    let register = instruction.op0_register();
    let widens = instruction.code_size() == CodeSize::Code64 && register.size() == 4;
    if widens || is_hot_patch(instruction) {
        return false;
    }
    match instruction.mnemonic() {
        Mnemonic::Mov | Mnemonic::Xchg => {
            instruction.op1_kind() == OpKind::Register && instruction.op1_register() == register
        }
        Mnemonic::Lea => {
            let unchanged =
                instruction.memory_base() == register && instruction.memory_displacement64() == 0;
            unchanged && instruction.memory_index() == Register::None
        }
        _ => false,
    }
}

pub(super) fn is_hot_patch(instruction: &Instruction) -> bool {
    instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_register() == Register::EDI
        && instruction.op1_register() == Register::EDI
}
