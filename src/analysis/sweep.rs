use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::code_map::{Evidence, Flag, Place};
use crate::analysis::decoder::InstructionDecoding;
use crate::analysis::flow::Flow;
use crate::analysis::gap_start::{FUNCTION_SCORE, start_score};
use crate::analysis::junk::JunkSearch;
use crate::analysis::roots::decodes_as_code;
use crate::loader::{Image, Region};

const FUNCTION_ALIGNMENT: u64 = 16;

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
            None => sweep_from(flow, decoding, address),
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

fn sweep_from(flow: &mut Flow<'_>, decoding: &mut InstructionDecoding<'_>, address: u64) -> u64 {
    let image = decoding.image();
    if let Some(len) = padding_len(decoding, address) {
        return address + len;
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
    if decodes_as_code(decoding, address) {
        if start_score(flow, decoding, address) >= FUNCTION_SCORE {
            flow.walk_function(address, Evidence::Sweep);
        } else {
            flow.walk_label(address, Evidence::Sweep);
        }
    }

    match Place::at(image, address) {
        Some(place) if flow.map().start_evidence(place) != Evidence::None => {
            address + flow.map().instruction_len(place).max(1) as u64
        }
        _ => next_start(image, address),
    }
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
    matches!(
        instruction.mnemonic(),
        Mnemonic::Nop | Mnemonic::Int3 | Mnemonic::Hlt
    ) || keeps_register(instruction)
}

fn keeps_register(instruction: &Instruction) -> bool {
    if instruction.op0_kind() != OpKind::Register {
        return false;
    }
    let register = instruction.op0_register();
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
