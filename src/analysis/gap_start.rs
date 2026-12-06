use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::code_map::{Evidence, Place};
use crate::analysis::decoder::InstructionDecoding;
use crate::analysis::flow::Flow;
use crate::analysis::sweep::padding_len;

pub(super) const FUNCTION_SCORE: u32 = 4;
const ALIGNMENT: u64 = 16;
const MOST_BACK: u64 = 48;

pub(super) fn start_score(
    flow: &Flow<'_>,
    decoding: &mut InstructionDecoding<'_>,
    address: u64,
) -> u32 {
    let aligned = u32::from(address.is_multiple_of(ALIGNMENT));
    let boundary = if follows_boundary(flow, decoding, address) {
        2
    } else {
        0
    };
    aligned + boundary + prologue_score(decoding, address)
}

fn follows_boundary(flow: &Flow<'_>, decoding: &mut InstructionDecoding<'_>, address: u64) -> bool {
    let image = decoding.image();
    for back in 1..=MOST_BACK {
        let start = address.wrapping_sub(back);
        let claimed = Place::at(image, start)
            .is_some_and(|place| flow.map().start_evidence(place) != Evidence::None);
        if !claimed {
            continue;
        }
        let Some(instruction) = decoding.decode(image.bitness, start) else {
            return false;
        };
        let ends = matches!(instruction.mnemonic(), Mnemonic::Ret | Mnemonic::Jmp)
            && !instruction.is_jmp_far()
            && !instruction.is_jmp_far_indirect();
        return ends && padding_only(decoding, instruction.next_ip(), address);
    }
    false
}

fn padding_only(decoding: &mut InstructionDecoding<'_>, from: u64, to: u64) -> bool {
    let mut at = from;
    while at < to {
        let Some(len) = padding_len(decoding, at) else {
            return false;
        };
        at += len;
    }
    at == to
}

fn prologue_score(decoding: &mut InstructionDecoding<'_>, address: u64) -> u32 {
    let bitness = decoding.image().bitness;
    let Some(first) = decoding.decode(bitness, address) else {
        return 0;
    };
    let (score, next) = match first.mnemonic() {
        Mnemonic::Endbr64 | Mnemonic::Endbr32 => (3, Some(first.next_ip())),
        _ if is_hot_patch(&first) => (3, None),
        _ => (0, Some(address)),
    };
    let Some(next) = next else {
        return score;
    };
    let Some(instruction) = decoding.decode(bitness, next) else {
        return score;
    };
    let frame = is_frame_push(&instruction)
        && decoding
            .decode(bitness, instruction.next_ip())
            .is_some_and(|after| is_frame_move(&after));
    let setup = if frame {
        3
    } else {
        u32::from(is_setup(&instruction))
    };
    score + setup
}

fn is_hot_patch(instruction: &Instruction) -> bool {
    instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_register() == Register::EDI
        && instruction.op1_register() == Register::EDI
}

fn is_frame_push(instruction: &Instruction) -> bool {
    instruction.mnemonic() == Mnemonic::Push
        && matches!(instruction.op0_register(), Register::RBP | Register::EBP)
}

fn is_frame_move(instruction: &Instruction) -> bool {
    instruction.mnemonic() == Mnemonic::Mov
        && matches!(instruction.op0_register(), Register::RBP | Register::EBP)
        && matches!(instruction.op1_register(), Register::RSP | Register::ESP)
}

fn is_setup(instruction: &Instruction) -> bool {
    let saved = matches!(
        instruction.op0_register().full_register(),
        Register::RBX
            | Register::RBP
            | Register::RSI
            | Register::RDI
            | Register::R12
            | Register::R13
            | Register::R14
            | Register::R15
    );
    let stack = matches!(instruction.op0_register(), Register::RSP | Register::ESP);
    let spill = instruction.op0_kind() == OpKind::Memory
        && instruction.memory_base() == Register::RSP
        && instruction.op1_kind() == OpKind::Register;
    match instruction.mnemonic() {
        Mnemonic::Push => saved,
        Mnemonic::Sub => stack && instruction.op1_kind() != OpKind::Register,
        Mnemonic::Mov => spill,
        _ => false,
    }
}
