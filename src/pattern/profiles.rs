use iced_x86::{Instruction, Mnemonic};

use crate::pattern::classes::ByteClass;

const FULL: u8 = 0xff;
const MODE_BITS: u8 = 0xc0;
const HOT_PATCH: [[u8; 2]; 2] = [[0x8b, 0xff], [0x89, 0xff]];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Profile {
    Strict,
    Normal,
    Loose,
}

impl Profile {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Profile::Strict => "strict",
            Profile::Normal => "normal",
            Profile::Loose => "loose",
        }
    }
}

pub(crate) fn parse_profile(text: &str) -> Result<Profile, String> {
    match text {
        "strict" => Ok(Profile::Strict),
        "normal" => Ok(Profile::Normal),
        "loose" => Ok(Profile::Loose),
        other => Err(format!(
            "--profile takes strict, normal or loose, not {other:?}"
        )),
    }
}

pub(crate) fn left_out(instruction: &Instruction, bytes: &[u8]) -> Option<&'static str> {
    match instruction.mnemonic() {
        Mnemonic::Endbr64 | Mnemonic::Endbr32 => return Some("CET marker"),
        Mnemonic::Nop | Mnemonic::Int3 => return Some("padding"),
        _ => {}
    }
    HOT_PATCH
        .iter()
        .any(|patch| bytes == patch)
        .then_some("hot-patch move")
}

pub(crate) fn masked(bytes: &[u8], classes: &[ByteClass], profile: Profile) -> Vec<(u8, u8)> {
    bytes
        .iter()
        .zip(classes)
        .map(|(&byte, &class)| {
            let mask = class_mask(class, profile);
            (byte & mask, mask)
        })
        .collect()
}

fn class_mask(class: ByteClass, profile: Profile) -> u8 {
    match class {
        ByteClass::Branch
        | ByteClass::RipRelative
        | ByteClass::Relocated
        | ByteClass::Address
        | ByteClass::ImportSlot => 0,
        ByteClass::Stack | ByteClass::FrameSize | ByteClass::StructWide => {
            if profile == Profile::Strict { FULL } else { 0 }
        }
        ByteClass::Register => {
            if profile == Profile::Loose {
                MODE_BITS
            } else {
                FULL
            }
        }
        ByteClass::Opcode | ByteClass::StructSmall | ByteClass::Immediate => FULL,
    }
}
