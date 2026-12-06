use std::fmt::Write as _;

use iced_x86::{
    Code, ConstantOffsets, Decoder, DecoderOptions, EncodingKind, Formatter, Instruction,
    IntelFormatter, Mnemonic, OpKind, Register,
};

use crate::analysis::{Disassembly, LineKind, Selection};
use crate::loader::Program;
use crate::pattern::profiles::{Profile, left_out, masked};
use crate::pattern::{Pattern, native};

const LONGEST_INSTRUCTION: usize = 15;
const STACK: [Register; 4] = [Register::RSP, Register::ESP, Register::RBP, Register::EBP];
const LEGACY_PREFIXES: [u8; 11] = [
    0xf0, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65, 0x66, 0x67,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ByteClass {
    Opcode,
    Register,
    Branch,
    RipRelative,
    Relocated,
    Address,
    ImportSlot,
    StructSmall,
    StructWide,
    Stack,
    FrameSize,
    Immediate,
}

impl ByteClass {
    pub(crate) fn letter(self) -> char {
        match self {
            ByteClass::Opcode => 'o',
            ByteClass::Register => 'm',
            ByteClass::Branch => 'b',
            ByteClass::RipRelative => 'r',
            ByteClass::Relocated => 'R',
            ByteClass::Address => 'a',
            ByteClass::ImportSlot => 'i',
            ByteClass::StructSmall => 's',
            ByteClass::StructWide => 'S',
            ByteClass::Stack => 'k',
            ByteClass::FrameSize => 'f',
            ByteClass::Immediate => 'n',
        }
    }
}

pub(crate) fn decode(program: &Program, address: u64) -> Option<Instruction> {
    let image = &program.image;
    let bytes = image.bytes_from(address)?;
    let window = &bytes[..bytes.len().min(LONGEST_INSTRUCTION)];
    let mut decoder =
        Decoder::try_with_ip(image.bitness.bits(), window, address, DecoderOptions::NONE).ok()?;
    let instruction = decoder.decode();
    (!instruction.is_invalid()).then_some(instruction)
}

pub(crate) fn classify(program: &Program, instruction: &Instruction) -> Vec<ByteClass> {
    let image = &program.image;
    let start = instruction.ip();
    let bytes = image.bytes_at(start, instruction.len()).unwrap_or_default();
    let window = &bytes[..bytes.len().min(LONGEST_INSTRUCTION)];
    let mut decoder = Decoder::with_ip(image.bitness.bits(), window, start, DecoderOptions::NONE);
    let again = decoder.decode();
    let offsets = decoder.get_constant_offsets(&again);
    let mut classes = vec![ByteClass::Opcode; instruction.len()];
    let opcode_end = opcode_end(bytes, instruction, image.bitness.bits() == 64);
    let first_constant = constant_start(offsets).unwrap_or(instruction.len());
    for class in classes.iter_mut().take(first_constant).skip(opcode_end) {
        *class = ByteClass::Register;
    }
    if offsets.has_displacement() {
        let class = displacement_class(program, instruction, offsets.displacement_size());
        mark(
            &mut classes,
            offsets.displacement_offset(),
            offsets.displacement_size(),
            class,
        );
    }
    if offsets.has_immediate() {
        let class = immediate_class(program, instruction);
        mark(
            &mut classes,
            offsets.immediate_offset(),
            offsets.immediate_size(),
            class,
        );
    }
    if offsets.has_immediate2() {
        mark(
            &mut classes,
            offsets.immediate_offset2(),
            offsets.immediate_size2(),
            ByteClass::Immediate,
        );
    }
    mark_relocated(program, start, &mut classes);
    classes
}

fn constant_start(offsets: ConstantOffsets) -> Option<usize> {
    let displacement = offsets
        .has_displacement()
        .then(|| offsets.displacement_offset());
    let immediate = offsets.has_immediate().then(|| offsets.immediate_offset());
    displacement.into_iter().chain(immediate).min()
}

fn opcode_end(bytes: &[u8], instruction: &Instruction, wide: bool) -> usize {
    let mut at = bytes
        .iter()
        .take_while(|byte| LEGACY_PREFIXES.contains(byte))
        .count();
    if wide && bytes.get(at).is_some_and(|&byte| byte & 0xf0 == 0x40) {
        at += 1;
    }
    let opcode = match instruction.encoding() {
        EncodingKind::VEX if bytes.get(at) == Some(&0xc5) => 3,
        EncodingKind::VEX | EncodingKind::XOP => 4,
        EncodingKind::EVEX => 5,
        _ => legacy_opcode_len(bytes.get(at..).unwrap_or_default()),
    };
    (at + opcode).min(instruction.len())
}

fn legacy_opcode_len(bytes: &[u8]) -> usize {
    match bytes {
        [0x0f, 0x38 | 0x3a, ..] => 3,
        [0x0f, ..] => 2,
        _ => 1,
    }
}

fn mark(classes: &mut [ByteClass], offset: usize, size: usize, class: ByteClass) {
    for slot in classes.iter_mut().skip(offset).take(size) {
        *slot = class;
    }
}

fn mark_relocated(program: &Program, start: u64, classes: &mut [ByteClass]) {
    let width = program.image.pointer_width.pointer_bytes();
    let slots = &program.pointer_slots;
    let first = slots.partition_point(|&slot| slot < start);
    let end = start + classes.len() as u64;
    for &slot in slots[first..].iter().take_while(|&&slot| slot < end) {
        let offset = usize::try_from(slot - start).unwrap_or(usize::MAX);
        mark(classes, offset, width, ByteClass::Relocated);
    }
}

fn is_import_slot(program: &Program, address: u64) -> bool {
    program
        .imports
        .binary_search_by_key(&address, |import| import.slot)
        .is_ok()
}

fn displacement_class(program: &Program, instruction: &Instruction, size: usize) -> ByteClass {
    let base = instruction.memory_base();
    if instruction.is_ip_rel_memory_operand() {
        let target = instruction.ip_rel_memory_address();
        return if is_import_slot(program, target) {
            ByteClass::ImportSlot
        } else {
            ByteClass::RipRelative
        };
    }
    if base == Register::None && instruction.memory_index() == Register::None {
        let target = instruction.memory_displacement64();
        return if is_import_slot(program, target) {
            ByteClass::ImportSlot
        } else {
            ByteClass::Address
        };
    }
    if STACK.contains(&base) {
        return ByteClass::Stack;
    }
    if size == 1 {
        ByteClass::StructSmall
    } else {
        ByteClass::StructWide
    }
}

fn immediate_class(program: &Program, instruction: &Instruction) -> ByteClass {
    let branch = (0..instruction.op_count()).any(|index| {
        matches!(
            instruction.op_kind(index),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
    });
    if branch {
        return ByteClass::Branch;
    }
    let stack_size = matches!(
        instruction.code(),
        Code::Enterw_imm16_imm8 | Code::Enterd_imm16_imm8 | Code::Enterq_imm16_imm8
    ) || (matches!(instruction.op0_register(), Register::RSP | Register::ESP)
        && matches!(instruction.mnemonic(), Mnemonic::Sub | Mnemonic::Add));
    if stack_size {
        return ByteClass::FrameSize;
    }
    let value = (0..instruction.op_count()).find_map(|index| immediate_value(instruction, index));
    let wide = instruction.op_count() > 0 && value.is_some_and(|value| value > 0xffff);
    if wide && value.is_some_and(|value| program.image.is_mapped(value)) {
        ByteClass::Address
    } else {
        ByteClass::Immediate
    }
}

fn immediate_value(instruction: &Instruction, index: u32) -> Option<u64> {
    match instruction.op_kind(index) {
        OpKind::Immediate32
        | OpKind::Immediate32to64
        | OpKind::Immediate64
        | OpKind::Immediate8to32 => Some(instruction.immediate(index)),
        _ => None,
    }
}

pub(crate) fn selected_instructions(
    disassembly: &Disassembly<'_>,
    selection: Selection,
) -> Vec<u64> {
    let mut starts = Vec::new();
    for part in disassembly.parts(selection) {
        disassembly.each_line_in(part, selection, &mut |line| {
            if line.kind == LineKind::Code {
                starts.push(line.address);
            }
        });
    }
    starts
}

pub(crate) fn classes_text(
    disassembly: &Disassembly<'_>,
    selection: Selection,
    profile: Profile,
) -> String {
    let program = disassembly.program();
    let mut formatter = IntelFormatter::new();
    let mut text = String::new();
    for address in selected_instructions(disassembly, selection) {
        let Some(instruction) = decode(program, address) else {
            continue;
        };
        let classes = classify(program, &instruction);
        let bytes = program
            .image
            .bytes_at(address, instruction.len())
            .unwrap_or_default();
        let hex: Vec<String> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let letters: String = classes.iter().map(|class| class.letter()).collect();
        let mut shown = String::new();
        formatter.format(&instruction, &mut shown);
        let kept = left_out(&instruction, bytes).map_or_else(
            || {
                native(&Pattern {
                    bytes: masked(bytes, &classes, profile),
                })
            },
            |reason| format!("({reason}, left out)"),
        );
        let _ = writeln!(
            text,
            "{address:#x}  {:<44}  {letters:<15}  {kept:<44}  {shown}",
            hex.join(" ")
        );
    }
    let _ = writeln!(text, "masks for the {} profile", profile.name());
    text.push_str("o opcode  m register field  b branch  r rip-relative  R relocated  a address  i import slot\ns struct 8  S struct 32  k stack  f frame size  n immediate\n");
    text
}
