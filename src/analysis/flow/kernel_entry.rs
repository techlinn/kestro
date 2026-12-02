use iced_x86::{Instruction, Mnemonic, Register};

use crate::loader::FileFormat;

const VOLATILE: [Register; 7] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];
const LINUX_SYSCALL: [Register; 3] = [Register::RAX, Register::RCX, Register::R11];
// some Linux releases zero r8-r11 when 64-bit code enters through int 0x80
const LINUX_INT_80: [Register; 5] = [
    Register::RAX,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];

pub(super) fn kernel_writes(format: FileFormat, instruction: &Instruction) -> &'static [Register] {
    if format != FileFormat::Elf {
        return &VOLATILE;
    }
    match instruction.mnemonic() {
        Mnemonic::Syscall => &LINUX_SYSCALL,
        Mnemonic::Int if instruction.immediate8() == 0x80 => &LINUX_INT_80,
        _ => &VOLATILE,
    }
}
