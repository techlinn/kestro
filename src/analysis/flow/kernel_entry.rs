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

const WINDOWS_SYSEXIT_RETURN: (Register, u64) = (Register::EDX, 0);
// 12: the vDSO landing pad pops ebp, edx and ecx before its ret
const LINUX_SYSEXIT_RETURN: (Register, u64) = (Register::EBP, 12);

pub(super) fn sysexit_return_slots(format: FileFormat) -> &'static [(Register, u64)] {
    match format {
        FileFormat::Pe => &[WINDOWS_SYSEXIT_RETURN],
        FileFormat::Elf => &[LINUX_SYSEXIT_RETURN],
        FileFormat::MachO => &[],
        FileFormat::Raw => &[WINDOWS_SYSEXIT_RETURN, LINUX_SYSEXIT_RETURN],
    }
}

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
