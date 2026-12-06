use std::collections::BTreeMap;

use iced_x86::{Instruction, Mnemonic, OpKind};

use crate::analysis::code_map::Evidence;
use crate::analysis::decoded_string;
use crate::analysis::flow::machine_state::Value;
use crate::analysis::flow::value_tracking::memory_address;
use crate::analysis::flow::{Flow, Run};
use crate::loader::FileFormat;

const SHORTEST_STRING: usize = 5;

fn stored_immediate(instruction: &Instruction) -> Option<Vec<u8>> {
    let immediate = matches!(
        instruction.op1_kind(),
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate32to64
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
    );
    if instruction.mnemonic() != Mnemonic::Mov
        || instruction.op0_kind() != OpKind::Memory
        || !immediate
    {
        return None;
    }
    let len = instruction.memory_size().size();
    Some(
        instruction
            .immediate(1)
            .to_le_bytes()
            .into_iter()
            .take(len)
            .collect(),
    )
}

fn printable(byte: u8) -> bool {
    (0x20..0x7f).contains(&byte) || matches!(byte, b'\t' | b'\n' | b'\r')
}

fn text_around(bytes: &BTreeMap<i64, (u8, u64)>, offset: i64) -> Option<(String, Vec<u64>)> {
    let mut start = offset;
    while bytes
        .get(&(start - 1))
        .is_some_and(|entry| printable(entry.0))
    {
        start -= 1;
    }
    let mut text = String::new();
    let mut writers = Vec::new();
    let mut at = start;
    while let Some(&(byte, writer)) = bytes.get(&at) {
        writers.push(writer);
        if byte == 0 {
            break;
        }
        if !printable(byte) {
            return None;
        }
        text.push(char::from(byte));
        at += 1;
    }
    let wordy = text
        .chars()
        .any(|character| character.is_ascii_alphanumeric());
    (text.len() >= SHORTEST_STRING && wordy).then_some((text, writers))
}

impl Flow<'_> {
    pub(super) fn collect_stack_string(&mut self, instruction: &Instruction, run: &Run) {
        if run.evidence != Evidence::Flow {
            return;
        }
        let Some(bytes) = stored_immediate(instruction) else {
            return;
        };
        let Value::StackAddress(offset) = memory_address(&run.state, instruction) else {
            return;
        };
        for (at, byte) in (offset..).zip(bytes) {
            self.stack_bytes.insert(at, (byte, run.current));
        }
        let Some((text, writers)) = text_around(&self.stack_bytes, offset) else {
            return;
        };
        for writer in writers {
            self.stack_strings.remove(&writer);
        }
        self.stack_strings.insert(run.current, text);
    }

    pub(in crate::analysis) fn stack_string(&self, address: u64) -> Option<&str> {
        self.stack_strings.get(&address).map(String::as_str)
    }
}

const MOST_DECODER_CALLS: usize = 512;
const PRINTABLE_PROBE: usize = 4;

impl Flow<'_> {
    fn encoded_pointer(&self, value: Value) -> Option<u64> {
        let Value::Const(address) = value else {
            return None;
        };
        let bytes = self.image.bytes_at(address, PRINTABLE_PROBE)?;
        let plain = bytes.iter().all(|&byte| (0x20..0x7f).contains(&byte));
        (!plain && !self.image.is_executable(address)).then_some(address)
    }

    pub(super) fn note_decoder_call(&mut self, callee: u64, run: &Run) {
        if run.evidence != Evidence::Flow || self.decoder_calls.len() >= MOST_DECODER_CALLS {
            return;
        }
        let arguments: Vec<Value> = (0..4).map(|index| self.argument(run, index)).collect();
        if !arguments
            .iter()
            .any(|&value| self.encoded_pointer(value).is_some())
        {
            return;
        }
        let constants = arguments
            .iter()
            .map_while(|value| match value {
                Value::Const(constant) => Some(*constant),
                _ => None,
            })
            .collect();
        self.decoder_calls.push((run.current, callee, constants));
    }

    pub(in crate::analysis) fn decode_strings(&mut self) {
        let windows = self.program.format == FileFormat::Pe;
        for (call, callee, arguments) in std::mem::take(&mut self.decoder_calls) {
            if let Some(text) = decoded_string(self.image, callee, &arguments, windows) {
                self.stack_strings.insert(call, text);
            }
        }
    }
}
