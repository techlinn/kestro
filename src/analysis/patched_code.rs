use iced_x86::{Decoder, DecoderOptions};

use crate::analysis::Disassembly;
use crate::analysis::code_map::{Evidence, Place};

const LONGEST_INSTRUCTION: u64 = 15;
const WINDOW: usize = 15;
const MOST_REPORTED: usize = 16;

impl Disassembly<'_> {
    pub(crate) fn patched_instructions(&self) -> Vec<(u64, u64)> {
        let image = &self.program.image;
        let mut found = Vec::new();
        for &slot in &self.program.pointer_slots {
            if !image.is_code(slot) || self.in_pointer_table(slot) {
                continue;
            }
            let starts = self.covering(slot);
            let operand = starts
                .iter()
                .any(|&start| self.on_address_operand(start, slot));
            if let Some(&start) = starts
                .first()
                .filter(|_| !operand && found.len() < MOST_REPORTED)
            {
                found.push((slot, start));
            }
        }
        found
    }

    fn in_pointer_table(&self, slot: u64) -> bool {
        let image = &self.program.image;
        let slots = &self.program.pointer_slots;
        let width = image.pointer_width.pointer_bytes() as u64;
        let points_to_code = image
            .load_pointer(slot)
            .is_some_and(|target| image.is_code(target));
        let neighbour = [slot.wrapping_sub(width), slot.wrapping_add(width)]
            .iter()
            .any(|near| slots.binary_search(near).is_ok());
        points_to_code && neighbour
    }

    fn covering(&self, address: u64) -> Vec<u64> {
        let image = &self.program.image;
        let map = self.flow.map();
        (0..LONGEST_INSTRUCTION)
            .filter_map(|back| address.checked_sub(back))
            .filter(|&start| {
                Place::at(image, start).is_some_and(|place| {
                    map.start_evidence(place) == Evidence::Flow
                        && start + map.instruction_len(place) as u64 > address
                })
            })
            .collect()
    }

    fn on_address_operand(&self, start: u64, slot: u64) -> bool {
        let image = &self.program.image;
        let Some(bytes) = image.bytes_from(start) else {
            return true;
        };
        let window = &bytes[..bytes.len().min(WINDOW)];
        let mut decoder =
            Decoder::with_ip(image.bitness.bits(), window, start, DecoderOptions::NONE);
        let instruction = decoder.decode();
        let offsets = decoder.get_constant_offsets(&instruction);
        let at = usize::try_from(slot - start).unwrap_or(usize::MAX);
        (offsets.has_displacement() && offsets.displacement_offset() == at)
            || (offsets.has_immediate() && offsets.immediate_offset() == at)
    }
}
