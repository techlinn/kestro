use iced_x86::{Decoder, DecoderOptions, Instruction};

use crate::analysis::code_map::Place;
use crate::loader::{Bitness, Image};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CpuVendor {
    Intel,
    Amd,
}

pub(super) struct InstructionDecoding<'a> {
    image: &'a Image,
    vendor: CpuVendor,
    by_span: Vec<[Option<Decoder<'a>>; 2]>,
}

impl<'a> InstructionDecoding<'a> {
    pub(super) fn new(image: &'a Image, vendor: CpuVendor) -> Self {
        InstructionDecoding {
            image,
            vendor,
            by_span: image.spans().iter().map(|_| [None, None]).collect(),
        }
    }

    pub(super) fn image(&self) -> &'a Image {
        self.image
    }

    pub(super) fn vendor(&self) -> CpuVendor {
        self.vendor
    }

    pub(super) fn decode(&mut self, mode: Bitness, address: u64) -> Option<Instruction> {
        let span = self.image.span_index(address)?;
        let start = self.image.spans()[span].start;
        let offset = usize::try_from(address - start).ok()?;
        self.decode_at(mode, Place { span, offset }, address)
    }

    pub(super) fn decode_at(
        &mut self,
        mode: Bitness,
        Place { span, offset }: Place,
        address: u64,
    ) -> Option<Instruction> {
        let decoder = self.span_decoder(span, mode)?;
        decoder.set_position(offset).ok()?;
        decoder.set_ip(address);
        let instruction = decoder.decode();

        let fits = address.checked_add(instruction.len() as u64).is_some();
        (!instruction.is_invalid() && fits).then_some(instruction)
    }

    fn span_decoder(&mut self, span: usize, mode: Bitness) -> Option<&mut Decoder<'a>> {
        let slot = usize::from(mode == Bitness::Bits64);
        let options = match self.vendor {
            CpuVendor::Intel => DecoderOptions::NONE,
            CpuVendor::Amd => DecoderOptions::AMD,
        };
        let image = self.image;
        let start = image.spans()[span].start;
        let cached = &mut self.by_span[span][slot];
        if cached.is_none() {
            *cached =
                Decoder::try_with_ip(mode.bits(), image.span_bytes(span), start, options).ok();
        }
        cached.as_mut()
    }
}
