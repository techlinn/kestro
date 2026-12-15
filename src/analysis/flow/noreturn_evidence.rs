use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::analysis::flow::{FAST_FAIL_VECTOR, Flow};
use crate::analysis::hashing::{FastMap, FastSet};
use crate::analysis::sweep::is_filler;
use crate::loader::Bitness;

const LONGEST_PADDING: usize = 16;
const NEAREST_FRAMES: usize = 8;
const FEWEST_SITES: usize = 2;
const SHARE_DIVISOR: usize = 10;

#[derive(Default)]
struct Sites {
    all: FastSet<u64>,
    shown: FastSet<u64>,
}
const CALL_RELATIVE: u8 = 0xE8;
const CALL_INDIRECT: [u8; 2] = [0xFF, 0x15];

fn is_trap(instruction: &Instruction) -> bool {
    match instruction.mnemonic() {
        Mnemonic::Int3 | Mnemonic::Ud2 | Mnemonic::Ud0 | Mnemonic::Ud1 | Mnemonic::Hlt => true,
        Mnemonic::Int => instruction.immediate(0) == FAST_FAIL_VECTOR,
        _ => false,
    }
}

fn signed(raw: u64) -> i64 {
    u32::try_from(raw).map_or(0, |raw| i64::from(raw.cast_signed()))
}

impl Flow<'_> {
    pub(super) fn scan_silent_imports(&mut self) -> FastSet<usize> {
        let image = self.image;
        let mut thunks: FastMap<u64, Option<usize>> = FastMap::default();
        let mut sites: FastMap<usize, Sites> = FastMap::default();
        for region in image.regions().iter().filter(|region| region.executable) {
            self.scan_region(region.start, region.end, &mut thunks, &mut sites);
        }
        sites
            .into_iter()
            .filter(|(import, sites)| {
                let shown = sites.shown.len();
                shown >= FEWEST_SITES
                    && shown * SHARE_DIVISOR >= sites.all.len()
                    && !self.import_never_returns(*import)
            })
            .map(|(import, _)| import)
            .collect()
    }

    fn scan_region(
        &mut self,
        start: u64,
        end: u64,
        thunks: &mut FastMap<u64, Option<usize>>,
        sites: &mut FastMap<usize, Sites>,
    ) {
        let image = self.image;
        let Some(bytes) = image.bytes_from(start) else {
            return;
        };
        let len = usize::try_from(end - start).map_or(bytes.len(), |len| len.min(bytes.len()));
        for offset in 0..len.saturating_sub(5) {
            let address = start + offset as u64;
            let Some((import, after)) = self.call_site(address, &bytes[offset..len], thunks) else {
                continue;
            };
            let found = sites.entry(import).or_default();
            found.all.insert(address);
            if self.nothing_after(address, after) {
                found.shown.insert(address);
            }
        }
    }

    fn call_site(
        &mut self,
        address: u64,
        bytes: &[u8],
        thunks: &mut FastMap<u64, Option<usize>>,
    ) -> Option<(usize, u64)> {
        if bytes.first() == Some(&CALL_RELATIVE) {
            let rel = signed(self.image.load(address + 1, 4)?);
            let target = self
                .image
                .bitness
                .wrap(address.wrapping_add(5).wrapping_add_signed(rel));
            let import = self.cached_thunk(target, thunks)?;
            return Some((import, address + 5));
        }
        if bytes.get(..2) != Some(&CALL_INDIRECT[..]) {
            return None;
        }
        let disp = self.image.load(address + 2, 4)?;
        let slot = match self.image.bitness {
            Bitness::Bits64 => address.wrapping_add(6).wrapping_add_signed(signed(disp)),
            Bitness::Bits32 => disp,
        };
        Some((self.import_at(slot)?, address + 6))
    }

    fn cached_thunk(
        &mut self,
        target: u64,
        thunks: &mut FastMap<u64, Option<usize>>,
    ) -> Option<usize> {
        if let Some(&known) = thunks.get(&target) {
            return known;
        }
        let found = self.thunk_import(target);
        thunks.insert(target, found);
        found
    }

    pub(super) fn thunk_import(&mut self, target: u64) -> Option<usize> {
        if !self.image.is_executable(target) {
            return None;
        }
        let instruction = self.decoding.decode(self.image.bitness, target)?;
        let jumps_through_memory =
            instruction.mnemonic() == Mnemonic::Jmp && instruction.op0_kind() == OpKind::Memory;
        if !jumps_through_memory || instruction.memory_index() != Register::None {
            return None;
        }
        let slot = if instruction.is_ip_rel_memory_operand() {
            instruction.ip_rel_memory_address()
        } else if instruction.memory_base() == Register::None {
            instruction.memory_displacement64()
        } else {
            return None;
        };
        self.import_at(slot)
    }

    fn nothing_after(&mut self, call: u64, end: u64) -> bool {
        self.frame_ends_at(call, end)
            || self.image.is_zero_fill(end)
            || self.image.bytes_at(end, 2) == Some(&[0, 0])
            || self.trap_or_start_after(end)
    }

    fn frame_ends_at(&self, call: u64, end: u64) -> bool {
        let roots = &self.program.roots;
        let after = roots.partition_point(|root| root.address <= call);
        roots[..after]
            .iter()
            .rev()
            .take(NEAREST_FRAMES)
            .any(|root| root.end == Some(end))
    }

    fn starts_function(&self, address: u64) -> bool {
        let roots = &self.program.roots;
        let first = roots.partition_point(|root| root.address < address);
        roots[first..]
            .iter()
            .take_while(|root| root.address == address)
            .any(|root| root.kind.starts_function())
    }

    fn trap_or_start_after(&mut self, end: u64) -> bool {
        let mut at = end;
        for _ in 0..LONGEST_PADDING {
            if self.starts_function(at) {
                return true;
            }
            let Some(instruction) = self.decoding.decode(self.image.bitness, at) else {
                return false;
            };
            if !is_trap(&instruction) && !is_filler(&instruction) {
                return false;
            }
            at = instruction.next_ip();
        }
        false
    }
}
