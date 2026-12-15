use std::cell::{Cell, RefCell};

use crate::analysis::hashing::{FastMap, FastSet};
use crate::loader::{Bitness, Image, LONGEST_COPY};

const PAGE: u64 = 0x1000;
const MOST_PAGES: usize = 0x8000;
const MOST_FRESH: usize = 0x1_0000;

pub(super) fn stack_top(mode: Bitness) -> u64 {
    match mode {
        Bitness::Bits32 => 0x7ff0_0000,
        Bitness::Bits64 => 0x7fff_fff0_0000,
    }
}

const STACK_SPAN: u64 = 0x10_0000;
// an ELF header is 0x34 or 0x40 bytes and a DOS header 0x40
const FILE_HEADER: u64 = 0x40;

#[derive(Default, Clone)]
pub(super) struct Watch {
    pub(super) written: FastSet<u64>,
    pub(super) outside: FastSet<u64>,
}

#[derive(Clone)]
pub(super) struct Memory<'a> {
    image: &'a Image,
    mode: Bitness,
    pages: FastMap<u64, Box<[u8]>>,
    pub(super) dirty: FastMap<u64, u64>,
    pub(super) fresh: FastSet<u64>,
    next_fresh: u64,
    pub(super) fault: Cell<Option<u64>>,
    pub(super) imported: (u64, u64),
    pub(super) read_import: Cell<Option<u64>>,
    stack_span: u64,
    null_guard: bool,
    pub(super) watch: Option<RefCell<Watch>>,
    pub(super) filled: Vec<(u64, u64)>,
    stored: FastSet<u64>,
}

impl<'a> Memory<'a> {
    pub(super) fn new(image: &'a Image, mode: Bitness) -> Self {
        Memory {
            image,
            mode,
            pages: FastMap::default(),
            dirty: FastMap::default(),
            fresh: FastSet::default(),
            next_fresh: 0x6000_0000,
            fault: Cell::new(None),
            imported: (0, 0),
            read_import: Cell::new(None),
            stack_span: STACK_SPAN,
            null_guard: false,
            watch: None,
            filled: Vec::new(),
            stored: FastSet::default(),
        }
    }

    pub(super) fn image(&self) -> &'a Image {
        self.image
    }

    pub(super) fn stack_window(&self) -> (u64, u64) {
        let top = stack_top(self.mode);
        (top - self.stack_span, top + PAGE)
    }

    pub(super) fn guard_null(&mut self, guard: bool) {
        self.null_guard = guard;
    }

    pub(super) fn guarded(&self, address: u64) -> bool {
        self.null_guard && address < PAGE && !self.fresh.contains(&0)
    }

    pub(super) fn header_jump(&self, address: u64) -> bool {
        self.null_guard && address < FILE_HEADER && !self.fresh.contains(&0)
    }

    pub(super) fn widen_stack(&mut self, span: u64) {
        self.stack_span = span;
    }

    fn page_of(address: u64) -> u64 {
        address & !(PAGE - 1)
    }

    fn mapped(&self, address: u64) -> bool {
        let (low, high) = self.stack_window();
        self.image.is_mapped(address) || (low..high).contains(&address)
    }

    pub(super) fn readable(&self, address: u64) -> bool {
        let page = Self::page_of(address);
        self.pages.contains_key(&page)
            || self.image.bytes_at(address, 1).is_some()
            || self.mapped(address)
            || self.fresh.contains(&page)
    }

    pub(super) fn reserve(&mut self, start: u64, size: u64) {
        for page in (start..start.saturating_add(size)).step_by(0x1000) {
            self.fresh.insert(Self::page_of(page));
        }
    }

    pub(super) fn byte(&self, address: u64) -> Option<u8> {
        if let Some(watch) = &self.watch {
            let mut watch = watch.borrow_mut();
            let initial = self.image.is_mapped(address) && self.image.is_writable(address);
            if initial && !watch.written.contains(&address) {
                watch.outside.insert(address);
            }
        }
        self.unwatched_byte(address)
    }

    pub(super) fn quiet_byte(&self, address: u64) -> Option<u8> {
        let page = Self::page_of(address);
        if let Some(bytes) = self.pages.get(&page) {
            return bytes.get(usize::try_from(address - page).ok()?).copied();
        }
        if let Some(bytes) = self.image.bytes_at(address, 1) {
            return bytes.first().copied();
        }
        (self.mapped(address) || self.fresh.contains(&page)).then_some(0)
    }

    fn unwatched_byte(&self, address: u64) -> Option<u8> {
        let byte = self.quiet_byte(address);
        if byte.is_none() {
            self.fault.set(Some(address));
        }
        byte
    }

    pub(super) fn read(&self, address: u64, len: usize) -> Option<u64> {
        let (first, end) = self.imported;
        let blank = !self.pages.contains_key(&Self::page_of(address));
        let filled = (0u64..)
            .take(len)
            .map(|offset| address.wrapping_add(offset))
            .any(|at| self.loader_filled(at));
        if filled || blank && (first..end).contains(&address) {
            self.read_import.set(Some(address));
        }
        let mut bytes = [0u8; 8];
        for (offset, slot) in (0u64..).zip(bytes.iter_mut().take(len)) {
            *slot = self.byte(address.wrapping_add(offset))?;
        }
        Some(u64::from_le_bytes(bytes))
    }

    fn page_mut(&mut self, address: u64) -> Option<&mut [u8]> {
        if self.guarded(address) {
            self.fault.set(Some(address));
            return None;
        }
        let page = Self::page_of(address);
        if !self.pages.contains_key(&page) {
            if self.pages.len() >= MOST_PAGES
                || !self.mapped(address) && !self.fresh.contains(&page)
            {
                self.fault.set(Some(address));
                return None;
            }
            let mut bytes = vec![0u8; 0x1000].into_boxed_slice();
            for (slot, offset) in bytes.iter_mut().zip(0u64..) {
                *slot = self.unwatched_byte(page + offset).unwrap_or(0);
            }
            self.pages.insert(page, bytes);
        }
        self.pages.get_mut(&page).map(|bytes| &mut bytes[..])
    }

    pub(super) fn write(
        &mut self,
        address: u64,
        len: usize,
        value: u64,
        writer: u64,
    ) -> Option<()> {
        for (offset, byte) in (0u64..).zip(value.to_le_bytes().into_iter().take(len)) {
            let at = address.wrapping_add(offset);
            let page = Self::page_of(at);
            let bytes = self.page_mut(at)?;
            let index = usize::try_from(at - page).ok()?;
            *bytes.get_mut(index)? = byte;
            self.dirty.insert(page, writer);
            self.note_store(at);
            if let Some(watch) = &self.watch {
                watch.borrow_mut().written.insert(at);
            }
        }
        Some(())
    }

    pub(super) fn place(&mut self, address: u64, bytes: &[u8]) -> Option<()> {
        for (offset, &byte) in (0u64..).zip(bytes) {
            let at = address.checked_add(offset)?;
            let page = Self::page_of(at);
            self.fresh.insert(page);
            let target = self.page_mut(at)?;
            *target.get_mut(usize::try_from(at - page).ok()?)? = byte;
            self.note_store(at);
        }
        Some(())
    }

    pub(super) fn fill(&mut self, address: u64, bytes: &[u8], writer: u64) -> Option<()> {
        for (offset, &byte) in (0u64..).zip(bytes) {
            self.write(address.checked_add(offset)?, 1, u64::from(byte), writer)?;
        }
        Some(())
    }

    pub(super) fn allocate(&mut self, size: u64) -> Option<u64> {
        let pages = size.div_ceil(PAGE).max(1);
        let total = usize::try_from(pages).ok()?.checked_add(self.fresh.len())?;
        if pages > u64::try_from(MOST_PAGES).ok()? || total > MOST_FRESH {
            return None;
        }
        let start = self.next_fresh;
        for index in 0..pages {
            self.fresh.insert(start + index * PAGE);
        }
        self.next_fresh = start.checked_add((pages + 1) * PAGE)?;
        Some(start)
    }

    pub(super) fn fetch(&self, address: u64) -> Vec<u8> {
        (0..15u64)
            .map_while(|offset| self.byte(address.wrapping_add(offset)))
            .collect()
    }

    fn in_filled(&self, address: u64) -> bool {
        let after = self.filled.partition_point(|&(start, _)| start <= address);
        self.filled
            .get(..after)
            .unwrap_or_default()
            .iter()
            .rev()
            .take_while(|&&(start, _)| address - start < LONGEST_COPY)
            .any(|&(_, end)| address < end)
    }

    fn loader_filled(&self, address: u64) -> bool {
        self.in_filled(address) && !self.stored.contains(&address)
    }

    pub(super) fn settle_filled(&mut self) {
        let stored = &self.stored;
        self.filled
            .retain(|&(start, end)| !(start..end).any(|at| stored.contains(&at)));
        self.stored.clear();
    }

    fn note_store(&mut self, address: u64) {
        if self.in_filled(address) {
            self.stored.insert(address);
        }
    }

    pub(super) fn is_dirty(&self, address: u64) -> bool {
        self.dirty.contains_key(&Self::page_of(address))
    }
}
