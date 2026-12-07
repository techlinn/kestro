use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::loader::page_index::PageIndex;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Bitness {
    Bits32,
    Bits64,
}

impl Bitness {
    pub(crate) fn pointer_bytes(self) -> usize {
        match self {
            Bitness::Bits32 => 4,
            Bitness::Bits64 => 8,
        }
    }

    pub(crate) fn bits(self) -> u32 {
        match self {
            Bitness::Bits32 => 32,
            Bitness::Bits64 => 64,
        }
    }

    pub(crate) fn wrap(self, address: u64) -> u64 {
        match self {
            Bitness::Bits32 => address & 0xFFFF_FFFF,
            Bitness::Bits64 => address,
        }
    }
}

const ZERO_FILL: [u8; 2] = [0, 0]; // add [rax], al

pub(crate) struct Span {
    pub(crate) start: u64,
    pub(super) file_range: Range<usize>,
    pub(super) virtual_len: u64,
}

impl Span {
    pub(super) fn backed_len(&self) -> u64 {
        self.file_range.len() as u64
    }

    pub(super) fn backed_end(&self) -> u64 {
        self.start + self.backed_len()
    }

    pub(super) fn virtual_end(&self) -> u64 {
        self.start
            .saturating_add(self.virtual_len.max(self.backed_len()))
    }
}

pub(crate) struct Region {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) name: String,
    pub(crate) executable: bool,
    pub(crate) code: bool,
    pub(super) writable: bool,
}

pub(crate) struct Image {
    pub(crate) bitness: Bitness,
    pub(crate) pointer_width: Bitness,
    pub(super) no_execute: bool,
    pub(crate) base: u64,
    file: Vec<u8>,
    file_len: usize,
    spans: Vec<Span>,
    regions: Vec<Region>,
    relocated: Vec<(u64, u64)>,
    packed: Vec<(usize, usize, usize)>,
    table_entries_left: AtomicU64,
    backed_left: u64,
    span_pages: Option<PageIndex>,
    region_pages: Option<PageIndex>,
    widest_span: usize,
    widest_region: usize,
}

impl Image {
    pub(super) fn new(bitness: Bitness, base: u64, file: Vec<u8>) -> Self {
        let budget = file.len() as u64;
        Image {
            bitness,
            pointer_width: bitness,
            no_execute: false,
            base,
            file_len: file.len(),
            file,
            spans: Vec::new(),
            regions: Vec::new(),
            relocated: Vec::new(),
            packed: Vec::new(),
            table_entries_left: AtomicU64::new(budget),
            backed_left: budget.saturating_mul(2),
            span_pages: None,
            region_pages: None,
            widest_span: usize::MAX,
            widest_region: usize::MAX,
        }
    }

    pub(super) fn file(&self) -> &[u8] {
        &self.file
    }

    pub(crate) fn file_len(&self) -> usize {
        self.file_len
    }

    pub(super) fn drop_unmapped_bytes(&mut self) {
        let mut ranges: Vec<Range<usize>> = self
            .spans
            .iter()
            .map(|span| span.file_range.clone())
            .filter(|range| !range.is_empty())
            .collect();
        ranges.sort_by_key(|range| range.start);
        let merged = merged_ranges(ranges);

        let mut moved = Vec::with_capacity(merged.len());
        let mut packed = 0;
        for range in &merged {
            self.file.copy_within(range.clone(), packed);
            moved.push((range.start, packed));
            self.packed.push((range.start, packed, range.len()));
            packed += range.len();
        }
        self.file.truncate(packed);
        self.file.shrink_to_fit();

        for span in &mut self.spans {
            span.file_range = moved_range(&moved, &span.file_range);
        }
    }

    pub(crate) fn spans(&self) -> &[Span] {
        &self.spans
    }

    pub(crate) fn regions(&self) -> &[Region] {
        &self.regions
    }

    pub(crate) fn mapped_end(&self) -> u64 {
        self.spans.last().map_or(self.base, Span::virtual_end)
    }

    pub(super) fn map_span(&mut self, mut span: Span) -> bool {
        self.forget_pages();
        let fits_file =
            span.file_range.end <= self.file.len() && span.file_range.start <= span.file_range.end;
        let ascending = span.start >= self.mapped_end() || self.spans.is_empty();
        let addressable = span
            .start
            .checked_add(span.virtual_len.max(span.backed_len()))
            .is_some();
        if !(fits_file && ascending && addressable) {
            return false;
        }

        match self.backed_left.checked_sub(span.backed_len()) {
            Some(left) => self.backed_left = left,
            None => span.file_range = span.file_range.start..span.file_range.start,
        }
        self.spans.push(span);
        true
    }

    pub(super) fn add_region(&mut self, region: Region) {
        self.forget_pages();
        if region.start < region.end {
            self.regions.push(region);
        }
    }

    pub(super) fn cut_regions(&mut self, start: u64, end: u64) {
        self.forget_pages();
        let mut kept = Vec::with_capacity(self.regions.len() + 1);
        for region in self.regions.drain(..) {
            if region.end <= start || region.start >= end {
                kept.push(region);
                continue;
            }
            if region.start < start {
                kept.push(Region {
                    end: start,
                    name: region.name.clone(),
                    ..region
                });
            }
            if region.end > end {
                kept.push(Region {
                    start: end,
                    ..region
                });
            }
        }
        self.regions = kept;
    }

    pub(super) fn sort_regions(&mut self) {
        self.forget_pages();
        self.regions.sort_by_key(|region| region.start);
    }

    pub(super) fn set_relocated(&mut self, mut relocated: Vec<(u64, u64)>) {
        relocated.sort_unstable();
        relocated.dedup_by_key(|entry| entry.0);
        self.relocated = relocated;
    }

    pub(crate) fn relocated(&self) -> &[(u64, u64)] {
        &self.relocated
    }

    fn forget_pages(&mut self) {
        self.span_pages = None;
        self.region_pages = None;
        self.widest_span = usize::MAX;
        self.widest_region = usize::MAX;
    }

    pub(super) fn index_pages(&mut self) {
        let spans = self.spans.iter().map(|span| span.start).collect();
        let regions = self.regions.iter().map(|region| region.start).collect();
        self.span_pages = PageIndex::build(spans, self.file_len);
        self.region_pages = PageIndex::build(regions, self.file_len);
        self.widest_span = (0..self.spans.len())
            .max_by_key(|&index| (self.spans[index].backed_len(), usize::MAX - index))
            .unwrap_or(usize::MAX);
        let disjoint = self
            .regions
            .windows(2)
            .all(|pair| pair[0].end <= pair[1].start);
        self.widest_region = (0..self.regions.len())
            .filter(|_| disjoint)
            .max_by_key(|&index| {
                (
                    self.regions[index].end - self.regions[index].start,
                    usize::MAX - index,
                )
            })
            .unwrap_or(usize::MAX);
    }

    fn span_at_or_before(&self, address: u64) -> Option<usize> {
        match &self.span_pages {
            Some(pages) => pages.last_start_at_or_before(address),
            None => self
                .spans
                .partition_point(|span| span.start <= address)
                .checked_sub(1),
        }
    }

    #[inline]
    pub(crate) fn span_index(&self, address: u64) -> Option<usize> {
        if let Some(widest) = self.spans.get(self.widest_span)
            && widest.start <= address
            && address < widest.backed_end()
        {
            return Some(self.widest_span);
        }
        let index = self.span_at_or_before(address)?;
        (address < self.spans[index].backed_end()).then_some(index)
    }

    pub(crate) fn span_bytes(&self, index: usize) -> &[u8] {
        &self.file[self.spans[index].file_range.clone()]
    }

    pub(crate) fn bytes_from(&self, address: u64) -> Option<&[u8]> {
        let index = self.span_index(address)?;
        let offset = usize::try_from(address - self.spans[index].start).ok()?;
        self.span_bytes(index).get(offset..)
    }

    pub(super) fn patch(&mut self, address: u64, bytes: &[u8]) -> Option<()> {
        let index = self.span_index(address)?;
        let span = &self.spans[index];
        let offset = usize::try_from(address - span.start).ok()?;
        let start = span.file_range.start.checked_add(offset)?;
        let end = start.checked_add(bytes.len())?;
        if end > span.file_range.end {
            return None;
        }
        self.file.get_mut(start..end)?.copy_from_slice(bytes);
        Some(())
    }

    pub(crate) fn file_offset(&self, address: u64) -> Option<u64> {
        let index = self.span_index(address)?;
        let span = &self.spans[index];
        let inside = usize::try_from(address - span.start).ok()?;
        let at = span.file_range.start.checked_add(inside)?;
        let original = match self
            .packed
            .iter()
            .find(|&&(_, packed, len)| (packed..packed + len).contains(&at))
        {
            Some(&(start, packed, _)) => start + (at - packed),
            None => at,
        };
        u64::try_from(original).ok()
    }

    pub(crate) fn bytes_at(&self, address: u64, len: usize) -> Option<&[u8]> {
        self.bytes_from(address)?.get(..len)
    }

    pub(crate) fn is_zero_fill(&self, address: u64) -> bool {
        self.bytes_at(address, 2) == Some(&ZERO_FILL)
    }

    pub(crate) fn is_mapped(&self, address: u64) -> bool {
        self.span_at_or_before(address)
            .is_some_and(|index| address < self.spans[index].virtual_end())
    }

    pub(crate) fn is_backed(&self, address: u64) -> bool {
        self.span_index(address).is_some()
    }

    #[inline]
    pub(crate) fn region_at(&self, address: u64) -> Option<&Region> {
        if let Some(widest) = self.regions.get(self.widest_region)
            && widest.start <= address
            && address < widest.end
        {
            return Some(widest);
        }
        let index = match &self.region_pages {
            Some(pages) => pages.last_start_at_or_before(address),
            None => self
                .regions
                .partition_point(|region| region.start <= address)
                .checked_sub(1),
        }?;
        let region = self.regions.get(index)?;
        (address < region.end).then_some(region)
    }

    pub(crate) fn is_executable(&self, address: u64) -> bool {
        self.is_backed(address)
            && self
                .region_at(address)
                .is_some_and(|region| region.executable)
    }

    pub(crate) fn executable_range(&self, address: u64) -> Option<(u64, u64)> {
        if !self.no_execute {
            return Some((0, u64::MAX));
        }
        let span = &self.spans[self.span_index(address)?];
        let region = self.region_at(address).filter(|region| region.executable)?;
        Some((
            span.start.max(region.start),
            span.backed_end().min(region.end),
        ))
    }

    pub(crate) fn zero_fill_at(&self, span: usize, offset: usize) -> bool {
        self.span_bytes(span)
            .get(offset..)
            .and_then(|rest| rest.get(..ZERO_FILL.len()))
            == Some(&ZERO_FILL)
    }

    pub(crate) fn runs_at(&self, address: u64) -> bool {
        !self.no_execute || self.is_executable(address)
    }

    pub(crate) fn is_code(&self, address: u64) -> bool {
        self.is_backed(address) && self.region_at(address).is_some_and(|region| region.code)
    }

    pub(crate) fn is_writable(&self, address: u64) -> bool {
        self.region_at(address).is_none_or(|region| region.writable)
    }

    pub(crate) fn load(&self, address: u64, len: usize) -> Option<u64> {
        if let Some(value) = self.relocated_value(address, len) {
            return Some(value);
        }
        if let Some(bytes) = self.bytes_at(address, len) {
            return Some(little_endian(bytes));
        }
        let last = address.checked_add(len as u64 - 1)?;
        if let Some(head) = self.bytes_from(address).filter(|_| self.is_mapped(last)) {
            let mut wide = [0u8; 8];
            let used = head.len().min(len).min(8);
            wide[..used].copy_from_slice(&head[..used]);
            return Some(u64::from_le_bytes(wide));
        }

        let zero_filled =
            self.is_mapped(address) && self.is_mapped(last) && !self.is_backed(address);
        zero_filled.then_some(0)
    }

    pub(crate) fn table(
        &self,
        start: u64,
        stride: u64,
        count: u64,
    ) -> impl Iterator<Item = u64> + '_ {
        let last = stride.saturating_sub(1);
        (0..count).map_while(move |index| {
            let at = index
                .checked_mul(stride)
                .and_then(|skip| start.checked_add(skip))?;
            let end = at.checked_add(last)?;
            let backed = self.is_backed(at) && self.is_backed(end);
            (backed && self.spend_table_entry()).then_some(at)
        })
    }

    fn spend_table_entry(&self) -> bool {
        self.table_entries_left
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_ok()
    }

    pub(crate) fn load_pointer(&self, address: u64) -> Option<u64> {
        self.load(address, self.pointer_width.pointer_bytes())
    }

    fn relocated_value(&self, address: u64, len: usize) -> Option<u64> {
        if len != self.pointer_width.pointer_bytes() {
            return None;
        }
        let found = self
            .relocated
            .binary_search_by_key(&address, |entry| entry.0)
            .ok()?;
        Some(self.relocated[found].1)
    }
}

fn little_endian(bytes: &[u8]) -> u64 {
    let mut wide = [0u8; 8];
    let kept = bytes.len().min(8);
    wide[..kept].copy_from_slice(&bytes[..kept]);
    u64::from_le_bytes(wide)
}

fn merged_ranges(sorted: Vec<Range<usize>>) -> Vec<Range<usize>> {
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(sorted.len());
    for range in sorted {
        match merged.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    merged
}

fn moved_range(moved: &[(usize, usize)], range: &Range<usize>) -> Range<usize> {
    if range.is_empty() {
        return 0..0;
    }
    let after = moved.partition_point(|entry| entry.0 <= range.start);
    let Some(&(old_start, new_start)) = after.checked_sub(1).and_then(|index| moved.get(index))
    else {
        return 0..0;
    };
    let start = new_start + (range.start - old_start);
    start..start + range.len()
}
