use std::ops::Range;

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

    fn virtual_end(&self) -> u64 {
        self.start
            .saturating_add(self.virtual_len.max(self.backed_len()))
    }
}

pub(crate) struct Region {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) name: String,
    pub(crate) executable: bool,
    pub(super) writable: bool,
}

pub(crate) struct Image {
    pub(crate) bitness: Bitness,
    pub(crate) base: u64,
    file: Vec<u8>,
    file_len: usize,
    spans: Vec<Span>,
    regions: Vec<Region>,
    relocated: Vec<(u64, u64)>,
}

impl Image {
    pub(super) fn new(bitness: Bitness, base: u64, file: Vec<u8>) -> Self {
        Image {
            bitness,
            base,
            file_len: file.len(),
            file,
            spans: Vec::new(),
            regions: Vec::new(),
            relocated: Vec::new(),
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

    pub(super) fn map_span(&mut self, span: Span) -> bool {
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

        self.spans.push(span);
        true
    }

    pub(super) fn add_region(&mut self, region: Region) {
        if region.start < region.end {
            self.regions.push(region);
        }
    }

    pub(super) fn sort_regions(&mut self) {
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

    pub(crate) fn span_index(&self, address: u64) -> Option<usize> {
        let after = self.spans.partition_point(|span| span.start <= address);
        let index = after.checked_sub(1)?;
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

    pub(crate) fn bytes_at(&self, address: u64, len: usize) -> Option<&[u8]> {
        self.bytes_from(address)?.get(..len)
    }

    pub(crate) fn is_zero_fill(&self, address: u64) -> bool {
        self.bytes_at(address, 2) == Some(&ZERO_FILL)
    }

    pub(super) fn is_mapped(&self, address: u64) -> bool {
        let after = self.spans.partition_point(|span| span.start <= address);
        after
            .checked_sub(1)
            .is_some_and(|index| address < self.spans[index].virtual_end())
    }

    pub(crate) fn is_backed(&self, address: u64) -> bool {
        self.span_index(address).is_some()
    }

    pub(crate) fn region_at(&self, address: u64) -> Option<&Region> {
        let after = self
            .regions
            .partition_point(|region| region.start <= address);
        let region = self.regions.get(after.checked_sub(1)?)?;
        (address < region.end).then_some(region)
    }

    pub(crate) fn is_executable(&self, address: u64) -> bool {
        self.is_backed(address)
            && self
                .region_at(address)
                .is_some_and(|region| region.executable)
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
        let zero_filled =
            self.is_mapped(address) && self.is_mapped(last) && !self.is_backed(address);
        zero_filled.then_some(0)
    }

    pub(crate) fn load_pointer(&self, address: u64) -> Option<u64> {
        self.load(address, self.bitness.pointer_bytes())
    }

    fn relocated_value(&self, address: u64, len: usize) -> Option<u64> {
        if len != self.bitness.pointer_bytes() {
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
