use crate::loader::Image;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Evidence {
    None = 0,
    Sweep = 1,
    Pointer = 2,
    Flow = 3,
}

impl Evidence {
    fn from_bits(bits: u16) -> Self {
        match bits & 3 {
            1 => Evidence::Sweep,
            2 => Evidence::Pointer,
            3 => Evidence::Flow,
            _ => Evidence::None,
        }
    }
}

const LEN_MASK: u16 = 0x000F;
const START_SHIFT: u16 = 4;
const COVER_SHIFT: u16 = 6;

const FLAG_SHIFT: u16 = 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Flag {
    BranchTarget,
    FunctionEntry,
    DecisionSpan,
    RunHead,
    WideMode,
    TableData,
    FallsThrough,
}

impl Flag {
    const fn bit(self) -> u16 {
        1 << (FLAG_SHIFT + self as u16)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Marks(u16);

impl Marks {
    pub(super) fn has(self, flag: Flag) -> bool {
        self.0 & flag.bit() != 0
    }
}

const PER_INSTRUCTION: u16 = Flag::DecisionSpan.bit()
    | Flag::RunHead.bit()
    | Flag::FallsThrough.bit()
    | Flag::WideMode.bit();

pub(super) const NO_OWNER: u32 = u32::MAX;
pub(super) const MOST_FUNCTIONS: usize = SHARED_CHUNK as usize - 1;

const PAGE_BITS: usize = 16;
const PAGE_BYTES: usize = 1 << PAGE_BITS;
const CHUNK_BITS: usize = 4;
const CHUNK_BYTES: usize = 1 << CHUNK_BITS;
const SHARED_CHUNK: u32 = 1 << 31;

struct SpanMarks {
    len: usize,
    pages: Vec<Option<Box<[u16]>>>,
    owners: Option<ChunkOwners>,
}

struct ChunkOwners {
    chunks: Vec<u32>,
    shared: Vec<[u32; CHUNK_BYTES]>,
}

impl ChunkOwners {
    fn new(len: usize) -> Self {
        ChunkOwners {
            chunks: vec![NO_OWNER; len.div_ceil(CHUNK_BYTES)],
            shared: Vec::new(),
        }
    }

    fn get(&self, offset: usize) -> u32 {
        let chunk = self.chunks[offset >> CHUNK_BITS];
        if chunk == NO_OWNER || chunk & SHARED_CHUNK == 0 {
            return chunk;
        }
        self.shared[(chunk & !SHARED_CHUNK) as usize][offset & (CHUNK_BYTES - 1)]
    }

    fn set(&mut self, offset: usize, owner: u32) {
        let index = offset >> CHUNK_BITS;
        let chunk = self.chunks[index];
        if chunk == owner {
            return;
        }
        if chunk == NO_OWNER {
            self.chunks[index] = owner;
            return;
        }
        if chunk & SHARED_CHUNK == 0 {
            let Ok(slot) = u32::try_from(self.shared.len()) else {
                return;
            };
            self.shared.push([chunk; CHUNK_BYTES]);
            self.chunks[index] = SHARED_CHUNK | slot;
        }

        let slot = (self.chunks[index] & !SHARED_CHUNK) as usize;
        self.shared[slot][offset & (CHUNK_BYTES - 1)] = owner;
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct OwnedCode {
    pub(super) bytes: u64,
    pub(super) end: u64,
    start: u64,
    limit: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Place {
    pub(super) span: usize,
    pub(super) offset: usize,
}

impl Place {
    pub(super) fn at(image: &Image, address: u64) -> Option<Self> {
        let span = image.span_index(address)?;
        let offset = usize::try_from(address - image.spans()[span].start).ok()?;
        Some(Place { span, offset })
    }
}

pub(super) struct CodeMap {
    spans: Vec<SpanMarks>,
}

impl CodeMap {
    pub(super) fn new(image: &Image) -> Self {
        let spans = (0..image.spans().len())
            .map(|span| {
                let len = image.span_bytes(span).len();
                SpanMarks {
                    len,
                    pages: (0..len.div_ceil(PAGE_BYTES)).map(|_| None).collect(),
                    owners: None,
                }
            })
            .collect();
        CodeMap { spans }
    }

    pub(super) fn has_code_between(&self, image: &Image, start: u64, end: u64) -> bool {
        let Some(first) = Place::at(image, start) else {
            return false;
        };
        let span = &self.spans[first.span];
        let len = usize::try_from(end.saturating_sub(start)).unwrap_or(usize::MAX);
        let last = first.offset.saturating_add(len).min(span.len);

        let mut offset = first.offset;
        while offset < last {
            let page_end = ((offset >> PAGE_BITS) + 1) << PAGE_BITS;
            let stop = page_end.min(last);
            let page = span.pages[offset >> PAGE_BITS].as_deref();
            if page.is_some_and(|page| starts_within(page, offset, stop)) {
                return true;
            }
            offset = stop;
        }
        false
    }

    pub(super) fn owned_code(&self, image: &Image, entries: &[u64]) -> Vec<OwnedCode> {
        let mut sorted = entries.to_vec();
        sorted.sort_unstable();
        let mut owned: Vec<OwnedCode> = entries
            .iter()
            .map(|&entry| {
                let after = sorted.partition_point(|&other| other <= entry);
                OwnedCode {
                    start: entry,
                    limit: sorted.get(after).copied().unwrap_or(u64::MAX),
                    ..OwnedCode::default()
                }
            })
            .collect();
        for (index, span) in self.spans.iter().enumerate() {
            let pages = span.pages.iter().enumerate();
            for (page_index, page) in pages.filter_map(|(at, page)| Some((at, page.as_deref()?))) {
                let start = image.spans()[index].start + (page_index << PAGE_BITS) as u64;
                self.count_page(index, page_index << PAGE_BITS, start, page, &mut owned);
            }
        }
        owned
    }

    fn count_page(
        &self,
        span: usize,
        first: usize,
        start: u64,
        page: &[u16],
        owned: &mut [OwnedCode],
    ) {
        for (step, &mark) in page.iter().enumerate() {
            if Evidence::from_bits(mark >> START_SHIFT) == Evidence::None {
                continue;
            }
            let id = self.owner(Place {
                span,
                offset: first + step,
            });
            let Some(code) = owned.get_mut(id as usize) else {
                continue;
            };
            let len = u64::from(mark & LEN_MASK);
            let address = start + step as u64;
            code.bytes += len;
            if (code.start..code.limit).contains(&address) {
                code.end = code.end.max(address + len);
            }
        }
    }

    pub(super) fn marks(&self, place: Place) -> Marks {
        Marks(self.mark(place))
    }

    pub(super) fn marks_at(&self, image: &Image, address: u64) -> Marks {
        Marks(self.mark_at(image, address))
    }

    fn mark(&self, place: Place) -> u16 {
        let span = &self.spans[place.span];
        match span.pages.get(place.offset >> PAGE_BITS) {
            Some(Some(page)) => page[place.offset & (PAGE_BYTES - 1)],
            _ => 0,
        }
    }

    fn mark_at(&self, image: &Image, address: u64) -> u16 {
        Place::at(image, address).map_or(0, |place| self.mark(place))
    }

    fn mark_mut(&mut self, place: Place) -> &mut u16 {
        let span = &mut self.spans[place.span];
        let page_index = place.offset >> PAGE_BITS;
        let page_len = (span.len - (page_index << PAGE_BITS)).min(PAGE_BYTES);
        let page =
            span.pages[page_index].get_or_insert_with(|| vec![0; page_len].into_boxed_slice());
        &mut page[place.offset & (PAGE_BYTES - 1)]
    }

    pub(super) fn owner(&self, place: Place) -> u32 {
        self.spans[place.span]
            .owners
            .as_ref()
            .map_or(NO_OWNER, |owners| owners.get(place.offset))
    }

    pub(super) fn set(&mut self, place: Place, flag: Flag) {
        *self.mark_mut(place) |= flag.bit();
    }

    pub(super) fn set_at(&mut self, image: &Image, address: u64, flag: Flag) {
        if let Some(place) = Place::at(image, address) {
            self.set(place, flag);
        }
    }

    pub(super) fn set_range(&mut self, image: &Image, start: u64, len: u64, flag: Flag) {
        for step in 0..len {
            self.set_at(image, start.wrapping_add(step), flag);
        }
    }

    pub(super) fn start_evidence(&self, place: Place) -> Evidence {
        Evidence::from_bits(self.mark(place) >> START_SHIFT)
    }

    pub(super) fn evidence_at(&self, image: &Image, address: u64) -> Evidence {
        Place::at(image, address).map_or(Evidence::None, |place| self.start_evidence(place))
    }

    pub(super) fn instruction_len(&self, place: Place) -> usize {
        usize::from(self.mark(place) & LEN_MASK)
    }

    pub(super) fn instruction_ending_at(&self, place: Place) -> Option<Place> {
        let earliest = place.offset.saturating_sub(15);
        let starts = (earliest..place.offset).map(|offset| Place {
            span: place.span,
            offset,
        });
        starts.rev().find(|&start| {
            self.start_evidence(start) != Evidence::None
                && start.offset + self.instruction_len(start) == place.offset
        })
    }

    pub(super) fn instruction_containing(&self, place: Place) -> Option<Place> {
        let earliest = place.offset.saturating_sub(14);
        let starts = (earliest..=place.offset).rev().map(|offset| Place {
            span: place.span,
            offset,
        });
        starts.into_iter().find(|&start| {
            self.start_evidence(start) != Evidence::None
                && start.offset + self.instruction_len(start) > place.offset
        })
    }

    pub(super) fn strongest_overlap(&self, place: Place, len: usize) -> Evidence {
        let end = (place.offset + len).min(self.spans[place.span].len);
        let covering = Evidence::from_bits(self.mark(place) >> COVER_SHIFT);
        let inner = (place.offset + 1..end)
            .map(|offset| {
                inner_evidence(self.mark(Place {
                    span: place.span,
                    offset,
                }))
            })
            .max();

        covering.max(inner.unwrap_or(Evidence::None))
    }

    pub(super) fn record_instruction(
        &mut self,
        place: Place,
        len: usize,
        evidence: Evidence,
        owner: u32,
    ) {
        let span_len = self.spans[place.span].len;
        let end = (place.offset + len).min(span_len);
        let len_bits = u16::try_from(len & usize::from(LEN_MASK)).unwrap_or_default();
        let start_bits = len_bits | ((evidence as u16) << START_SHIFT);

        let start = self.mark_mut(place);
        *start = (*start & !(LEN_MASK | (3 << START_SHIFT))) | start_bits;
        for offset in place.offset + 1..end {
            let mark = self.mark_mut(Place {
                span: place.span,
                offset,
            });
            let covered = Evidence::from_bits(*mark >> COVER_SHIFT).max(evidence);
            *mark = (*mark & !(3 << COVER_SHIFT)) | ((covered as u16) << COVER_SHIFT);
        }

        let span = &mut self.spans[place.span];
        span.owners
            .get_or_insert_with(|| ChunkOwners::new(span_len))
            .set(place.offset, owner);
    }

    pub(super) fn erase_instruction(&mut self, place: Place) {
        let len = self.instruction_len(place);
        let end = (place.offset + len).min(self.spans[place.span].len);

        *self.mark_mut(place) &= !(LEN_MASK | (3 << START_SHIFT) | PER_INSTRUCTION);
        for offset in place.offset + 1..end {
            *self.mark_mut(Place {
                span: place.span,
                offset,
            }) &= !(3 << COVER_SHIFT);
        }
    }
}

fn inner_evidence(mark: u16) -> Evidence {
    Evidence::from_bits(mark >> START_SHIFT).max(Evidence::from_bits(mark >> COVER_SHIFT))
}

fn starts_within(page: &[u16], offset: usize, stop: usize) -> bool {
    page[offset & (PAGE_BYTES - 1)..=(stop - 1) & (PAGE_BYTES - 1)]
        .iter()
        .any(|&mark| Evidence::from_bits(mark >> START_SHIFT) != Evidence::None)
}
