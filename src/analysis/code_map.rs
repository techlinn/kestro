mod pages;

use std::collections::BTreeMap;

use crate::analysis::code_map::pages::Page;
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
    Steps,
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
    | Flag::Steps.bit()
    | Flag::WideMode.bit();

pub(super) const NO_OWNER: u32 = u32::MAX;
pub(super) const MOST_FUNCTIONS: usize = SHARED_CHUNK as usize - 1;
pub(super) const LABEL_OWNER: u32 = SHARED_CHUNK - 1;

const PAGE_BITS: usize = 16;
const PAGE_BYTES: usize = 1 << PAGE_BITS;
const CHUNK_BITS: usize = 4;
const CHUNK_BYTES: usize = 1 << CHUNK_BITS;
const SHARED_CHUNK: u32 = 1 << 31;

struct SpanMarks {
    len: usize,
    pages: Vec<Option<Page>>,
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

    fn chunk_state(&self, offset: usize) -> ChunkState {
        let chunk = self.chunks[offset >> CHUNK_BITS];
        let shared = (chunk != NO_OWNER && chunk & SHARED_CHUNK != 0)
            .then(|| self.shared[(chunk & !SHARED_CHUNK) as usize]);
        ChunkState { chunk, shared }
    }

    fn restore(&mut self, offset: usize, state: ChunkState) {
        self.chunks[offset >> CHUNK_BITS] = state.chunk;
        if let Some(row) = state.shared {
            self.shared[(state.chunk & !SHARED_CHUNK) as usize] = row;
        }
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
    journal: Option<MapJournal>,
    spare: MapJournal,
    flooded: Option<PlaceBits>,
    inline_text: BTreeMap<u64, u64>,
}

pub(super) struct PlaceBits(Vec<Vec<u64>>);

impl PlaceBits {
    pub(super) fn has(&self, place: Place) -> bool {
        self.0[place.span]
            .get(place.offset / 64)
            .is_some_and(|word| word >> (place.offset % 64) & 1 == 1)
    }

    pub(super) fn insert(&mut self, place: Place) -> bool {
        let Some(word) = self.0[place.span].get_mut(place.offset / 64) else {
            return false;
        };
        let bit = 1 << (place.offset % 64);
        let fresh = *word & bit == 0;
        *word |= bit;
        fresh
    }

    pub(super) fn count(&self) -> u64 {
        self.0
            .iter()
            .flatten()
            .map(|word| u64::from(word.count_ones()))
            .sum()
    }
}

#[derive(Default)]
struct MapJournal {
    marks: Vec<(Place, u16)>,
    owners: Vec<(Place, ChunkState)>,
}

#[derive(Clone, Copy)]
struct ChunkState {
    chunk: u32,
    shared: Option<[u32; CHUNK_BYTES]>,
}

impl CodeMap {
    pub(super) fn mark_inline_text(&mut self, start: u64, len: u64) {
        self.inline_text.insert(start, start.saturating_add(len));
    }

    pub(super) fn crosses_text(&self, address: u64, len: usize) -> bool {
        let end = address.saturating_add(u64::try_from(len).unwrap_or_default());
        self.inline_text
            .range(..end)
            .next_back()
            .is_some_and(|(_, &text_end)| text_end > address)
    }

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
        CodeMap {
            spans,
            journal: None,
            spare: MapJournal::default(),
            flooded: None,
            inline_text: BTreeMap::new(),
        }
    }

    pub(super) fn begin_journal(&mut self) {
        let mut journal = std::mem::take(&mut self.spare);
        journal.marks.clear();
        journal.owners.clear();
        self.journal = Some(journal);
    }

    pub(super) fn end_journal(&mut self) {
        if let Some(journal) = self.journal.take() {
            self.spare = journal;
        }
    }

    pub(super) fn undo_journal(&mut self) {
        let Some(journal) = self.journal.take() else {
            return;
        };
        for &(place, mark) in journal.marks.iter().rev() {
            self.update(place, |_| mark);
        }
        for &(place, state) in journal.owners.iter().rev() {
            self.owners_mut(place).restore(place.offset, state);
        }
        self.spare = journal;
    }

    fn owners_mut(&mut self, place: Place) -> &mut ChunkOwners {
        let span = &mut self.spans[place.span];
        let span_len = span.len;
        span.owners
            .get_or_insert_with(|| ChunkOwners::new(span_len))
    }

    pub(super) fn set_owner(&mut self, place: Place, owner: u32) {
        let journaled = self.journal.is_some();
        let owners = self.owners_mut(place);
        if owners.get(place.offset) == owner {
            return;
        }
        let state = journaled.then(|| owners.chunk_state(place.offset));
        owners.set(place.offset, owner);
        if let (Some(journal), Some(state)) = (&mut self.journal, state) {
            journal.owners.push((place, state));
        }
    }

    pub(super) fn clear_owners(&mut self) {
        self.flooded = None;
        for span in &mut self.spans {
            span.owners = None;
        }
    }

    pub(super) fn place_bits(&self) -> PlaceBits {
        PlaceBits(
            self.spans
                .iter()
                .map(|span| {
                    if span.pages.iter().any(Option::is_some) {
                        vec![0; span.len.div_ceil(64)]
                    } else {
                        Vec::new()
                    }
                })
                .collect(),
        )
    }

    pub(super) fn keep_owners_of(&mut self, flooded: PlaceBits) {
        self.flooded = Some(flooded);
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
            let range = (offset & (PAGE_BYTES - 1))..((stop - 1) & (PAGE_BYTES - 1)) + 1;
            let page = span.pages[offset >> PAGE_BITS].as_ref();
            if page.is_some_and(|page| page.any_in(range, is_start)) {
                return true;
            }
            offset = stop;
        }
        false
    }

    pub(super) fn owned_code(
        &self,
        image: &Image,
        entries: &[u64],
        walked: &[u64],
    ) -> Vec<OwnedCode> {
        let mut sorted = walked.to_vec();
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
            for (page_index, page) in pages.filter_map(|(at, page)| Some((at, page.as_ref()?))) {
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
        page: &Page,
        owned: &mut [OwnedCode],
    ) {
        let len = self.spans[span].len - first;
        let visit = |step: usize, mark: u16| {
            let id = self.owner(Place {
                span,
                offset: first + step,
            });
            let Some(code) = owned.get_mut(id as usize) else {
                return;
            };
            let len = u64::from(mark & LEN_MASK);
            let address = start + step as u64;
            code.bytes += len;
            if (code.start..code.limit).contains(&address) {
                code.end = code.end.max(address + len);
            }
        };
        page.each_matching(len, (is_start, visit));
    }

    pub(super) fn marks(&self, place: Place) -> Marks {
        Marks(self.mark(place))
    }

    pub(super) fn marks_at(&self, image: &Image, address: u64) -> Marks {
        Marks(self.mark_at(image, address))
    }

    #[inline]
    fn mark(&self, place: Place) -> u16 {
        let span = &self.spans[place.span];
        match span.pages.get(place.offset >> PAGE_BITS) {
            Some(Some(page)) => page.get(page_index_of(place.offset)),
            _ => 0,
        }
    }

    fn mark_at(&self, image: &Image, address: u64) -> u16 {
        Place::at(image, address).map_or(0, |place| self.mark(place))
    }

    #[inline]
    fn update(&mut self, place: Place, change: impl FnOnce(u16) -> u16) {
        let span = &mut self.spans[place.span];
        let page_index = place.offset >> PAGE_BITS;
        let Some(page) = page_slot(&mut span.pages[page_index]) else {
            return;
        };
        let index = page_index_of(place.offset);
        let old = page.get(index);
        let new = change(old);
        if new == old {
            return;
        }
        page.put(index, new);
        if let Some(journal) = &mut self.journal {
            journal.marks.push((place, old));
        }
    }

    pub(super) fn owner(&self, place: Place) -> u32 {
        if self
            .flooded
            .as_ref()
            .is_some_and(|flooded| !flooded.has(place))
        {
            return NO_OWNER;
        }
        self.spans[place.span]
            .owners
            .as_ref()
            .map_or(NO_OWNER, |owners| owners.get(place.offset))
    }

    pub(super) fn set(&mut self, place: Place, flag: Flag) {
        let span = &mut self.spans[place.span];
        let Some(page) = page_slot(&mut span.pages[place.offset >> PAGE_BITS]) else {
            return;
        };
        let index = page_index_of(place.offset);
        let changed = page.set_flag(index, flag.bit());
        if let (Some(old), Some(journal)) = (changed, &mut self.journal) {
            journal.marks.push((place, old));
        }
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
            let mark = self.mark(start);
            is_start(mark) && start.offset + usize::from(mark & LEN_MASK) == place.offset
        })
    }

    pub(super) fn instruction_containing(&self, place: Place) -> Option<Place> {
        let earliest = place.offset.saturating_sub(14);
        let starts = (earliest..=place.offset).rev().map(|offset| Place {
            span: place.span,
            offset,
        });
        starts.into_iter().find(|&start| {
            let mark = self.mark(start);
            is_start(mark) && start.offset + usize::from(mark & LEN_MASK) > place.offset
        })
    }

    pub(super) fn strongest_overlap(&self, place: Place, len: usize) -> Evidence {
        let end = (place.offset + len).min(self.spans[place.span].len);
        let covering = Evidence::from_bits(self.mark(place) >> COVER_SHIFT);
        let mut strongest = covering;
        let mut offset = place.offset + 1;
        while offset < end {
            let stop = end.min(((offset >> PAGE_BITS) + 1) << PAGE_BITS);
            if let Some(Some(page)) = self.spans[place.span].pages.get(offset >> PAGE_BITS) {
                let inner = (offset..stop).map(|at| inner_evidence(page.get(page_index_of(at))));
                strongest = strongest.max(inner.max().unwrap_or(Evidence::None));
            }
            offset = stop;
        }
        strongest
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

        self.update(place, |start| {
            (start & !(LEN_MASK | (3 << START_SHIFT))) | start_bits
        });
        self.update_run(place.span, place.offset + 1..end, |mark| {
            let covered = Evidence::from_bits(mark >> COVER_SHIFT).max(evidence);
            (mark & !(3 << COVER_SHIFT)) | ((covered as u16) << COVER_SHIFT)
        });

        self.set_owner(place, owner);
    }

    pub(super) fn erase_instruction(&mut self, place: Place) {
        let len = self.instruction_len(place);
        let end = (place.offset + len).min(self.spans[place.span].len);

        self.update(place, |mark| {
            mark & !(LEN_MASK | (3 << START_SHIFT) | PER_INSTRUCTION)
        });
        self.update_run(place.span, place.offset + 1..end, |mark| {
            mark & !(3 << COVER_SHIFT)
        });
    }

    fn update_run(
        &mut self,
        span: usize,
        run: std::ops::Range<usize>,
        change: impl Fn(u16) -> u16,
    ) {
        let mut offset = run.start;
        while offset < run.end {
            let page_index = offset >> PAGE_BITS;
            let stop = run.end.min((page_index + 1) << PAGE_BITS);
            if let Some(page) = page_slot(&mut self.spans[span].pages[page_index]) {
                let journal = self.journal.as_mut();
                change_page(page, journal, (span, offset..stop), &change);
            }
            offset = stop;
        }
    }
}

fn page_slot(slot: &mut Option<Page>) -> Option<&mut Page> {
    if slot.is_none() {
        *slot = Some(Page::new());
    }
    slot.as_mut()
}

fn change_page(
    page: &mut Page,
    mut journal: Option<&mut MapJournal>,
    (span, run): (usize, std::ops::Range<usize>),
    change: &impl Fn(u16) -> u16,
) {
    for offset in run {
        let index = page_index_of(offset);
        let old = page.get(index);
        let new = change(old);
        if new == old {
            continue;
        }
        page.put(index, new);
        if let Some(journal) = journal.as_deref_mut() {
            journal.marks.push((Place { span, offset }, old));
        }
    }
}

fn inner_evidence(mark: u16) -> Evidence {
    Evidence::from_bits(mark >> START_SHIFT).max(Evidence::from_bits(mark >> COVER_SHIFT))
}

fn page_index_of(offset: usize) -> u16 {
    u16::try_from(offset & (PAGE_BYTES - 1)).unwrap_or(0)
}

fn is_start(mark: u16) -> bool {
    Evidence::from_bits(mark >> START_SHIFT) != Evidence::None
}
