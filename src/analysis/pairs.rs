use std::ops::Range;

use crate::loader::Image;

const WINDOW: u64 = 1 << 32;

pub(super) struct Pairs {
    base: Option<u64>,
    packed: Vec<u64>,
    far: Vec<(u64, u64)>,
}

pub(super) type PairMarks = (usize, usize);

pub(super) struct Sorted<'p> {
    pairs: &'p Pairs,
    packed: Range<usize>,
    far: Range<usize>,
}

fn offset(base: u64, address: u64) -> Option<u64> {
    address.checked_sub(base).filter(|&offset| offset < WINDOW)
}

impl Pairs {
    pub(super) fn new(image: &Image) -> Self {
        let start = image.spans().first().map_or(image.base, |span| span.start);
        let fits = image.mapped_end().saturating_sub(start) <= WINDOW;
        Pairs {
            base: fits.then_some(start),
            packed: Vec::new(),
            far: Vec::new(),
        }
    }

    pub(super) fn empty_like(&self) -> Self {
        Pairs {
            base: self.base,
            packed: Vec::new(),
            far: Vec::new(),
        }
    }

    fn pack(&self, first: u64, second: u64) -> Option<u64> {
        let base = self.base?;
        Some(offset(base, first)? << 32 | offset(base, second)?)
    }

    fn unpack(&self, value: u64) -> (u64, u64) {
        let base = self.base.unwrap_or_default();
        (base + (value >> 32), base + (value & (WINDOW - 1)))
    }

    pub(super) fn push(&mut self, first: u64, second: u64) {
        match self.pack(first, second) {
            Some(value) => self.packed.push(value),
            None => self.far.push((first, second)),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.packed.len() + self.far.len()
    }

    pub(super) fn marks(&self) -> PairMarks {
        (self.packed.len(), self.far.len())
    }

    pub(super) fn truncate(&mut self, (packed, far): PairMarks) {
        self.packed.truncate(packed);
        self.far.truncate(far);
    }

    pub(super) fn settle(&mut self) {
        self.packed.sort_unstable();
        self.packed.dedup();
        self.far.sort_unstable();
        self.far.dedup();
    }

    pub(super) fn shrink(&mut self) {
        self.packed.shrink_to_fit();
        self.far.shrink_to_fit();
    }

    pub(super) fn retain(&mut self, keep: impl Fn(u64, u64) -> bool) {
        let base = self.base.unwrap_or_default();
        self.packed
            .retain(|&value| keep(base + (value >> 32), base + (value & (WINDOW - 1))));
        self.far.retain(|&(first, second)| keep(first, second));
    }

    pub(super) fn absorb(&mut self, other: &Pairs) {
        if other.len() == 0 {
            return;
        }
        for (first, second) in other.iter() {
            self.push(first, second);
        }
        self.settle();
        self.shrink();
    }

    pub(super) fn iter(&self) -> Sorted<'_> {
        Sorted {
            pairs: self,
            packed: 0..self.packed.len(),
            far: 0..self.far.len(),
        }
    }

    pub(super) fn with_first(&self, first: u64) -> Sorted<'_> {
        let packed = match self.base.and_then(|base| offset(base, first)) {
            Some(key) => {
                let start = self.packed.partition_point(|&value| value >> 32 < key);
                let end = self.packed.partition_point(|&value| value >> 32 <= key);
                start..end
            }
            None => 0..0,
        };
        let start = self.far.partition_point(|pair| pair.0 < first);
        let end = self.far.partition_point(|pair| pair.0 <= first);
        Sorted {
            pairs: self,
            packed,
            far: start..end,
        }
    }
}

impl Iterator for Sorted<'_> {
    type Item = (u64, u64);

    fn next(&mut self) -> Option<(u64, u64)> {
        let near = self
            .pairs
            .packed
            .get(self.packed.start)
            .filter(|_| !self.packed.is_empty())
            .map(|&value| self.pairs.unpack(value));
        let far = self
            .pairs
            .far
            .get(self.far.start)
            .filter(|_| !self.far.is_empty())
            .copied();
        match (near, far) {
            (Some(near), Some(far)) if far < near => {
                self.far.start += 1;
                Some(far)
            }
            (Some(near), _) => {
                self.packed.start += 1;
                Some(near)
            }
            (None, Some(far)) => {
                self.far.start += 1;
                Some(far)
            }
            (None, None) => None,
        }
    }
}
