const BUCKETS: usize = 1 << 16;

pub(crate) struct Piece<'a> {
    pub(crate) address: u64,
    pub(crate) flat: u32,
    pub(crate) bytes: &'a [u8],
}

pub(crate) struct PairIndex<'a> {
    starts: Vec<u32>,
    positions: Vec<u32>,
    pieces: Vec<Piece<'a>>,
}

impl<'a> PairIndex<'a> {
    pub(crate) fn new(slices: &[(u64, &'a [u8])]) -> Option<Self> {
        let mut pieces = Vec::with_capacity(slices.len());
        let mut flat = 0u32;
        for &(address, bytes) in slices {
            pieces.push(Piece {
                address,
                flat,
                bytes,
            });
            flat = flat.checked_add(u32::try_from(bytes.len()).ok()?)?;
        }
        let mut counts = vec![0u32; BUCKETS + 1];
        for piece in &pieces {
            for pair in piece.bytes.windows(2) {
                counts[bucket(pair[0], pair[1]) + 1] += 1;
            }
        }
        for index in 1..counts.len() {
            counts[index] += counts[index - 1];
        }
        let total = usize::try_from(counts[BUCKETS]).ok()?;
        let mut positions = vec![0u32; total];
        let mut next = counts.clone();
        for piece in &pieces {
            for (offset, pair) in (0u32..).zip(piece.bytes.windows(2)) {
                let slot = &mut next[bucket(pair[0], pair[1])];
                positions[usize::try_from(*slot).ok()?] = piece.flat + offset;
                *slot += 1;
            }
        }
        Some(PairIndex {
            starts: counts,
            positions,
            pieces,
        })
    }

    pub(crate) fn positions(&self, first: u8, second: u8) -> &[u32] {
        let index = bucket(first, second);
        let start = usize::try_from(self.starts[index]).unwrap_or(0);
        let end = usize::try_from(self.starts[index + 1]).unwrap_or(0);
        self.positions.get(start..end).unwrap_or_default()
    }

    fn piece(&self, flat: u32) -> Option<&Piece<'a>> {
        let after = self.pieces.partition_point(|piece| piece.flat <= flat);
        self.pieces.get(after.checked_sub(1)?)
    }

    pub(crate) fn window(&self, flat: u32, len: usize) -> Option<&'a [u8]> {
        let piece = self.piece(flat)?;
        let offset = usize::try_from(flat - piece.flat).ok()?;
        piece.bytes.get(offset..offset.checked_add(len)?)
    }

    pub(crate) fn address(&self, flat: u32) -> Option<u64> {
        let piece = self.piece(flat)?;
        Some(piece.address + u64::from(flat - piece.flat))
    }
}

fn bucket(first: u8, second: u8) -> usize {
    usize::from(first) << 8 | usize::from(second)
}
