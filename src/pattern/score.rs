const MARGIN_BITS: f64 = 16.0;

pub(crate) struct Frequencies {
    counts: [u64; 256],
    total: u64,
}

impl Frequencies {
    pub(crate) fn of(slices: &[(u64, &[u8])]) -> Self {
        let mut counts = [0u64; 256];
        for &(_, bytes) in slices {
            for &byte in bytes {
                counts[usize::from(byte)] += 1;
            }
        }
        let total = counts.iter().sum();
        Frequencies { counts, total }
    }

    pub(crate) fn information(&self, bytes: &[(u8, u8)]) -> f64 {
        bytes
            .iter()
            .filter(|&&(_, mask)| mask != 0)
            .map(|&(value, mask)| self.byte_information(value, mask))
            .sum()
    }

    fn byte_information(&self, value: u8, mask: u8) -> f64 {
        let matching: u64 = (0..=u8::MAX)
            .filter(|byte| byte & mask == value & mask)
            .map(|byte| self.counts[usize::from(byte)])
            .sum();
        let share = real(matching.max(1)) / real(self.total.max(1));
        -share.log2()
    }

    pub(crate) fn needed(&self) -> f64 {
        real(self.total.max(2)).log2() + MARGIN_BITS
    }

    pub(crate) fn chance_matches(&self, information: f64) -> f64 {
        real(self.total) * (-information).exp2()
    }

    pub(crate) fn describe(&self, bytes: &[(u8, u8)]) -> String {
        let information = self.information(bytes);
        let verdict = if information >= self.needed() {
            "strong enough"
        } else {
            "weak"
        };
        format!(
            "information {information:.1} bits, {verdict}: {:.1} are needed for {} bytes of code, and {:.2e} matches are expected by chance",
            self.needed(),
            self.total,
            self.chance_matches(information)
        )
    }
}

fn real(count: u64) -> f64 {
    f64::from(u32::try_from(count).unwrap_or(u32::MAX))
}
