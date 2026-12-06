const PAGE_SHIFT: u32 = 12;
const NONE: u32 = u32::MAX;
const SPARE_PAGES: usize = 4096;

pub(super) struct PageIndex {
    first_page: u64,
    before_page: Vec<u32>,
    starts: Vec<u64>,
}

impl PageIndex {
    pub(super) fn build(starts: Vec<u64>, file_len: usize) -> Option<Self> {
        let first_page = starts.first()? >> PAGE_SHIFT;
        let pages = usize::try_from((starts.last()? >> PAGE_SHIFT) - first_page).ok()? + 1;
        let sorted = starts.windows(2).all(|pair| pair[0] <= pair[1]);
        let affordable = pages <= (file_len >> 10).saturating_add(SPARE_PAGES);
        if !sorted || !affordable || u32::try_from(starts.len()).is_err() {
            return None;
        }
        let mut before_page = Vec::with_capacity(pages);
        let mut next = 0usize;
        for page in 0..pages as u64 {
            let page_start = (first_page + page) << PAGE_SHIFT;
            next += starts[next..]
                .iter()
                .take_while(|&&start| start <= page_start)
                .count();
            let last = next
                .checked_sub(1)
                .and_then(|last| u32::try_from(last).ok());
            before_page.push(last.unwrap_or(NONE));
        }
        Some(PageIndex {
            first_page,
            before_page,
            starts,
        })
    }

    pub(super) fn last_start_at_or_before(&self, address: u64) -> Option<usize> {
        let page = (address >> PAGE_SHIFT).checked_sub(self.first_page)?;
        let slot = usize::try_from(page)
            .ok()
            .and_then(|page| self.before_page.get(page));
        let Some(&slot) = slot else {
            return self.starts.len().checked_sub(1);
        };
        let mut next = if slot == NONE { 0 } else { slot as usize + 1 };
        while self.starts.get(next).is_some_and(|&start| start <= address) {
            next += 1;
        }
        next.checked_sub(1)
    }
}
