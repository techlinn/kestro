const PAGE_BYTES: usize = 1 << 16;

pub(super) struct Page {
    marks: Box<[u16]>,
}

impl Page {
    pub(super) fn new() -> Self {
        Page {
            marks: vec![0; PAGE_BYTES].into_boxed_slice(),
        }
    }

    #[inline]
    pub(super) fn get(&self, index: u16) -> u16 {
        self.marks[usize::from(index)]
    }

    #[inline]
    pub(super) fn put(&mut self, index: u16, value: u16) {
        self.marks[usize::from(index)] = value;
    }

    #[inline]
    pub(super) fn set_flag(&mut self, index: u16, bit: u16) -> Option<u16> {
        let old = self.get(index);
        if old & bit != 0 {
            return None;
        }
        self.put(index, old | bit);
        Some(old)
    }

    pub(super) fn any_in(&self, range: std::ops::Range<usize>, test: impl Fn(u16) -> bool) -> bool {
        self.marks[range].iter().any(|&mark| test(mark))
    }

    pub(super) fn each_matching(
        &self,
        len: usize,
        (test, mut visit): (impl Fn(u16) -> bool, impl FnMut(usize, u16)),
    ) {
        let marks = self.marks.iter().take(len.min(PAGE_BYTES)).enumerate();
        for (index, &mark) in marks.filter(|entry| test(*entry.1)) {
            visit(index, mark);
        }
    }
}
