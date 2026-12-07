use crate::analysis::code_map::common_marks::COMMON_MARKS;

const PAGE_BYTES: usize = 1 << 16;
const CODES: usize = 1 << 8;
const MARKS: usize = 1 << 16;
const FLAGS: usize = 8;
const ESCAPE: u8 = u8::MAX;
const SHARED: u8 = 224;
const MOST_LOCAL: usize = 31;
const MOST_ESCAPED: usize = 1024;

pub(super) struct Palette {
    values: [u16; CODES],
    codes: Box<[u8]>,
    with_flag: Box<[[u8; CODES]; FLAGS]>,
}

pub(super) struct Page {
    codes: Box<[u8; PAGE_BYTES]>,
    local: Vec<u16>,
    escaped: Vec<(u16, u16)>,
    wide: Option<Box<[u16]>>,
}

impl Palette {
    pub(super) fn new() -> Self {
        let mut codes = vec![ESCAPE; MARKS].into_boxed_slice();
        let mut values = [0; CODES];
        for (code, &value) in (0..SHARED).zip(COMMON_MARKS.iter()) {
            values[usize::from(code)] = value;
            codes[usize::from(value)] = code;
        }
        Palette {
            values,
            codes,
            with_flag: Box::new([[0; CODES]; FLAGS]),
        }
    }

    #[inline]
    fn code_of(&self, value: u16) -> u8 {
        self.codes[usize::from(value)]
    }
}

impl Page {
    pub(super) fn new() -> Option<Self> {
        let codes = vec![0u8; PAGE_BYTES].into_boxed_slice().try_into().ok()?;
        Some(Page {
            codes,
            local: Vec::new(),
            escaped: Vec::new(),
            wide: None,
        })
    }

    #[inline]
    pub(super) fn get(&self, palette: &Palette, index: u16) -> u16 {
        let code = self.codes[usize::from(index)];
        if code < SHARED {
            return palette.values[usize::from(code)];
        }
        self.uncommon(code, index)
    }

    #[cold]
    fn uncommon(&self, code: u8, index: u16) -> u16 {
        if code != ESCAPE {
            return self
                .local
                .get(usize::from(code - SHARED))
                .copied()
                .unwrap_or(0);
        }
        if let Some(wide) = &self.wide {
            return wide[usize::from(index)];
        }
        let found = self.escaped.binary_search_by_key(&index, |entry| entry.0);
        found.map_or(0, |at| self.escaped[at].1)
    }

    #[inline]
    pub(super) fn put(&mut self, palette: &mut Palette, index: u16, value: u16) {
        let code = palette.code_of(value);
        if code != ESCAPE && self.codes[usize::from(index)] != ESCAPE {
            self.codes[usize::from(index)] = code;
            return;
        }
        self.put_uncommon(palette, index, (value, code));
    }

    #[cold]
    fn put_uncommon(&mut self, palette: &Palette, index: u16, (value, shared): (u16, u8)) {
        if let Some(wide) = &mut self.wide {
            wide[usize::from(index)] = value;
            return;
        }
        let code = match shared {
            ESCAPE => self.local_code(value),
            code => code,
        };
        let slot = self.escaped.binary_search_by_key(&index, |entry| entry.0);
        match (code == ESCAPE, slot) {
            (false, Ok(at)) => {
                self.escaped.remove(at);
            }
            (false, Err(_)) => {}
            (true, Ok(at)) => self.escaped[at].1 = value,
            (true, Err(at)) => self.escaped.insert(at, (index, value)),
        }
        self.codes[usize::from(index)] = code;
        if self.escaped.len() > MOST_ESCAPED {
            self.widen(palette);
        }
    }

    fn local_code(&mut self, value: u16) -> u8 {
        let position = match self.local.iter().position(|&known| known == value) {
            Some(position) => position,
            None if self.local.len() < MOST_LOCAL => {
                self.local.push(value);
                self.local.len() - 1
            }
            None => return ESCAPE,
        };
        u8::try_from(position).map_or(ESCAPE, |position| SHARED + position)
    }

    fn widen(&mut self, palette: &Palette) {
        let wide: Box<[u16]> = (0..=u16::MAX)
            .map(|index| self.get(palette, index))
            .collect();
        self.codes.fill(ESCAPE);
        self.local = Vec::new();
        self.escaped = Vec::new();
        self.wide = Some(wide);
    }

    #[inline]
    pub(super) fn set_flag(
        &mut self,
        palette: &mut Palette,
        index: u16,
        (flag, bit): (usize, u16),
    ) -> Option<u16> {
        let code = self.codes[usize::from(index)];
        let old = self.get(palette, index);
        if old & bit != 0 {
            return None;
        }
        let known = match code {
            code if code < SHARED => palette.with_flag[flag % FLAGS][usize::from(code)],
            _ => 0,
        };
        if known != 0 {
            self.codes[usize::from(index)] = known - 1;
            return Some(old);
        }
        self.put(palette, index, old | bit);
        let next = self.codes[usize::from(index)];
        if code < SHARED && next < SHARED {
            palette.with_flag[flag % FLAGS][usize::from(code)] = next + 1;
        }
        Some(old)
    }

    fn chosen(&self, palette: &Palette, test: impl Fn(u16) -> bool) -> [bool; CODES] {
        let mut chosen = [false; CODES];
        let shared = palette.values.iter().take(usize::from(SHARED));
        let local = self.local.iter();
        let codes = (0..usize::from(SHARED))
            .zip(shared)
            .chain((usize::from(SHARED)..).zip(local));
        for (code, &value) in codes {
            chosen[code] = test(value);
        }
        chosen
    }

    pub(super) fn any_in(
        &self,
        palette: &Palette,
        range: std::ops::Range<usize>,
        test: impl Fn(u16) -> bool,
    ) -> bool {
        let chosen = self.chosen(palette, &test);
        self.codes[range.clone()]
            .iter()
            .zip(range)
            .any(|(&code, index)| match code {
                ESCAPE => test(self.uncommon(code, u16::try_from(index).unwrap_or(0))),
                code => chosen[usize::from(code)],
            })
    }

    pub(super) fn each_matching(
        &self,
        palette: &Palette,
        len: usize,
        (test, mut visit): (impl Fn(u16) -> bool, impl FnMut(usize, u16)),
    ) {
        let chosen = self.chosen(palette, &test);
        let wanted = |code: u8| code == ESCAPE || chosen[usize::from(code)];
        let codes = self.codes.iter().take(len.min(PAGE_BYTES)).enumerate();
        for (index, _) in codes.filter(|entry| wanted(*entry.1)) {
            let mark = self.get(palette, u16::try_from(index).unwrap_or(0));
            if test(mark) {
                visit(index, mark);
            }
        }
    }
}
