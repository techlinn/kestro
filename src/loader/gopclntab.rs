use std::collections::HashSet;

use crate::loader::program::{Program, RANK_RECOVERED};

const MOST_FUNCTIONS: usize = 2_000_000;
const FEWEST_FUNCTIONS: usize = 16;
const CHECKED_ENTRIES: usize = 16;
const LONGEST_NAME: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Go118,
    Go116,
    Go12,
}

struct Table<'a> {
    file: &'a [u8],
    start: usize,
    word: usize,
    layout: Layout,
    count: usize,
    text: u64,
    names: usize,
    functions: usize,
}

pub(super) fn read(program: &mut Program) {
    let image = &program.image;
    let runs = |entry: u64| image.is_executable(entry);
    let regions = image.regions();
    let text = regions
        .iter()
        .find(|region| region.name == ".text")
        .or_else(|| regions.iter().find(|region| region.executable))
        .map_or(0, |region| region.start);
    let found: Vec<(u64, u64, String)> = match find(image.file(), text, &runs) {
        Some(table) => table.functions().collect(),
        None => return,
    };
    let named: HashSet<u64> = program
        .symbols
        .iter()
        .filter(|symbol| symbol.is_function)
        .map(|symbol| symbol.address)
        .collect();
    for (address, size, name) in found {
        if !named.contains(&address) {
            program.add_ranked_symbol(address, &name, (true, Some(size)), RANK_RECOVERED);
        }
    }
}

fn layouts(magic: u32) -> &'static [Layout] {
    match magic {
        0xffff_fff0 | 0xffff_fff1 => &[Layout::Go118],
        0xffff_fffa => &[Layout::Go116],
        0xffff_fffb => &[Layout::Go12],
        _ => &[Layout::Go118, Layout::Go116, Layout::Go12],
    }
}

fn find<'a>(file: &'a [u8], text: u64, runs: &dyn Fn(u64) -> bool) -> Option<Table<'a>> {
    let candidates = (0..file.len().saturating_sub(8))
        .step_by(4)
        .filter(|&start| {
            matches!(
                file.get(start + 4..start + 8),
                Some([0, 0, 1 | 2 | 4, 4 | 8])
            )
        });
    candidates
        .flat_map(|start| {
            let magic = read_u32(file, start).unwrap_or(0);
            layouts(magic).iter().map(move |&layout| (start, layout))
        })
        .find_map(|(start, layout)| {
            Table::at(file, start, layout, text).filter(|table| table.runs_code(runs))
        })
}

fn read_u32(file: &[u8], at: usize) -> Option<u32> {
    let bytes = file.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn read_word(file: &[u8], at: usize, word: usize) -> Option<u64> {
    if word == 4 {
        return read_u32(file, at).map(u64::from);
    }
    let bytes = file.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

impl<'a> Table<'a> {
    fn at(file: &'a [u8], start: usize, layout: Layout, fallback: u64) -> Option<Table<'a>> {
        let word = usize::from(*file.get(start + 7)?);
        let field = |index: usize| {
            read_word(file, start + 8 + index * word, word)
                .and_then(|value| usize::try_from(value).ok())
        };
        let count = field(0)?;
        if !(FEWEST_FUNCTIONS..=MOST_FUNCTIONS).contains(&count) || count > file.len() / 8 {
            return None;
        }
        let (text, names, functions) = match layout {
            Layout::Go118 => {
                let text = u64::try_from(field(2)?).ok()?;
                let text = if text == 0 { fallback } else { text };
                (text, field(3)?, field(7)?)
            }
            Layout::Go116 => (0, field(2)?, field(6)?),
            Layout::Go12 => (0, 0, 8 + word),
        };
        let table = Table {
            file,
            start,
            word,
            layout,
            count,
            text,
            names,
            functions,
        };
        table.plausible().then_some(table)
    }

    fn entry_size(&self) -> usize {
        if self.layout == Layout::Go118 {
            8
        } else {
            2 * self.word
        }
    }

    fn row(&self, index: usize) -> Option<(u64, usize)> {
        let at = self
            .start
            .checked_add(self.functions)?
            .checked_add(index.checked_mul(self.entry_size())?)?;
        if self.layout == Layout::Go118 {
            let entry = u64::from(read_u32(self.file, at)?);
            let offset = usize::try_from(read_u32(self.file, at + 4)?).ok()?;
            return Some((self.text.checked_add(entry)?, offset));
        }
        let entry = read_word(self.file, at, self.word)?;
        let offset = usize::try_from(read_word(self.file, at + self.word, self.word)?).ok()?;
        Some((entry, offset))
    }

    fn function_record(&self, offset: usize) -> usize {
        match self.layout {
            Layout::Go12 => self.start + offset,
            _ => self.start + self.functions + offset,
        }
    }

    fn record(&self, index: usize) -> Option<(u64, String)> {
        let (entry, offset) = self.row(index)?;
        let record = self.function_record(offset);
        let (own_entry, name_at) = match self.layout {
            Layout::Go118 => (
                self.text
                    .checked_add(u64::from(read_u32(self.file, record)?))?,
                record + 4,
            ),
            _ => (read_word(self.file, record, self.word)?, record + self.word),
        };
        if own_entry != entry {
            return None;
        }
        let name_offset = usize::try_from(read_u32(self.file, name_at)?).ok()?;
        let name = self.name(name_offset)?;
        Some((entry, name))
    }

    fn name(&self, offset: usize) -> Option<String> {
        let at = self.start.checked_add(self.names)?.checked_add(offset)?;
        let rest = self.file.get(at..)?;
        let len = rest.iter().take(LONGEST_NAME).position(|&byte| byte == 0)?;
        let bytes = rest.get(..len)?;
        let printable = !bytes.is_empty() && bytes.iter().all(|byte| (0x21..0x7f).contains(byte));
        printable.then(|| String::from_utf8_lossy(bytes).into_owned())
    }

    fn runs_code(&self, runs: &dyn Fn(u64) -> bool) -> bool {
        self.row(0).is_some_and(|(entry, _)| runs(entry))
    }

    fn plausible(&self) -> bool {
        let last = self.count - 1;
        let checked = (0..self.count.min(CHECKED_ENTRIES)).chain([last]);
        let mut previous = None;
        for index in checked {
            let Some((entry, _)) = self.record(index) else {
                return false;
            };
            if previous.is_some_and(|before| before >= entry) {
                return false;
            }
            previous = Some(entry);
        }
        true
    }

    fn functions(&self) -> impl Iterator<Item = (u64, u64, String)> + '_ {
        (0..self.count).filter_map(|index| {
            let (entry, name) = self.record(index)?;
            let (end, _) = self.row(index + 1)?;
            let size = end.checked_sub(entry).filter(|size| *size > 0)?;
            Some((entry, size, name))
        })
    }
}
