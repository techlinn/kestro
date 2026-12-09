use std::collections::BTreeMap;

use crate::analysis::Disassembly;
use crate::output::tokens::{CYAN, DIM, RESET};

const LANES: usize = 6;
const LONGEST_SCAN: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArrowStyle {
    Off,
    Ascii,
    Color,
    Unicode,
}

struct Span {
    low: u64,
    high: u64,
    from: u64,
    to: u64,
    lane: Option<usize>,
}

struct Glyphs {
    top: char,
    bottom: char,
    down: char,
    up: char,
    across: char,
    head: char,
    tail: char,
    over: char,
}

const ASCII: Glyphs = Glyphs {
    top: '+',
    bottom: '+',
    down: '|',
    up: ':',
    across: '-',
    head: '>',
    tail: '-',
    over: '*',
};

const UNICODE: Glyphs = Glyphs {
    top: '╭',
    bottom: '╰',
    down: '│',
    up: '┆',
    across: '─',
    head: '▶',
    tail: '─',
    over: '*',
};

pub(super) struct Arrows {
    spans: Vec<Span>,
    reach: Vec<u64>,
    glyphs: &'static Glyphs,
    colored: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cell {
    Empty,
    Line(bool),
    Corner(bool, bool),
    Across(bool),
}

fn free(lane: &BTreeMap<u64, u64>, low: u64, high: u64) -> bool {
    lane.range(..=high)
        .next_back()
        .is_none_or(|(_, &end)| end < low)
}

fn assign(spans: &mut [Span]) {
    let mut order: Vec<usize> = (0..spans.len()).collect();
    order.sort_by_key(|&index| (spans[index].high - spans[index].low, spans[index].low));
    let mut lanes: Vec<BTreeMap<u64, u64>> = (0..LANES).map(|_| BTreeMap::new()).collect();
    for index in order {
        let (low, high) = (spans[index].low, spans[index].high);
        let found = lanes.iter().position(|lane| free(lane, low, high));
        if let Some(lane) = found {
            lanes[lane].insert(low, high);
        }
        spans[index].lane = found;
    }
}

fn mark(cells: &mut [Cell; LANES], column: usize, span: &Span, address: u64) {
    let back = span.to < span.from;
    if address != span.from && address != span.to {
        if cells[column] == Cell::Empty {
            cells[column] = Cell::Line(back);
        }
        return;
    }
    cells[column] = Cell::Corner(address == span.low, back);
    let inner = cells[column + 1..].iter_mut();
    for cell in inner.filter(|cell| !matches!(cell, Cell::Corner(..))) {
        *cell = Cell::Across(back);
    }
}

impl Arrows {
    pub(super) fn new(disassembly: &Disassembly<'_>, style: ArrowStyle, colored: bool) -> Self {
        let mut spans: Vec<Span> = disassembly
            .inner_jumps()
            .into_iter()
            .filter(|&(from, to)| from != to)
            .map(|(from, to)| Span {
                low: from.min(to),
                high: from.max(to),
                from,
                to,
                lane: None,
            })
            .collect();
        assign(&mut spans);
        spans.sort_unstable_by_key(|span| (span.low, span.high));
        let reach = spans
            .iter()
            .scan(0, |most, span| {
                *most = span.high.max(*most);
                Some(*most)
            })
            .collect();
        Arrows {
            spans,
            reach,
            glyphs: if style == ArrowStyle::Unicode {
                &UNICODE
            } else {
                &ASCII
            },
            colored: colored && style == ArrowStyle::Color,
        }
    }

    fn active(&self, address: u64) -> impl Iterator<Item = &Span> {
        let after = self.spans.partition_point(|span| span.low <= address);
        let first = after.saturating_sub(LONGEST_SCAN);
        let start = (first..after)
            .rev()
            .take_while(|&index| self.reach[index] >= address)
            .last()
            .unwrap_or(after);
        self.spans[start..after]
            .iter()
            .filter(move |span| span.high >= address)
    }

    pub(super) fn gutter(&self, address: u64, out: &mut String) {
        let mut cells = [Cell::Empty; LANES];
        let (mut head, mut tail, mut over) = (false, false, false);
        for span in self.active(address) {
            let ends = address == span.from || address == span.to;
            head |= address == span.to;
            tail |= address == span.from;
            match span.lane {
                None => over |= ends,
                Some(lane) => mark(&mut cells, LANES - 1 - lane, span, address),
            }
        }
        self.write(out, (&cells, over), (head, tail));
    }

    pub(super) fn through(&self, address: u64) -> String {
        let mut cells = [Cell::Empty; LANES];
        for span in self.active(address).filter(|span| span.low < address) {
            if let Some(lane) = span.lane {
                cells[LANES - 1 - lane] = Cell::Line(span.to < span.from);
            }
        }
        let mut out = String::new();
        let plain = Arrows {
            spans: Vec::new(),
            reach: Vec::new(),
            glyphs: self.glyphs,
            colored: false,
        };
        plain.write(&mut out, (&cells, false), (false, false));
        out
    }

    fn write(&self, out: &mut String, (cells, over): (&[Cell], bool), (head, tail): (bool, bool)) {
        let glyphs = self.glyphs;
        out.push(if over { glyphs.over } else { ' ' });
        let reaching = cells
            .iter()
            .any(|cell| matches!(cell, Cell::Corner(..) | Cell::Across(_)));
        for &cell in cells {
            let (glyph, back) = match cell {
                Cell::Empty => (' ', false),
                Cell::Line(back) => (if back { glyphs.up } else { glyphs.down }, back),
                Cell::Corner(top, back) => (if top { glyphs.top } else { glyphs.bottom }, back),
                Cell::Across(back) => (glyphs.across, back),
            };
            self.put(out, glyph, back);
        }
        let end = match (head, tail && reaching) {
            (true, _) => glyphs.head,
            (false, true) => glyphs.tail,
            _ => ' ',
        };
        self.put(out, end, false);
        out.push(' ');
    }

    fn put(&self, out: &mut String, glyph: char, back: bool) {
        if !self.colored || glyph == ' ' {
            out.push(glyph);
            return;
        }
        out.push_str(if back { CYAN } else { DIM });
        out.push(glyph);
        out.push_str(RESET);
    }
}
