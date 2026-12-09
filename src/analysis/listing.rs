use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};

use crate::analysis::Disassembly;
use crate::analysis::code_map::{Evidence, Flag, Marks, NO_OWNER, Place};
use crate::analysis::decoder::InstructionDecoding;
use crate::analysis::flow::Note;
use crate::analysis::junk::{GapKind, JunkSearch};
use crate::analysis::names::Label;
use crate::loader::{Bitness, string_at};

const BYTES_PER_ROW: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum LineKind {
    Section,
    Function,
    Label,
    Code,
    Junk,
    Padding,
    TableData,
    Unreached,
    Elided,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Selection {
    Everything,
    Function(u32),
    ImportUses(u64, Option<u64>),
    Span(u64, u64),
}

#[derive(Clone)]
pub(crate) struct Line<'l> {
    pub(crate) address: u64,
    pub(crate) kind: LineKind,
    pub(crate) bytes: &'l [u8],
    pub(crate) instruction: Option<Instruction>,
    pub(crate) evidence: Evidence,
    pub(crate) inside: Option<u64>,
    pub(crate) note: Option<Note>,
    pub(crate) string: Option<String>,
    pub(crate) name: Label<'l>,
}

const PART_BYTES: u64 = 1 << 16;

#[derive(Clone, Copy)]
pub(crate) struct Part {
    region: usize,
    start: u64,
    end: u64,
}

struct Cursor<'p> {
    decoding: InstructionDecoding<'p>,
    covered_until: u64,
    cover_start: u64,
    gap_start: Option<u64>,
    gap_is_table: bool,
    shown: bool,
    selective: bool,
    owner_shown: u32,
    label: usize,
}

type Emit<'e, 'l> = &'e mut dyn FnMut(&Line<'l>);

impl Disassembly<'_> {
    pub(crate) fn select(&self, query: &str, as_address: Option<u64>) -> Result<Selection, String> {
        let named = self.names.address_of(query);
        if let Some(slot) = self.names.import_slot(query) {
            let thunk = named.filter(|&address| self.stub_through(address, slot));
            if named.is_none_or(|address| address == slot) || thunk.is_some() {
                return Ok(Selection::ImportUses(slot, thunk));
            }
        }
        let Some(address) = named.or(as_address) else {
            return Err(format!(
                "no function named {query}{}",
                self.similar_hint(query)
            ));
        };

        let map = self.flow.map();
        let place = Place::at(&self.program.image, address)
            .and_then(|place| map.instruction_containing(place));
        let owner = place.map_or(NO_OWNER, |place| map.owner(place));
        if owner != NO_OWNER {
            return Ok(Selection::Function(owner));
        }
        if let Some(end) = self.entry_span(address) {
            return Ok(Selection::Span(address, end));
        }
        let bare = !query.starts_with("0x") && !query.starts_with("0X");
        if named.is_none() && bare {
            return Err(format!(
                "no function named {query} and no function at {address:#x}{}",
                self.similar_hint(query)
            ));
        }
        Err(format!("no function at {address:#x}"))
    }

    pub(crate) fn range_selection(
        &self,
        section: Option<&str>,
        (start, stop): (Option<u64>, Option<u64>),
    ) -> Result<Selection, String> {
        let (low, high) = match section {
            Some(name) => self
                .program
                .image
                .regions()
                .iter()
                .find(|region| region.name == name)
                .map(|region| (region.start, region.end))
                .ok_or(format!("no section named {name}"))?,
            None => (0, u64::MAX),
        };
        let low = start.map_or(low, |start| start.max(low));
        let high = stop.map_or(high, |stop| stop.min(high));
        if low >= high {
            return Err(format!("the range {low:#x} to {high:#x} is empty"));
        }
        Ok(Selection::Span(low, high))
    }

    fn entry_span(&self, address: u64) -> Option<u64> {
        let functions = self.functions();
        let at = functions
            .iter()
            .position(|function| function.address == address)?;
        let region_end = self.program.image.region_at(address)?.end;
        let next = functions
            .get(at + 1)
            .map_or(region_end, |next| next.address);
        Some(next.min(region_end))
    }

    fn similar_hint(&self, query: &str) -> String {
        let similar = self.names.similar(query, 5);
        if similar.is_empty() {
            return String::new();
        }
        format!("; similar: {}", similar.join(", "))
    }

    fn stub_through(&self, address: u64, slot: u64) -> bool {
        let image = &self.program.image;
        let first = InstructionDecoding::new(image, self.vendor).decode(image.bitness, address);
        self.names.thunk_end(address).is_some()
            || first.is_some_and(|instruction| uses_cell(&instruction, slot))
    }

    pub(crate) fn parts(&self, selection: Selection) -> Vec<Part> {
        let image = &self.program.image;
        let map = self.flow.map();
        let mut parts = Vec::new();

        for (index, region) in image.regions().iter().enumerate() {
            let Some(place) = Place::at(image, region.start) else {
                continue;
            };
            let span_end =
                image.spans()[place.span].start + image.span_bytes(place.span).len() as u64;
            let end = region.end.min(span_end);
            if !map.has_code_between(image, region.start, end) {
                continue;
            }

            let splits = selection == Selection::Everything;
            self.push_parts(index, region.start, end, splits, &mut parts);
        }
        parts
    }

    pub(crate) fn each_line_in<'s>(&'s self, part: Part, selection: Selection, emit: Emit<'_, 's>) {
        let region = &self.program.image.regions()[part.region];
        if selection == Selection::Everything && part.start == region.start {
            emit(&Self::plain_line(
                region.start,
                LineKind::Section,
                Label::Name(&region.name),
            ));
        }
        self.part_lines(part, selection, emit);
    }

    fn push_parts(&self, region: usize, start: u64, end: u64, splits: bool, parts: &mut Vec<Part>) {
        let mut start = start;
        while let Some(split) = splits
            .then(|| self.next_split(start.saturating_add(PART_BYTES), end))
            .flatten()
        {
            parts.push(Part {
                region,
                start,
                end: split,
            });
            start = split;
        }
        parts.push(Part { region, start, end });
    }

    fn next_split(&self, from: u64, end: u64) -> Option<u64> {
        (from..end).find(|&address| self.splits_cleanly(address))
    }

    fn splits_cleanly(&self, address: u64) -> bool {
        let map = self.flow.map();
        let Some(place) = Place::at(&self.program.image, address) else {
            return false;
        };
        if map.start_evidence(place) == Evidence::None || map.instruction_ending_at(place).is_none()
        {
            return false;
        }

        let earliest = place.offset.saturating_sub(14);
        let reaching = (earliest..place.offset).any(|offset| {
            let start = Place {
                span: place.span,
                offset,
            };
            map.start_evidence(start) != Evidence::None
                && offset + map.instruction_len(start) > place.offset
        });
        !reaching
    }

    fn plain_line(address: u64, kind: LineKind, name: Label<'_>) -> Line<'_> {
        Line {
            address,
            kind,
            bytes: &[],
            instruction: None,
            evidence: Evidence::None,
            inside: None,
            note: None,
            string: None,
            name,
        }
    }

    fn part_lines<'s>(&'s self, part: Part, selection: Selection, emit: Emit<'_, 's>) {
        let image = &self.program.image;
        let Some(first) = Place::at(image, part.start) else {
            return;
        };
        let end = part.end;
        let mut cursor = Cursor {
            decoding: InstructionDecoding::new(image, self.vendor),
            covered_until: part.start,
            cover_start: part.start,
            gap_start: None,
            gap_is_table: false,
            shown: selection == Selection::Everything,
            selective: selection != Selection::Everything,
            owner_shown: NO_OWNER,
            label: self.names.first_name_from(part.start),
        };

        for (step, address) in (part.start..end).enumerate() {
            let place = Place {
                span: first.span,
                offset: first.offset + step,
            };
            if self.flow.map().start_evidence(place) != Evidence::None {
                self.close_gap(&mut cursor, address, true, emit);
                self.code_line(&mut cursor, address, place, selection, emit);
                continue;
            }
            if address < cursor.covered_until {
                continue;
            }

            let is_table = self.flow.map().marks(place).has(Flag::TableData);
            if cursor.gap_start.is_some() && is_table != cursor.gap_is_table {
                self.close_gap(&mut cursor, address, false, emit);
            }
            cursor.gap_start.get_or_insert(address);
            cursor.gap_is_table = is_table;
        }
        self.close_gap(&mut cursor, end, false, emit);
    }

    fn code_line<'s>(
        &'s self,
        cursor: &mut Cursor<'_>,
        address: u64,
        place: Place,
        selection: Selection,
        emit: Emit<'_, 's>,
    ) {
        let mark = self.flow.map().marks(place);
        let len = self.flow.map().instruction_len(place);
        let inside = (address < cursor.covered_until).then_some(cursor.cover_start);
        if address + len as u64 > cursor.covered_until {
            cursor.covered_until = address + len as u64;
            cursor.cover_start = address;
        }

        let mode = if mark.has(Flag::WideMode) {
            Bitness::Bits64
        } else {
            self.program.image.bitness
        };
        let owner = self.flow.map().owner(place);
        let instruction = cursor.decoding.decode(mode, address);
        cursor.shown = match selection {
            Selection::Everything => true,
            Selection::Function(wanted) => owner == wanted,
            Selection::Span(start, end) => (start..end).contains(&address),
            Selection::ImportUses(slot, thunk) => instruction.is_some_and(|instruction| {
                uses_cell(&instruction, slot)
                    || thunk.is_some_and(|to| branches_to(&instruction, to))
            }),
        };
        if !cursor.shown {
            return;
        }
        self.function_header(cursor, address, mark, owner, selection, emit);
        self.label_line(cursor, address, mark, emit);

        emit(&Line {
            address,
            kind: LineKind::Code,
            bytes: self.program.image.bytes_at(address, len).unwrap_or(&[]),
            instruction,
            evidence: self.flow.map().start_evidence(place),
            inside,
            note: self.flow.notes().get(&address).copied(),
            string: instruction
                .and_then(|instruction| self.referenced_string(&instruction))
                .or_else(|| {
                    let text = self.flow.stack_string(address)?;
                    Some(format!("{text:?}"))
                })
                .or_else(|| {
                    let name = self.flow.hash_name(address)?;
                    Some(format!("hash of {name}"))
                }),
            name: Label::Name(""),
        });
    }

    fn label_line<'s>(
        &'s self,
        cursor: &mut Cursor<'_>,
        address: u64,
        mark: Marks,
        emit: Emit<'_, 's>,
    ) {
        if mark.has(Flag::FunctionEntry) && !self.is_merged(address) {
            return;
        }
        if let Some(name) = self.names.name_at(&mut cursor.label, address) {
            emit(&Self::plain_line(
                address,
                LineKind::Label,
                Label::Symbol(name),
            ));
        }
    }

    fn is_merged(&self, address: u64) -> bool {
        self.flow.merged().binary_search(&address).is_ok()
    }

    fn function_header<'s>(
        &'s self,
        cursor: &mut Cursor<'_>,
        address: u64,
        mark: Marks,
        owner: u32,
        selection: Selection,
        emit: Emit<'_, 's>,
    ) {
        let by_use = matches!(selection, Selection::ImportUses(..));
        let entry = match self.flow.calls().entry(owner) {
            Some(entry) if by_use && owner != cursor.owner_shown => entry,
            _ if !by_use && mark.has(Flag::FunctionEntry) && !self.is_merged(address) => address,
            _ => return,
        };

        cursor.owner_shown = owner;
        emit(&Self::plain_line(
            entry,
            LineKind::Function,
            self.names.function(entry),
        ));
    }

    fn close_gap<'s>(
        &'s self,
        cursor: &mut Cursor<'_>,
        end: u64,
        code_follows: bool,
        emit: Emit<'_, 's>,
    ) {
        let Some(start) = cursor.gap_start.take() else {
            return;
        };
        let gap = JunkSearch {
            flow: &self.flow,
            image: &self.program.image,
            decoding: &mut cursor.decoding,
        }
        .classify_gap(start, end);
        let kind = match (cursor.gap_is_table, gap) {
            (true, _) => LineKind::TableData,
            (false, GapKind::Padding) => LineKind::Padding,
            (false, GapKind::Junk) if code_follows => LineKind::Junk,
            (false, _) => LineKind::Unreached,
        };
        let belongs = !cursor.selective || matches!(kind, LineKind::Junk | LineKind::TableData);
        if !cursor.shown || !belongs {
            return;
        }

        let bytes = usize::try_from(end - start)
            .ok()
            .and_then(|len| self.program.image.bytes_at(start, len))
            .unwrap_or(&[]);
        Self::gap_lines(start, kind, bytes, emit);
    }

    fn gap_lines<'s>(start: u64, kind: LineKind, bytes: &'s [u8], emit: Emit<'_, 's>) {
        let line = |address: u64, kind: LineKind, bytes| Line {
            bytes,
            ..Self::plain_line(address, kind, Label::Name(""))
        };
        if kind == LineKind::Padding {
            return emit(&line(start, kind, bytes));
        }

        let whole = kind != LineKind::Unreached || bytes.len() <= 2 * BYTES_PER_ROW;
        let shown = if whole {
            bytes
        } else {
            &bytes[..BYTES_PER_ROW]
        };
        for (row, chunk) in shown.chunks(BYTES_PER_ROW).enumerate() {
            emit(&line(start + (row * BYTES_PER_ROW) as u64, kind, chunk));
        }
        if !whole {
            emit(&line(
                start + BYTES_PER_ROW as u64,
                LineKind::Elided,
                &bytes[BYTES_PER_ROW..],
            ));
        }
    }

    fn referenced_string(&self, instruction: &Instruction) -> Option<String> {
        if instruction.flow_control() != FlowControl::Next {
            return None;
        }
        let image = &self.program.image;
        let fixed_cell = instruction.memory_index() == Register::None
            && (instruction.is_ip_rel_memory_operand()
                || instruction.memory_base() == Register::None);
        if instruction.mnemonic() == Mnemonic::Lea && fixed_cell {
            return string_at(image, instruction.memory_displacement64());
        }

        let operands = 0..instruction.op_count();
        let mut immediates = operands.filter(|&operand| {
            matches!(
                instruction.op_kind(operand),
                OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64
            )
        });
        immediates.find_map(|operand| string_at(image, instruction.immediate(operand)))
    }
}

fn branches_to(instruction: &Instruction, target: u64) -> bool {
    let near = matches!(
        instruction.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    );
    near && instruction.near_branch_target() == target
}

fn uses_cell(instruction: &Instruction, cell: u64) -> bool {
    let fixed =
        instruction.is_ip_rel_memory_operand() || instruction.memory_base() == Register::None;
    let reads_cell = fixed
        && instruction.memory_index() == Register::None
        && instruction.memory_displacement64() == cell;
    let has_memory_operand =
        (0..instruction.op_count()).any(|operand| instruction.op_kind(operand) == OpKind::Memory);
    has_memory_operand && reads_cell
}
