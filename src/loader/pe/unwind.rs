use crate::loader::image::{Bitness, Image};
use crate::loader::pe::headers::{DIR_EXCEPTION, PeHeaders};
use crate::loader::program::{Program, RootKind};

const RUNTIME_FUNCTION_LEN: u64 = 12;
const SCOPE_RECORD_LEN: u64 = 16;
const LONGEST_CHAIN: usize = 32;
const MOST_SCOPE_RECORDS: u64 = 64;
const CHECKED_SCOPE_RECORDS: u64 = 3;
const UNW_FLAG_HANDLER: u64 = 0x3; // ehandler or uhandler
const UNW_FLAG_CHAININFO: u64 = 0x4;
const SCOPE_HANDLER_NAMES: [&str; 2] = ["__C_specific_handler", "_C_specific_handler"];

pub(super) struct LanguageHandler {
    pub(super) handler: u64,
    pub(super) scope_table: u64,
    pub(super) function: (u64, u64),
}

#[derive(Default)]
pub(super) struct UnwindIssues {
    pub(super) unsorted: bool,
    pub(super) overlapping: u64,
    pub(super) outside: u64,
}

struct RuntimeFunction {
    begin: u64,
    end: u64,
    unwind: u64,
}

pub(super) fn read_unwind_roots(
    program: &mut Program,
    headers: &PeHeaders,
) -> (Vec<LanguageHandler>, UnwindIssues) {
    let directory = headers.directories[DIR_EXCEPTION];
    if directory.rva == 0
        || headers.bitness != Bitness::Bits64
        || !headers
            .sections
            .iter()
            .any(|section| section.virtual_address != 0)
    {
        return (Vec::new(), UnwindIssues::default());
    }

    let base = headers.image_base;
    let table = headers.va(u64::from(directory.rva));
    let count = u64::from(directory.size) / RUNTIME_FUNCTION_LEN;
    let entries: Vec<u64> = program
        .image
        .table(table, RUNTIME_FUNCTION_LEN, count)
        .collect();
    let functions = runtime_functions(&program.image, base, &entries);
    let issues = table_issues(&program.image, &functions);
    add_function_roots(program, base, &functions);

    let handlers: Vec<LanguageHandler> = functions
        .iter()
        .filter_map(|function| language_handler(&program.image, base, function))
        .collect();
    let mut roots: Vec<u64> = handlers.iter().map(|handler| handler.handler).collect();
    roots.sort_unstable();
    roots.dedup();
    for root in roots {
        program.add_root(root, RootKind::ExceptionHandler);
    }
    (handlers, issues)
}

fn runtime_functions(image: &Image, base: u64, entries: &[u64]) -> Vec<RuntimeFunction> {
    let mut functions = Vec::new();
    for &entry in entries {
        let (Some(begin), Some(end), Some(unwind)) = (
            image.load(entry, 4),
            image.load(entry + 4, 4),
            unwind_info(image, base, entry),
        ) else {
            break;
        };
        if begin != 0 {
            functions.push(RuntimeFunction {
                begin: base + begin,
                end: base + end,
                unwind: base + unwind,
            });
        }
    }
    functions
}

fn table_issues(image: &Image, functions: &[RuntimeFunction]) -> UnwindIssues {
    let pairs = functions.windows(2);
    UnwindIssues {
        unsorted: pairs.clone().any(|pair| pair[1].begin < pair[0].begin),
        overlapping: pairs
            .filter(|pair| pair[1].begin >= pair[0].begin && pair[1].begin < pair[0].end)
            .count() as u64,
        outside: functions
            .iter()
            .filter(|function| {
                function.end <= function.begin
                    || !image.is_executable(function.begin)
                    || !image.is_executable(function.end - 1)
            })
            .count() as u64,
    }
}

fn add_function_roots(program: &mut Program, base: u64, functions: &[RuntimeFunction]) {
    let mut chunks: Vec<(u64, u64, u64)> = functions
        .iter()
        .filter(|function| is_chained(&program.image, function.unwind))
        .filter_map(|chunk| {
            let parent = chain_root(&program.image, base, chunk.unwind)?;
            Some((parent, chunk.begin, chunk.end))
        })
        .collect();
    chunks.sort_unstable();
    let starts: Vec<(u64, Option<u64>)> = functions
        .iter()
        .filter(|function| !is_chained(&program.image, function.unwind))
        .map(|function| {
            let end = grown_end(&chunks, function.begin, function.end);
            (function.begin, (end > function.begin).then_some(end))
        })
        .collect();
    for (begin, end) in starts {
        program.add_root_spanning(begin, RootKind::UnwindStart, end);
    }
    for &(parent, begin, end) in &chunks {
        let end = (end > begin).then_some(end);
        program.add_root_spanning(begin, RootKind::UnwindPart, end);
        program.attached.push((begin, parent));
    }
}

fn grown_end(chunks: &[(u64, u64, u64)], parent: u64, end: u64) -> u64 {
    let first = chunks.partition_point(|chunk| chunk.0 < parent);
    chunks[first..]
        .iter()
        .take_while(|chunk| chunk.0 == parent)
        .fold(end, |end, chunk| if chunk.1 == end { chunk.2 } else { end })
}

fn is_chained(image: &Image, unwind: u64) -> bool {
    unwind_flags(image, unwind) & UNW_FLAG_CHAININFO != 0
}

fn chain_root(image: &Image, base: u64, unwind: u64) -> Option<u64> {
    let mut unwind = unwind;
    for _ in 0..LONGEST_CHAIN {
        let code_count = image.load(unwind + 2, 1)?;
        let parent = unwind + 4 + code_count.next_multiple_of(2) * 2;
        let begin = image.load(parent, 4)?;
        unwind = base + (image.load(parent + 8, 4)? & !1);
        if !is_chained(image, unwind) {
            return Some(base + begin);
        }
    }
    None
}

// bit 0 of UnwindData set: the RVA names another RUNTIME_FUNCTION
fn unwind_info(image: &Image, base: u64, entry: u64) -> Option<u64> {
    let unwind = image.load(entry + 8, 4)?;
    if unwind & 1 == 0 {
        return Some(unwind);
    }
    image.load(base + (unwind & !1) + 8, 4)
}

fn unwind_flags(image: &Image, unwind: u64) -> u64 {
    image.load(unwind, 1).map_or(0, |first| first >> 3)
}

fn language_handler(
    image: &Image,
    base: u64,
    function: &RuntimeFunction,
) -> Option<LanguageHandler> {
    let unwind = function.unwind;
    if unwind_flags(image, unwind) & UNW_FLAG_HANDLER == 0 {
        return None;
    }

    let code_count = image.load(unwind + 2, 1)?;
    let codes_len = code_count.next_multiple_of(2) * 2;
    let handler_at = unwind + 4 + codes_len;
    let handler_rva = image.load(handler_at, 4)?;
    Some(LanguageHandler {
        handler: base + handler_rva,
        scope_table: handler_at + 4,
        function: (function.begin, function.end),
    })
}

pub(super) fn read_scope_tables(
    program: &mut Program,
    handlers: &[LanguageHandler],
    handler_name: impl Fn(u64) -> Option<String>,
) {
    let base = program.image.base;
    let mut budget = program.image.file().len() as u64 / SCOPE_RECORD_LEN;

    for language in handlers {
        let Some(count) = program.image.load(language.scope_table, 4) else {
            continue;
        };
        let named = handler_name(language.handler)
            .is_some_and(|name| SCOPE_HANDLER_NAMES.contains(&name.as_str()));
        if !named && !looks_like_scope_table(&program.image, base, language, count) {
            continue;
        }

        let count = count.min(budget);
        budget -= count;
        read_scope_records(program, base, language, count, named);
    }
}

fn looks_like_scope_table(
    image: &Image,
    base: u64,
    language: &LanguageHandler,
    count: u64,
) -> bool {
    (1..=MOST_SCOPE_RECORDS).contains(&count)
        && (0..count.min(CHECKED_SCOPE_RECORDS))
            .all(|index| scope_record(image, base, language, index).is_some())
}

fn read_scope_records(
    program: &mut Program,
    base: u64,
    language: &LanguageHandler,
    count: u64,
    named: bool,
) {
    for index in 0..count {
        let record = language.scope_table + 4 + index * SCOPE_RECORD_LEN;
        let checked = scope_record(&program.image, base, language, index);
        let raw = (
            program.image.load(record + 8, 4),
            program.image.load(record + 12, 4),
        );
        let (filter, target) = match (named, checked, raw) {
            (false, Some(found), _) => found,
            (true, _, (Some(filter), Some(target))) => (filter, target),
            _ => break,
        };

        if filter > 1 {
            program.add_root(base + filter, RootKind::ExceptionHandler);
        }
        if target != 0 {
            program.add_root(base + target, RootKind::ScopeTarget);
        }
    }
}

fn scope_record(
    image: &Image,
    base: u64,
    language: &LanguageHandler,
    index: u64,
) -> Option<(u64, u64)> {
    let record = language.scope_table + 4 + index * SCOPE_RECORD_LEN;
    let inside = |rva: u64| (language.function.0..language.function.1).contains(&(base + rva));
    let begin = image.load(record, 4)?;
    let end = image.load(record + 4, 4)?;
    let filter = image.load(record + 8, 4)?;
    let target = image.load(record + 12, 4)?;
    let valid = begin < end
        && inside(begin)
        && (inside(end) || base + end == language.function.1)
        && (filter == 1 || image.is_executable(base + filter))
        && (target == 0 || inside(target));
    valid.then_some((filter, target))
}
