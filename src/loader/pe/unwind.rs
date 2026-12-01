use crate::loader::image::Image;
use crate::loader::pe::headers::{DIR_EXCEPTION, PeHeaders};
use crate::loader::program::{Program, RootKind};

const RUNTIME_FUNCTION_LEN: u64 = 12;
const SCOPE_RECORD_LEN: u64 = 16;
const UNW_FLAG_HANDLER: u64 = 0x3; // ehandler or uhandler
const UNW_FLAG_CHAININFO: u64 = 0x4;
const SCOPE_HANDLER_NAMES: [&str; 2] = ["__C_specific_handler", "_C_specific_handler"];

pub(super) struct LanguageHandler {
    pub(super) handler: u64,
    pub(super) scope_table: u64,
}

pub(super) fn read_unwind_roots(
    program: &mut Program,
    headers: &PeHeaders,
) -> Vec<LanguageHandler> {
    let directory = headers.directories[DIR_EXCEPTION];
    let mut handlers = Vec::new();
    if directory.rva == 0
        || !headers
            .sections
            .iter()
            .any(|section| section.virtual_address != 0)
    {
        return handlers;
    }

    let base = headers.image_base;
    let table = base + u64::from(directory.rva);
    for index in 0..u64::from(directory.size) / RUNTIME_FUNCTION_LEN {
        let entry = table + index * RUNTIME_FUNCTION_LEN;
        let (Some(begin), Some(unwind)) = (
            program.image.load(entry, 4),
            program.image.load(entry + 8, 4),
        ) else {
            break;
        };
        if begin == 0 {
            continue;
        }

        let chained = unwind_flags(&program.image, base + unwind) & UNW_FLAG_CHAININFO != 0;
        let kind = if chained {
            RootKind::ScopeTarget
        } else {
            RootKind::UnwindStart
        };
        program.add_root(base + begin, kind);
        handlers.extend(language_handler(&program.image, base, base + unwind));
    }

    for handler in &handlers {
        program.add_root(handler.handler, RootKind::ExceptionHandler);
    }
    handlers
}

fn unwind_flags(image: &Image, unwind: u64) -> u64 {
    image.load(unwind, 1).map_or(0, |first| first >> 3)
}

fn language_handler(image: &Image, base: u64, unwind: u64) -> Option<LanguageHandler> {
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
        let named = handler_name(language.handler)
            .is_some_and(|name| SCOPE_HANDLER_NAMES.contains(&name.as_str()));
        if !named {
            continue;
        }
        let Some(count) = program.image.load(language.scope_table, 4) else {
            continue;
        };

        let count = count.min(budget);
        budget -= count;
        read_scope_records(program, base, language.scope_table + 4, count);
    }
}

fn read_scope_records(program: &mut Program, base: u64, records: u64, count: u64) {
    for index in 0..count {
        let record = records + index * SCOPE_RECORD_LEN;
        let (Some(filter), Some(target)) = (
            program.image.load(record + 8, 4),
            program.image.load(record + 12, 4),
        ) else {
            break;
        };

        if filter > 1 {
            program.add_root(base + filter, RootKind::ExceptionHandler);
        }
        if target != 0 {
            program.add_root(base + target, RootKind::ScopeTarget);
        }
    }
}
