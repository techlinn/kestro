mod coff_symbols;
mod exports;
mod headers;
mod imports;
mod load_config;
mod mapping;
mod overview;
mod relocations;
mod tls;
mod unwind;

pub(super) use headers::is_pe;

use crate::loader::image::Bitness;
use crate::loader::pe::coff_symbols::read_coff_symbols;
use crate::loader::pe::exports::read_exports;
use crate::loader::pe::headers::{CLR_IL_ONLY, DIR_CLR, PeHeaders, parse_headers};
use crate::loader::pe::imports::read_imports;
use crate::loader::pe::load_config::read_load_config_roots;
use crate::loader::pe::mapping::map_like_loader;
use crate::loader::pe::relocations::read_relocated_slots;
use crate::loader::pe::tls::read_tls_callbacks;
use crate::loader::pe::unwind::{read_scope_tables, read_unwind_roots};
use crate::loader::program::{FileFormat, Program, RootKind};

const IMPORT_THUNK: [u8; 2] = [0xFF, 0x25]; // jmp [iat slot]
const IMPORT_THUNK_LEN: u64 = 6;

pub(super) fn read_pe(file: Vec<u8>, describe: bool) -> Result<Program, String> {
    let headers = parse_headers(&file)?;
    let image = map_like_loader(file, &headers);
    let mut program = Program::new(FileFormat::Pe, image);

    if headers.entry_rva != 0 {
        let entry = headers.image_base + u64::from(headers.entry_rva);
        program.entry = Some(entry);
        program.add_root(entry, RootKind::Entry);
    }

    program.imports = read_imports(&program.image, &headers);
    program.pointer_slots = read_relocated_slots(&program.image, &headers);
    program.relocatable = !program.pointer_slots.is_empty();
    read_exports(&mut program, &headers);
    read_coff_symbols(&mut program, &headers);
    read_tls_callbacks(&mut program, &headers);
    read_load_config_roots(&mut program, &headers);

    keep_exports_the_loader_can_call(&mut program);

    let handlers = read_unwind_roots(&mut program, &headers);
    let names = handler_names(&program, handlers.iter().map(|language| language.handler));
    read_scope_tables(&mut program, &handlers, |handler| lookup(&names, handler));
    program.il_only = runs_only_il(&program, &headers);
    if describe {
        program.overview = Some(overview::describe(&headers, &program));
    }
    Ok(program)
}

fn runs_only_il(program: &Program, headers: &PeHeaders) -> bool {
    let directory = headers.directories[DIR_CLR];
    let flags_at = headers.image_base + u64::from(directory.rva) + 16;
    directory.rva != 0
        && program
            .image
            .load(flags_at, 4)
            .is_some_and(|flags| flags & CLR_IL_ONLY != 0)
}

fn keep_exports_the_loader_can_call(program: &mut Program) {
    let mut guarded: Vec<u64> = program
        .roots
        .iter()
        .filter(|root| root.kind == RootKind::GuardCfTarget)
        .map(|root| root.address)
        .collect();
    if guarded.is_empty() {
        return;
    }

    guarded.sort_unstable();
    program.roots.retain(|root| {
        root.kind != RootKind::Export || guarded.binary_search(&root.address).is_ok()
    });
}

fn lookup(names: &[(u64, String)], handler: u64) -> Option<String> {
    let found = names.binary_search_by_key(&handler, |entry| entry.0).ok()?;
    Some(names[found].1.clone())
}

fn handler_names(program: &Program, handlers: impl Iterator<Item = u64>) -> Vec<(u64, String)> {
    let mut distinct: Vec<u64> = handlers.collect();
    distinct.sort_unstable();
    distinct.dedup();

    let mut names = Vec::new();
    for handler in distinct {
        let symbol = program
            .symbols
            .iter()
            .find(|symbol| symbol.address == handler)
            .map(|symbol| symbol.name.clone());
        if let Some(name) = symbol.or_else(|| thunk_import(program, handler)) {
            names.push((handler, name));
        }
    }
    names
}

fn thunk_import(program: &Program, thunk: u64) -> Option<String> {
    if program.image.bytes_at(thunk, 2)? != IMPORT_THUNK {
        return None;
    }
    let field = u32::try_from(program.image.load(thunk + 2, 4)?).ok()?;
    let slot = match program.image.bitness {
        Bitness::Bits32 => u64::from(field),
        Bitness::Bits64 => thunk
            .wrapping_add(IMPORT_THUNK_LEN)
            .wrapping_add_signed(i64::from(field.cast_signed())),
    };

    let import = program.imports.iter().find(|import| import.slot == slot)?;
    Some(
        import
            .name
            .rsplit('!')
            .next()
            .unwrap_or_default()
            .to_string(),
    )
}
