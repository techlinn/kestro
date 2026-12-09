mod authenticode;
mod clr;
mod coff_symbols;
mod debug_sections;
mod exports;
mod headers;
mod imports;

pub(crate) use imports::ordinal_name;
mod load_config;
mod mapping;
mod overview;
mod relocations;
mod tls;
mod unwind;
mod version;

pub(super) use debug_sections::pe_debug;
pub(super) use headers::is_pe;

use crate::loader::image::Bitness;
use crate::loader::pe::clr::read_clr;
use crate::loader::pe::coff_symbols::read_coff_symbols;
use crate::loader::pe::exports::read_exports;
use crate::loader::pe::headers::{CLR_IL_ONLY, DIR_BASE_RELOC, DIR_CLR, PeHeaders, parse_headers};
use crate::loader::pe::imports::read_imports;
use crate::loader::pe::load_config::read_load_config_roots;
use crate::loader::pe::mapping::map_like_loader;
use crate::loader::pe::relocations::read_relocated_slots;
use crate::loader::pe::tls::read_tls_callbacks;
use crate::loader::pe::unwind::{read_scope_tables, read_unwind_roots};
use crate::loader::program::{FileFormat, Program, RootKind};

const FILE_DLL: u16 = 0x2000;
// the loader moves an image whose preferred base is 0 to this base
const LOW_BASE: u64 = 0x1_0000;

const IMPORT_THUNK: [u8; 2] = [0xFF, 0x25]; // jmp [iat slot]
const IMPORT_THUNK_LEN: u64 = 6;

pub(super) fn read_pe(file: Vec<u8>, describe: bool) -> Result<Program, String> {
    let mut headers = parse_headers(&file)?;
    let preferred = headers.image_base;
    let relocates = preferred == 0 && headers.directories[DIR_BASE_RELOC].rva != 0;
    if relocates {
        headers.image_base = LOW_BASE;
    }
    let image = map_like_loader(file, &headers);
    let mut program = Program::new(FileFormat::Pe, image);

    let is_dll = headers.file_header.characteristics & FILE_DLL != 0;
    if headers.entry_rva != 0 || !is_dll {
        let entry = headers.va(u64::from(headers.entry_rva));
        program.entry = Some(entry);
        program.add_root(entry, RootKind::Entry);
    }

    program.imports = read_imports(&program.image, &headers);
    program.pointer_slots = read_relocated_slots(&program.image, &headers);
    if relocates {
        apply_relocations(&mut program, LOW_BASE.wrapping_sub(preferred));
    }
    program.relocatable = !program.pointer_slots.is_empty();
    read_exports(&mut program, &headers);
    read_coff_symbols(&mut program, &headers);
    read_tls_callbacks(&mut program, &headers);
    read_load_config_roots(&mut program, &headers);
    read_clr(&mut program, &headers);

    keep_exports_the_loader_can_call(&mut program);

    let (handlers, unwind_issues) = read_unwind_roots(&mut program, &headers);
    let names = handler_names(&program, handlers.iter().map(|language| language.handler));
    read_scope_tables(&mut program, &handlers, |handler| lookup(&names, handler));
    program.il_only = runs_only_il(&program, &headers);
    program.user_mode = matches!(headers.file_header.subsystem, 2 | 3);
    if describe {
        program.overview = Some(overview::describe(&headers, &program, &unwind_issues));
    }
    Ok(program)
}

fn runs_only_il(program: &Program, headers: &PeHeaders) -> bool {
    let directory = headers.directories[DIR_CLR];
    let flags_at = headers.va(u64::from(directory.rva)) + 16;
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
    let mut symbols: Vec<(u64, &str)> = program
        .symbols
        .iter()
        .map(|symbol| (symbol.address, program.symbol_name(symbol)))
        .collect();
    symbols.sort_by_key(|symbol| symbol.0);
    let mut imports: Vec<(u64, &str)> = program
        .imports
        .iter()
        .map(|import| (import.slot, import.name.as_str()))
        .collect();
    imports.sort_by_key(|import| import.0);

    let mut names = Vec::new();
    let mut next = 0;
    for handler in distinct {
        next += symbols[next..].partition_point(|symbol| symbol.0 < handler);
        let symbol = symbols
            .get(next)
            .filter(|symbol| symbol.0 == handler)
            .map(|symbol| symbol.1.to_string());
        if let Some(name) = symbol.or_else(|| thunk_import(program, &imports, handler)) {
            names.push((handler, name));
        }
    }
    names
}

fn thunk_import(program: &Program, imports: &[(u64, &str)], thunk: u64) -> Option<String> {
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

    let found = imports.partition_point(|import| import.0 < slot);
    let import = imports.get(found).filter(|import| import.0 == slot)?;
    Some(import.1.rsplit('!').next().unwrap_or_default().to_string())
}

fn apply_relocations(program: &mut Program, delta: u64) {
    let width = program.image.pointer_width.pointer_bytes();
    let mask = if width == 4 {
        u64::from(u32::MAX)
    } else {
        u64::MAX
    };
    for index in 0..program.pointer_slots.len() {
        let slot = program.pointer_slots[index];
        let Some(value) = program.image.load(slot, width) else {
            continue;
        };
        let moved = value.wrapping_add(delta) & mask;
        let bytes = moved.to_le_bytes();
        program.image.patch(slot, &bytes[..width]);
    }
}
