mod coff;
mod debug;
mod demangle;
mod elf;
mod fields;
mod gopclntab;
mod image;
mod macho;
mod object;
mod overview;
mod page_index;
mod pe;
mod program;
mod raw;
mod rtti;
mod strings;

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub(crate) use debug::{DebugInfo, Inline, Row};
pub(crate) use demangle::{may_be_mangled, shown_name};
pub(crate) use image::{Bitness, Image, Region};
pub(crate) use overview::{LayoutRow, Overview, counted_noun};
pub(crate) use pe::ordinal_name;
pub(crate) use program::{
    FileFormat, Origin, Program, RANK_GENERATED, Root, RootKind, bare_import,
};
pub(crate) use strings::{header_string, narrow_text, string_at, whole_string};

#[derive(Clone, Copy)]
pub(super) struct RawCode {
    pub(super) bitness: Bitness,
    pub(super) base: u64,
}

// 2 GiB: past what 32-bit PE and ELF offsets can address
const LARGEST_FILE: u64 = 1 << 31;

pub(super) fn load(path: &Path, raw: Option<RawCode>, describe: bool) -> Result<Program, String> {
    load_with_debug(path, raw, describe, None)
}

pub(super) fn load_with_debug(
    path: &Path,
    raw: Option<RawCode>,
    describe: bool,
    directories: Option<&[PathBuf]>,
) -> Result<Program, String> {
    let file = read_input(path).map_err(|reason| format!("{}: {reason}", path.display()))?;
    let source = (path != Path::new("-")).then(|| path.to_path_buf());
    let debug = directories.map(|directories| (source.as_deref(), directories));
    let mut program = read_bytes(file, raw, describe, debug)?;
    program.source = source;
    Ok(program)
}

pub(super) fn load_bytes(
    file: Vec<u8>,
    raw: Option<RawCode>,
    describe: bool,
) -> Result<Program, String> {
    read_bytes(file, raw, describe, None)
}

fn read_bytes(
    file: Vec<u8>,
    raw: Option<RawCode>,
    describe: bool,
    debug: Option<(Option<&Path>, &[PathBuf])>,
) -> Result<Program, String> {
    let mut program = match raw {
        Some(raw) => raw::read_raw(file, raw.bitness, raw.base, describe)?,
        None if pe::is_pe(&file) => pe::read_pe(file, describe)?,
        None if elf::is_elf(&file) => elf::read_elf(file, describe)?,
        None if coff::is_coff_object(&file) => coff::read_coff_object(file, describe),
        None if macho::is_macho(&file) => macho::read_macho(file, describe)?,
        None => {
            return Err(
                "not a PE, ELF, Mach-O or COFF object file (use --raw 32 or --raw 64 for raw code)"
                    .to_string(),
            );
        }
    };
    gopclntab::read(&mut program);
    rtti::read(&mut program);
    if let Some((path, directories)) = debug {
        let found = debug::find(program.format, program.image.file(), path, directories);
        program.debug = found.info;
        program.debug_notes = found.notes;
    }
    program.image.drop_unmapped_bytes();
    program.image.index_pages();
    program.finish();
    Ok(program)
}

pub(crate) fn load_code(
    code: Vec<u8>,
    bitness: Bitness,
    base: u64,
    (entries, executed): (&[u64], &[u64]),
    cells: &[(u64, String)],
) -> Result<Program, String> {
    let mut program = raw::read_named(code, (bitness, base), false, "unpacked")?;
    for &entry in entries {
        program.add_root(entry, RootKind::Entry);
    }
    for &address in executed {
        program.add_root(address, RootKind::ResumeTarget);
    }
    program
        .imports
        .extend(cells.iter().map(|(slot, name)| program::Import {
            slot: *slot,
            name: name.clone(),
        }));
    program.origin = Origin::Unpacked;
    program.user_mode = true;
    program.image.drop_unmapped_bytes();
    program.image.index_pages();
    program.finish();
    Ok(program)
}

fn read_input(path: &Path) -> Result<Vec<u8>, &'static str> {
    if path == Path::new("-") {
        return read_limited(io::stdin().lock(), 0);
    }
    let kind = std::fs::metadata(path).map_err(|error| read_failure(&error))?;
    if kind.is_dir() {
        return Err("is a directory");
    }
    if !kind.is_file() {
        return Err("not a regular file");
    }
    if kind.len() > LARGEST_FILE {
        return Err("larger than 2 GiB");
    }

    let file = File::open(path).map_err(|error| read_failure(&error))?;
    read_limited(file, kind.len())
}

fn read_limited(source: impl Read, expected: u64) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::with_capacity(usize::try_from(expected).unwrap_or(0));
    source
        .take(LARGEST_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| read_failure(&error))?;
    if bytes.len() as u64 > LARGEST_FILE {
        return Err("larger than 2 GiB");
    }
    Ok(bytes)
}

fn read_failure(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::NotFound => "no such file",
        io::ErrorKind::PermissionDenied => "permission denied",
        io::ErrorKind::IsADirectory => "is a directory",
        _ => "cannot read file",
    }
}
