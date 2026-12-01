mod elf;
mod fields;
mod image;
mod overview;
mod pe;
mod program;
mod raw;
mod strings;

use std::io;
use std::path::Path;

pub(crate) use image::{Bitness, Image, Region};
pub(crate) use overview::{LayoutRow, Overview, counted_noun};
pub(crate) use program::{FileFormat, Program, Root, RootKind};
pub(crate) use strings::{string_at, whole_string};

pub(super) struct RawCode {
    pub(super) bitness: Bitness,
    pub(super) base: u64,
}

pub(super) fn load(path: &Path, raw: Option<RawCode>, describe: bool) -> Result<Program, String> {
    let file = std::fs::read(path)
        .map_err(|error| format!("{}: {}", path.display(), read_failure(&error)))?;
    let mut program = match raw {
        Some(raw) => raw::read_raw(file, raw.bitness, raw.base, describe)?,
        None if pe::is_pe(&file) => pe::read_pe(file, describe)?,
        None if elf::is_elf(&file) => elf::read_elf(file, describe)?,
        None => {
            return Err("not a PE or ELF file (use --raw 32 or --raw 64 for raw code)".to_string());
        }
    };
    program.image.drop_unmapped_bytes();
    Ok(program)
}

fn read_failure(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::NotFound => "no such file",
        io::ErrorKind::PermissionDenied => "permission denied",
        io::ErrorKind::IsADirectory => "is a directory",
        _ => "cannot read file",
    }
}
