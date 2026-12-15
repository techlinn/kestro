use crate::loader::image::{Bitness, Image, Region, Span};
use crate::loader::overview::{LayoutRow, Overview, Permissions};
use crate::loader::program::{FileFormat, Program, RootKind};

pub(super) fn read_raw(
    file: Vec<u8>,
    bitness: Bitness,
    base: u64,
    describe: bool,
) -> Result<Program, String> {
    let mut program = read_named(file, (bitness, base), describe, "raw")?;
    program.entry = Some(base);
    program.add_root(base, RootKind::Entry);
    Ok(program)
}

pub(super) fn read_named(
    file: Vec<u8>,
    (bitness, base): (Bitness, u64),
    describe: bool,
    name: &str,
) -> Result<Program, String> {
    let len = file.len();
    let end = base
        .checked_add(len as u64)
        .ok_or("raw image does not fit the address space")?;

    if bitness == Bitness::Bits32 && end > 1 << 32 {
        return Err("raw image does not fit the address space".to_string());
    }
    let mut image = Image::new(bitness, base, file);
    image.map_span(Span {
        start: base,
        file_range: 0..len,
        virtual_len: len as u64,
    });
    image.add_region(Region {
        start: base,
        end,
        name: name.to_string(),
        executable: true,
        code: true,
        writable: true,
    });

    let mut program = Program::new(FileFormat::Raw, image);
    if describe {
        program.overview = Some(raw_overview(&program, base, end));
    }
    Ok(program)
}

fn raw_overview(program: &Program, base: u64, end: u64) -> Overview {
    let file = program.image.file();
    let bits = program.image.bitness.bits();
    let mut overview = Overview::new(file.len(), format!("raw {bits}-bit x86 code"), "regions");
    overview.fact("entry", format!("{base:#x}, the first byte"));
    overview.layout.push(LayoutRow {
        name: "raw".to_string(),
        address: base,
        memory_size: end - base,
        file_offset: 0,
        file_size: file.len() as u64,
        permissions: Permissions {
            read: true,
            write: true,
            execute: true,
        },
        note: String::new(),
    });
    overview
}
