mod dynamic;
mod eh_frame;
mod headers;
mod mapping;
mod overview;
mod symbols;

pub(super) use headers::is_elf;

use crate::loader::elf::dynamic::{apply_relocations, read_dynamic, read_dynamic_roots};
use crate::loader::elf::eh_frame::read_frame_starts;
use crate::loader::elf::headers::parse_headers;
use crate::loader::elf::mapping::map_like_kernel;
use crate::loader::elf::symbols::read_symbols;
use crate::loader::program::{FileFormat, Program, RootKind};

pub(super) fn read_elf(file: Vec<u8>, describe: bool) -> Result<Program, String> {
    let headers = parse_headers(&file)?;
    let dynamic = read_dynamic(&file, &headers);
    let image = map_like_kernel(file, &headers);
    let mut program = Program::new(FileFormat::Elf, image);

    if headers.entry != 0 && program.image.is_backed(headers.entry) {
        program.entry = Some(headers.entry);
        program.add_root(headers.entry, RootKind::Entry);
    }

    program.relocatable = headers.position_independent;
    apply_relocations(&mut program, &dynamic);
    read_dynamic_roots(&mut program, &dynamic);
    read_symbols(&mut program, &headers, &dynamic);
    read_frame_starts(&mut program, &headers);
    if describe {
        program.overview = Some(overview::describe(&headers, &dynamic, &program));
    }
    Ok(program)
}
