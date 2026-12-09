mod debug_sections;
mod dwarf_expression;
mod dynamic;
mod eh_frame;
mod headers;
mod mapping;
mod notes;
mod object;
mod overview;
mod symbols;

pub(super) use debug_sections::elf_debug;
pub(super) use headers::is_elf;

use crate::loader::elf::dynamic::{apply_relocations, read_dynamic, read_dynamic_roots};
use crate::loader::elf::eh_frame::read_frames;
use crate::loader::elf::headers::{TYPE_OBJECT, parse_headers};
use crate::loader::elf::mapping::map_like_kernel;
use crate::loader::elf::object::map_object;
use crate::loader::elf::symbols::read_symbols;
use crate::loader::program::{FileFormat, Import, Program, RootKind};

pub(super) fn read_elf(file: Vec<u8>, describe: bool) -> Result<Program, String> {
    let mut headers = parse_headers(&file)?;
    let (image, imports) = if headers.ident.kind == TYPE_OBJECT {
        let object = map_object(file, &mut headers);
        (object.image, object.imports)
    } else {
        (map_like_kernel(file, &headers), Vec::new())
    };
    let dynamic = read_dynamic(&image, &headers);
    let mut program = Program::new(FileFormat::Elf, image);
    program.imports.extend(
        imports
            .into_iter()
            .map(|(slot, name)| Import { slot, name }),
    );

    if headers.entry != 0 && program.image.is_backed(headers.entry) {
        program.entry = Some(headers.entry);
        program.add_root(headers.entry, RootKind::Entry);
    }

    program.relocatable = headers.position_independent;
    apply_relocations(&mut program, &dynamic);
    read_dynamic_roots(&mut program, &dynamic);
    let disagreements = read_symbols(&mut program, &headers, &dynamic);
    let expressions = read_frames(&mut program, &headers);
    if describe {
        let mut described = overview::describe(&headers, &dynamic, &program, &expressions);
        for text in disagreements {
            described.anomaly("symbol-tables", text);
        }
        program.overview = Some(described);
    }
    Ok(program)
}
