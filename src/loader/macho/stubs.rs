use crate::loader::fields::{u16_at, u32_at};
use crate::loader::macho::overview::library_names;
use crate::loader::macho::symbols::{symbol_name, symbol_table};
use crate::loader::macho::{MachHeaders, Section};
use crate::loader::program::{Import, Program};

const DYNAMIC_SYMBOLS: u32 = 0xb;
const NON_LAZY_POINTERS: u32 = 6;
const LAZY_POINTERS: u32 = 7;
const SPECIAL_INDEX: u32 = 0x4000_0000;
const SYMBOL_LEN: usize = 16;
const POINTER_LEN: u64 = 8;
const MOST_SLOTS: u64 = 1_000_000;

pub(super) fn read_imports(program: &mut Program, headers: &MachHeaders) {
    let file = program.image.file();
    let (Some(table), Some(indirect)) =
        (symbol_table(file, headers), indirect_table(file, headers))
    else {
        return;
    };
    let libraries = library_names(file, headers);
    let pointer_sections = headers
        .segments
        .iter()
        .flat_map(|segment| &segment.sections)
        .filter(|section| [NON_LAZY_POINTERS, LAZY_POINTERS].contains(&section.kind()));
    let mut imports = Vec::new();
    for section in pointer_sections {
        imports.extend(section_imports(file, section, indirect, |symbol| {
            let name = symbol_name(file, &table, symbol)?;
            let at = table
                .symbols
                .checked_add(usize::try_from(symbol).ok()? * SYMBOL_LEN)?;
            let ordinal = u16_at(file, at + 6).map_or(0, |desc| usize::from(desc >> 8));
            let library = ordinal
                .checked_sub(1)
                .and_then(|index| libraries.get(index));
            let bare = name.strip_prefix('_').unwrap_or(&name);
            Some(library.map_or_else(|| bare.to_string(), |library| format!("{library}!{bare}")))
        }));
    }
    program.imports.extend(
        imports
            .into_iter()
            .map(|(slot, name)| Import { slot, name }),
    );
}

fn indirect_table(file: &[u8], headers: &MachHeaders) -> Option<(usize, u32)> {
    let command = headers
        .commands
        .iter()
        .find(|command| command.kind == DYNAMIC_SYMBOLS)?;
    let offset = usize::try_from(u32_at(file, command.at + 56)?).ok()?;
    Some((offset, u32_at(file, command.at + 60)?))
}

fn section_imports(
    file: &[u8],
    section: &Section,
    (offset, count): (usize, u32),
    name_of: impl Fn(u32) -> Option<String>,
) -> Vec<(u64, String)> {
    let slots = (section.len / POINTER_LEN).min(MOST_SLOTS);
    (0..slots)
        .filter_map(|index| {
            let entry = u64::from(section.first_indirect).checked_add(index)?;
            if entry >= u64::from(count) {
                return None;
            }
            let at = offset.checked_add(usize::try_from(entry).ok()? * 4)?;
            let symbol = u32_at(file, at)?;
            if symbol >= SPECIAL_INDEX {
                return None;
            }
            Some((section.address + index * POINTER_LEN, name_of(symbol)?))
        })
        .collect()
}
