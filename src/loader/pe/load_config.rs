use crate::loader::image::Bitness;
use crate::loader::pe::headers::{DIR_LOAD_CONFIG, PeHeaders};
use crate::loader::program::{Program, RANK_RECOVERED, RootKind};

struct TableFields {
    safe_seh_table: u64,
    guard_cf_table: u64,
    guard_flags: u64,
    long_jump_table: u64,
    continuation_table: u64,
}

const FIELDS_32: TableFields = TableFields {
    safe_seh_table: 64,
    guard_cf_table: 80,
    guard_flags: 88,
    long_jump_table: 112,
    continuation_table: 164,
};
const FIELDS_64: TableFields = TableFields {
    safe_seh_table: 96,
    guard_cf_table: 128,
    guard_flags: 144,
    long_jump_table: 176,
    continuation_table: 264,
};
const COOKIE: Option<&str> = Some("__security_cookie");
const CHECK: Option<&str> = Some("__guard_check_icall_fptr");
const DISPATCH: Option<&str> = Some("__guard_dispatch_icall_fptr");
const XFG_CHECK: Option<&str> = Some("__guard_xfg_check_icall_fptr");
const XFG_DISPATCH: Option<&str> = Some("__guard_xfg_dispatch_icall_fptr");
const XFG_TABLE: Option<&str> = Some("__guard_xfg_table_dispatch_icall_fptr");
type Cells = [(u64, Option<&'static str>); 10];
const LOADER_CELLS_32: Cells = [
    (0x3c, COOKIE),
    (0x48, CHECK),
    (0x4c, DISPATCH),
    (0x84, None),
    (0x90, None),
    (0xac, XFG_CHECK),
    (0xb0, XFG_DISPATCH),
    (0xb4, XFG_TABLE),
    (0xb8, None),
    (0xbc, None),
];
const LOADER_CELLS_64: Cells = [
    (0x58, COOKIE),
    (0x70, CHECK),
    (0x78, DISPATCH),
    (0xd8, None),
    (0xe8, None),
    (0x118, XFG_CHECK),
    (0x120, XFG_DISPATCH),
    (0x128, XFG_TABLE),
    (0x130, None),
    (0x138, None),
];
const GUARD_TABLE_PRESENT: u64 = 0x400;
const LONG_JUMP_TABLE_PRESENT: u64 = 0x1_0000;
const CONTINUATION_TABLE_PRESENT: u64 = 0x40_0000;
const GUARD_STRIDE_SHIFT: u64 = 28; // extra bytes per entry live in the top nibble

pub(super) fn read_load_config_roots(program: &mut Program, headers: &PeHeaders) {
    let directory = headers.directories[DIR_LOAD_CONFIG];
    if directory.rva == 0 {
        return;
    }
    let config = headers.va(u64::from(directory.rva));
    let Some(declared_len) = program.image.load(config, 4) else {
        return;
    };

    let wide = headers.bitness == Bitness::Bits64;
    let fields = if wide { FIELDS_64 } else { FIELDS_32 };
    mark_loader_cells(program, config, declared_len, wide);
    if !wide && declared_len >= fields.safe_seh_table + 8 {
        read_rva_table(
            program,
            config + fields.safe_seh_table,
            4,
            RootKind::SafeSehHandler,
        );
    }
    if declared_len < fields.guard_flags + 4 {
        return;
    }

    let flags = program
        .image
        .load(config + fields.guard_flags, 4)
        .unwrap_or(0);
    let stride = 4 + (flags >> GUARD_STRIDE_SHIFT);
    let tables = [
        (
            GUARD_TABLE_PRESENT,
            fields.guard_cf_table,
            RootKind::GuardCfTarget,
        ),
        (
            LONG_JUMP_TABLE_PRESENT,
            fields.long_jump_table,
            RootKind::ResumeTarget,
        ),
        (
            CONTINUATION_TABLE_PRESENT,
            fields.continuation_table,
            RootKind::ResumeTarget,
        ),
    ];
    let width = u64::try_from(program.image.bitness.pointer_bytes()).unwrap_or(8);
    for (present, field, kind) in tables {
        if flags & present != 0 && declared_len >= field + 2 * width {
            read_rva_table(program, config + field, stride, kind);
        }
    }
}

// the cookie and the guard function pointers, which the loader or CRT overwrite
fn mark_loader_cells(program: &mut Program, config: u64, declared_len: u64, wide: bool) {
    let (fields, width) = if wide {
        (&LOADER_CELLS_64[..], 8)
    } else {
        (&LOADER_CELLS_32[..], 4)
    };
    for &(field, name) in fields
        .iter()
        .filter(|&&(field, _)| declared_len >= field + width)
    {
        let cell = program.image.load_pointer(config + field).unwrap_or(0);
        if cell == 0 {
            continue;
        }
        program.image.add_loader_written(cell);
        if let Some(name) = name {
            program.add_ranked_symbol(cell, name, (false, None), RANK_RECOVERED);
        }
    }
}

fn read_rva_table(program: &mut Program, pointer_at: u64, stride: u64, kind: RootKind) {
    let width = program.image.bitness.pointer_bytes();
    let (Some(table), Some(count)) = (
        program.image.load_pointer(pointer_at),
        program.image.load(pointer_at + width as u64, width),
    ) else {
        return;
    };
    if table == 0 {
        return;
    }

    let image = &program.image;
    let targets: Vec<u64> = image
        .table(table, stride, count)
        .filter_map(|at| image.load(at, 4))
        .map(|rva| image.base + rva)
        .collect();
    for target in targets {
        program.add_root(target, kind);
    }
}
