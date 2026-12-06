use crate::loader::image::Bitness;
use crate::loader::pe::headers::{DIR_TLS, PeHeaders};
use crate::loader::program::{Program, RootKind};

pub(super) fn read_tls_callbacks(program: &mut Program, headers: &PeHeaders) {
    let directory = headers.directories[DIR_TLS];
    if directory.rva == 0 {
        return;
    }
    let width = headers.bitness.pointer_bytes() as u64;
    let callbacks_field = match headers.bitness {
        Bitness::Bits32 => 12,
        Bitness::Bits64 => 24,
    };
    let tls = headers.va(u64::from(directory.rva));
    let Some(callbacks) = program.image.load_pointer(tls + callbacks_field) else {
        return;
    };

    let image = &program.image;
    let routines: Vec<u64> = image
        .table(callbacks, width, u64::MAX)
        .map_while(|at| image.load_pointer(at).filter(|&callback| callback != 0))
        .collect();
    for &callback in &routines {
        program.add_root(callback, RootKind::TlsCallback);
    }
    program.startup.extend(routines);
}
