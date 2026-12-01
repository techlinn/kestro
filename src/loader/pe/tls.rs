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
    let tls = headers.image_base + u64::from(directory.rva);
    let Some(callbacks) = program.image.load_pointer(tls + callbacks_field) else {
        return;
    };

    let limit = program.image.file().len() as u64 / width;
    for index in 0..limit {
        let Some(callback) = program.image.load_pointer(callbacks + index * width) else {
            break;
        };
        if callback == 0 {
            break;
        }
        program.add_root(callback, RootKind::TlsCallback);
    }
}
