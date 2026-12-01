use std::fmt::Write as _;
use std::io::{self, Write};

use crate::analysis::{Disassembly, Evidence, Function, Kind, NameSource};
use crate::output::json::push_string;

pub(super) fn write_function_list(
    disassembly: &Disassembly<'_>,
    out: &mut dyn Write,
) -> io::Result<()> {
    let digits = disassembly.program().image.bitness.pointer_bytes() * 2;
    let mut text = String::from("# addr\tsize\tkind\tsrc\tsect\tname\n");
    out.write_all(text.as_bytes())?;

    for function in disassembly.functions() {
        text.clear();
        let size = function
            .size
            .map_or("-".to_string(), |size| size.to_string());
        let _ = writeln!(
            text,
            "0x{:0digits$x}\t{size}\t{}\t{}\t{}\t{}",
            function.address,
            kind_word(function.kind),
            source_word(function.source),
            field(function.section),
            field(&function.name.to_string())
        );
        out.write_all(text.as_bytes())?;
    }
    Ok(())
}

pub(super) fn write_function_list_json(
    disassembly: &Disassembly<'_>,
    file: &str,
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut text = String::from("{\"file\":");
    push_string(&mut text, file);
    text.push_str(",\"functions\":[");
    out.write_all(text.as_bytes())?;

    for (index, function) in disassembly.functions().iter().enumerate() {
        text.clear();
        text.push_str(if index == 0 { "\n" } else { ",\n" });
        push_function(&mut text, function);
        out.write_all(text.as_bytes())?;
    }
    out.write_all(b"\n]}\n")
}

fn push_function(text: &mut String, function: &Function<'_>) {
    let size = function
        .size
        .map_or("null".to_string(), |size| size.to_string());
    let found_by = match function.evidence {
        Evidence::Flow => "flow",
        Evidence::Pointer => "pointer",
        Evidence::Sweep | Evidence::None => "sweep",
    };
    let _ = write!(
        text,
        "{{\"addr\":\"{:#x}\",\"size\":{size},\"bytes\":{},\"kind\":\"{}\",\"src\":\"{}\",\"found_by\":\"{found_by}\",\"sect\":",
        function.address,
        function.bytes,
        kind_word(function.kind),
        source_word(function.source)
    );
    push_string(text, function.section);
    match function.part_of {
        Some(owner) => {
            let _ = write!(text, ",\"part_of\":\"{owner:#x}\"");
        }
        None => text.push_str(",\"part_of\":null"),
    }
    text.push_str(",\"name\":");
    push_string(text, &function.name.to_string());
    text.push('}');
}

fn kind_word(kind: Kind) -> &'static str {
    match kind {
        Kind::Entry => "entry",
        Kind::TlsCallback => "tls",
        Kind::InitRoutine => "init",
        Kind::ExceptionHandler => "handler",
        Kind::Export => "export",
        Kind::ImportThunk => "thunk",
        Kind::Function => "fn",
    }
}

fn source_word(source: NameSource) -> &'static str {
    match source {
        NameSource::Symbol => "sym",
        NameSource::Export => "exp",
        NameSource::Import => "imp",
        NameSource::Generated => "auto",
    }
}

fn field(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            escape if escape == '\\' || escape.is_control() => {
                let _ = write!(escaped, "\\x{:02x}", u32::from(escape));
            }
            other => escaped.push(other),
        }
    }
    if escaped.is_empty() {
        "-".to_string()
    } else {
        escaped
    }
}
