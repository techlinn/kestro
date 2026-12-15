use std::fmt::Write as _;
use std::io::{self, Write};

use crate::analysis::{Disassembly, Evidence, Function, Kind, NameSource};
use crate::output::json::{SCHEMA, push_string};

pub(super) fn write_function_list(
    disassembly: &Disassembly<'_>,
    out: &mut dyn Write,
) -> io::Result<()> {
    let digits = disassembly.program().image.pointer_width.pointer_bytes() * 2;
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
            source_word(&function),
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
    lines: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut text = format!("{{\"schema\":{SCHEMA},\"file\":");
    push_string(&mut text, file);
    text.push_str(if lines { "}\n" } else { ",\"functions\":[" });
    out.write_all(text.as_bytes())?;

    for (index, function) in disassembly.functions().iter().enumerate() {
        text.clear();
        if !lines {
            text.push_str(if index == 0 { "\n" } else { ",\n" });
        }
        push_function(&mut text, function);
        if lines {
            text.push('\n');
        }
        out.write_all(text.as_bytes())?;
    }
    if lines {
        return Ok(());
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
        "{{\"address\":\"{:#x}\",\"size\":{size},\"bytes\":{},\"kind\":\"{}\",\"source\":\"{}\",\"found_by\":\"{found_by}\",\"section\":",
        function.address,
        function.bytes,
        kind_word(function.kind),
        source_word(function)
    );
    push_string(text, function.section);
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
        Kind::ImportThunk | Kind::JumpThunk => "thunk",
        Kind::Function => "fn",
    }
}

fn source_word(function: &Function<'_>) -> &'static str {
    match function.source {
        NameSource::Symbol => "sym",
        NameSource::Export => "exp",
        NameSource::Import => "imp",
        NameSource::Generated if function.evidence == Evidence::Sweep => "gap",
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
