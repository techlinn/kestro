use std::fmt::Write as _;
use std::io::{self, Write};

use crate::analysis::{Disassembly, StringUse};
use crate::output::json::{SCHEMA, push_string};

pub(super) fn write_strings(disassembly: &Disassembly<'_>, out: &mut dyn Write) -> io::Result<()> {
    let mut text = String::new();
    for used in disassembly.string_uses() {
        let _ = writeln!(
            text,
            "{:#x}  {}  {}",
            used.address,
            used.text,
            used.users.join(", ")
        );
    }
    out.write_all(text.as_bytes())
}

pub(super) fn write_strings_json(
    disassembly: &Disassembly<'_>,
    file: &str,
    out: &mut dyn Write,
) -> io::Result<()> {
    let mut text = format!("{{\"schema\":{SCHEMA},\"file\":");
    push_string(&mut text, file);
    text.push_str(",\"strings\":[");
    for (index, used) in disassembly.string_uses().iter().enumerate() {
        text.push_str(if index == 0 { "\n" } else { ",\n" });
        push_use(&mut text, used);
    }
    text.push_str("\n]}\n");
    out.write_all(text.as_bytes())
}

fn push_use(text: &mut String, used: &StringUse) {
    let _ = write!(text, "{{\"address\":\"{:#x}\",\"text\":", used.address);
    push_string(text, &used.text);
    text.push_str(",\"functions\":[");
    for (index, user) in used.users.iter().enumerate() {
        text.push_str(if index == 0 { "" } else { "," });
        push_string(text, user);
    }
    text.push_str("]}");
}
