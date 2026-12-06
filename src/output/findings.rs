use crate::analysis::{Disassembly, Line, LineKind, Note, Selection};
use crate::output::text::note_text;

const HASH_PREFIX: &str = "hash of ";

pub(super) struct Finding {
    pub(super) address: u64,
    pub(super) text: String,
    pub(super) trick: bool,
}

fn finding(address: u64, text: String, trick: bool) -> Finding {
    Finding {
        address,
        text,
        trick,
    }
}

pub(super) fn findings(disassembly: &Disassembly<'_>) -> Vec<Finding> {
    let mut found = Vec::new();
    for part in disassembly.parts(Selection::Everything) {
        disassembly.each_line_in(part, Selection::Everything, &mut |line| {
            line_findings(line, &mut found);
        });
    }
    with_layers(disassembly, found)
}

pub(super) fn with_layers(disassembly: &Disassembly<'_>, mut found: Vec<Finding>) -> Vec<Finding> {
    for (number, layer) in disassembly.layers().iter().enumerate() {
        let text = format!(
            "layer {} unpacked, written by {:#x}",
            number + 1,
            layer.writer
        );
        found.push(finding(layer.start, text, true));
    }
    found.sort_by_key(|found| found.address);
    found
}

pub(super) fn line_findings(line: &Line<'_>, found: &mut Vec<Finding>) {
    let address = line.address;
    if line.kind == LineKind::Junk {
        found.push(finding(
            address,
            format!("junk bytes, {}", line.bytes.len()),
            true,
        ));
    }
    if let Some(outer) = line.inside {
        let text = format!("overlaps the instruction at {outer:#x}");
        found.push(finding(address, text, true));
    }
    if let Some((text, trick)) = line.note.and_then(trick_note) {
        found.push(finding(address, text, trick));
    }
    if let Some(name) = line
        .string
        .as_deref()
        .and_then(|text| text.strip_prefix(HASH_PREFIX))
    {
        found.push(finding(
            address,
            format!("import name hash for {name}"),
            true,
        ));
    }
}

fn trick_note(note: Note) -> Option<(String, bool)> {
    let trick = matches!(
        note,
        Note::ReturnsTo(_)
            | Note::Flattened(_)
            | Note::LongMode
            | Note::BytecodeDispatch(_)
            | Note::FaultsTo(_)
            | Note::ResumesAt(_)
    );
    let text = match note {
        Note::AlwaysTaken | Note::NeverTaken => {
            format!("constant condition, branch {}", note_text(note))
        }
        Note::ReturnsTo(address) => format!("edited return address, returns to {address:#x}"),
        Note::Target(address) => format!("jump or return to the constant address {address:#x}"),
        Note::Flattened(address) => format!("flattened control flow, really goes to {address:#x}"),
        Note::LongMode => "switches to 64-bit code".to_string(),
        Note::NoEffect => "instruction with no effect".to_string(),
        Note::WritesCode(_)
        | Note::BytecodeDispatch(_)
        | Note::SehHandler(_)
        | Note::FaultsTo(_)
        | Note::ResumesAt(_) => note_text(note),
        Note::JumpTable(_) | Note::Handler(_) | Note::SystemCall(..) => return None,
    };
    Some((text, trick))
}
