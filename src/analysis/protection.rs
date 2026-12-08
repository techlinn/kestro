use crate::analysis::{CodeSummary, Disassembly};
use crate::loader::{Image, LayoutRow};

pub(crate) struct Sections<'a> {
    pub(crate) image: &'a Image,
    rows: &'a [LayoutRow],
}

impl<'a> Sections<'a> {
    pub(crate) fn new(disassembly: &Disassembly<'a>) -> Self {
        let program = disassembly.program;
        let rows = program
            .overview
            .as_ref()
            .map_or(&[][..], |overview| overview.layout.as_slice());
        Sections {
            image: &program.image,
            rows,
        }
    }

    pub(crate) fn row(&self, address: u64) -> Option<&'a LayoutRow> {
        self.rows.iter().find(|row| {
            row.address != 0 && address >= row.address && address - row.address < row.memory_size
        })
    }

    fn name(&self, address: u64) -> String {
        self.row(address)
            .map(|row| row.name.trim())
            .filter(|name| !name.is_empty())
            .map_or_else(|| format!("{address:#x}"), str::to_string)
    }
}

fn push_new(found: &mut Vec<String>, text: String) {
    if !found.contains(&text) {
        found.push(text);
    }
}

impl Disassembly<'_> {
    pub(crate) fn protection(&self, summary: &CodeSummary) -> Vec<String> {
        let sections = Sections::new(self);
        let mut found = Vec::new();
        for layer in &self.layers {
            let name = sections.name(layer.start);
            let text = if sections.image.is_backed(layer.start) {
                format!("decodes code in {name}")
            } else if sections.row(layer.start).is_some() {
                format!("fills empty section {name} with code")
            } else {
                format!("writes code to allocated memory at {name}")
            };
            push_new(&mut found, text);
        }
        for &(from, to) in &summary.tail_jumps {
            let text = format!(
                "jumps from {} to {to:#x} in {}",
                sections.name(from),
                sections.name(to)
            );
            push_new(&mut found, text);
        }
        if let Some(reader) = self.flow.own_code_reader() {
            found.push(format!("reads its own instructions at {reader:#x}"));
        }
        found.extend(self.hashed_imports());
        found
    }

    fn hashed_imports(&self) -> Option<String> {
        let count = self.flow.hash_count();
        if count == 0 {
            return None;
        }
        let names = if count == 1 { "name" } else { "names" };
        Some(if self.program.imports.is_empty() {
            format!("imports only by hash ({count} {names})")
        } else {
            format!("finds {count} API {names} by hash")
        })
    }
}
