use std::fmt::Write as _;

use crate::output::json_quoted;
use crate::pattern::exports::{Snippet, cheat_engine, clamav_body, clamav_parts, snippet};
use crate::pattern::maker::{Found, Made, Piece, SHOWN_RANKS, masked_runs, reason};
use crate::pattern::yara::{
    best_atom, plain_runs, slow, yara_exact, yara_hex, yara_parts, yara_rule,
};
use crate::pattern::{Pattern, byte_array, c_string, ida, native, x64dbg};

struct Object(String);

impl Object {
    fn new() -> Self {
        Object(String::from("{"))
    }

    fn raw(mut self, key: &str, value: &str) -> Self {
        if self.0.len() > 1 {
            self.0.push(',');
        }
        let _ = write!(self.0, "\"{key}\":{value}");
        self
    }

    fn text(self, key: &str, value: &str) -> Self {
        self.raw(key, &json_quoted(value))
    }

    fn optional(self, key: &str, value: Option<&str>) -> Self {
        let shown = value.map_or_else(|| "null".to_string(), json_quoted);
        self.raw(key, &shown)
    }

    fn number(self, key: &str, value: f64) -> Self {
        let shown = if value.is_finite() {
            format!("{value}")
        } else {
            "null".to_string()
        };
        self.raw(key, &shown)
    }

    fn count(self, key: &str, value: impl std::fmt::Display) -> Self {
        self.raw(key, &value.to_string())
    }

    fn finish(mut self) -> String {
        self.0.push('}');
        self.0
    }
}

fn array(items: impl Iterator<Item = String>) -> String {
    let items: Vec<String> = items.collect();
    format!("[{}]", items.join(","))
}

fn lines(text: &str) -> String {
    array(
        text.lines()
            .filter(|line| !line.trim().is_empty())
            .map(json_quoted),
    )
}

pub(crate) fn plain_or_json(text: String, json: bool) -> String {
    if !json {
        return text;
    }
    let mut shown = Object::new()
        .raw("pattern", "null")
        .raw("notes", &lines(&text))
        .finish();
    shown.push('\n');
    shown
}

pub(crate) fn pattern_json(pattern: &Pattern) -> String {
    let forms = flat_forms(pattern, ("pattern", 0));
    let mut shown = pattern_fields(Object::new(), pattern, &forms).finish();
    shown.push('\n');
    shown
}

struct Forms<'a> {
    yara: Option<String>,
    clamav: Option<String>,
    runs: Vec<&'a [(u8, u8)]>,
}

fn flat_forms<'a>(pattern: &'a Pattern, (name, target): (&str, u8)) -> Forms<'a> {
    Forms {
        yara: yara_exact(pattern),
        clamav: clamav_body(pattern.bytes()).map(|body| format!("{name}:{target}:*:{body}")),
        runs: vec![pattern.bytes()],
    }
}

fn pattern_fields(object: Object, pattern: &Pattern, forms: &Forms<'_>) -> Object {
    let fixed: u32 = pattern
        .bytes()
        .iter()
        .map(|&(_, mask)| mask.count_ones())
        .sum();
    let bytes = array(pattern.bytes().iter().map(|&(value, mask)| {
        Object::new()
            .count("value", value & mask)
            .count("mask", mask)
            .finish()
    }));
    object
        .count("length", pattern.bytes().len())
        .count("fixed_bits", fixed)
        .raw("bytes", &bytes)
        .text("kestro", &native(pattern))
        .optional("ida", ida(pattern).as_deref())
        .optional("x64dbg", x64dbg(pattern).as_deref())
        .optional("c_string", c_string(pattern).as_deref())
        .optional("byte_array", byte_array(pattern).as_deref())
        .optional("yara", forms.yara.as_deref())
        .raw("atom", &atom_json(&forms.runs))
        .optional("clamav", forms.clamav.as_deref())
}

fn atom_json(runs: &[&[(u8, u8)]]) -> String {
    best_atom(runs).map_or_else(
        || "null".to_string(),
        |atom| {
            Object::new()
                .text("bytes", &yara_hex(&atom.bytes))
                .count("offset", atom.offset)
                .count("score", atom.score)
                .count("slow", slow(atom.score))
                .finish()
        },
    )
}

pub(crate) fn made_json(made: &Made<'_>, notes: &str) -> String {
    let pattern = &made.found.pattern;
    let start = made.start();
    let name = format!("kestro_{start:x}");
    let bits = made.frequencies.information(pattern.bytes());
    let information = Object::new()
        .number("bits", bits)
        .number("needed", made.frequencies.needed())
        .number("chance_matches", made.frequencies.chance_matches(bits))
        .finish();
    let object = Object::new()
        .text("start", &format!("{start:#x}"))
        .text("first_instruction", &format!("{:#x}", made.first))
        .count("instructions", made.found.pieces)
        .text("profile", made.profile.name())
        .count("matches", 1);
    let ranking = made
        .ranking
        .iter()
        .take(SHOWN_RANKS)
        .enumerate()
        .map(|(rank, other)| rank_json(made, rank, other));
    let parts = made.parts();
    let body = yara_parts(&parts);
    let forms = Forms {
        yara: Some(format!("{{ {body} }}")),
        clamav: clamav_parts(&parts).map(|clamav| format!("{name}:{}:*:{clamav}", made.target)),
        runs: plain_runs(&parts),
    };
    let mut shown = pattern_fields(object, pattern, &forms)
        .raw("information", &information)
        .text("yara_rule", &yara_rule(&body, &name))
        .text("cheat_engine", &cheat_engine(pattern, &name, made.module))
        .text("rust", &snippet(pattern, Snippet::Rust))
        .text("c", &snippet(pattern, Snippet::C))
        .raw("explain", &array(made.used().iter().map(piece_json)))
        .raw("ranking", &array(ranking))
        .raw("notes", &lines(notes))
        .finish();
    shown.push('\n');
    shown
}

fn rank_json(made: &Made<'_>, rank: usize, other: &Found) -> String {
    Object::new()
        .count("rank", rank + 1)
        .number("stability", other.stability)
        .count("bytes", other.pattern.bytes().len())
        .count("masked", other.masked())
        .number("bits", made.frequencies.information(other.pattern.bytes()))
        .text("start", &format!("{:#x}", made.pieces[other.start].address))
        .text("pattern", &native(&other.pattern))
        .finish()
}

fn piece_json(piece: &Piece) -> String {
    let raw: Vec<String> = piece
        .raw()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    let runs = if piece.left_out().is_some() {
        Vec::new()
    } else {
        masked_runs(piece)
    };
    let masked = array(runs.into_iter().map(|(first, last, class)| {
        Object::new()
            .count("first", first)
            .count("last", last)
            .text("reason", reason(class))
            .finish()
    }));
    let kept = native(&Pattern {
        bytes: piece.bytes.clone(),
    });
    Object::new()
        .text("address", &format!("{:#x}", piece.address))
        .text("bytes", &raw.join(" "))
        .text("kept", &kept)
        .text("text", piece.text())
        .optional("left_out", piece.left_out())
        .optional(
            "also_encoded_as",
            piece.alternative().map(yara_hex).as_deref(),
        )
        .raw("masked", &masked)
        .finish()
}
