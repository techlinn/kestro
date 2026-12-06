use crate::pattern::Pattern;

const FULL: u8 = 0xff;
const HIGH: u8 = 0xf0;
const LOW: u8 = 0x0f;
const ATOM: usize = 4;
const SLOW: i32 = 38;
const COMMON: [u8; 4] = [0x00, 0x20, 0xcc, 0xff];
const FILLER: [u8; 5] = [0x00, 0x20, 0x90, 0xcc, 0xff];

pub(crate) fn yara_hex(bytes: &[(u8, u8)]) -> String {
    let tokens: Vec<String> = widened(bytes)
        .iter()
        .map(|&(value, mask)| match mask {
            FULL => format!("{value:02X}"),
            HIGH => format!("{:X}?", value >> 4),
            LOW => format!("?{:X}", value & LOW),
            _ => "??".to_string(),
        })
        .collect();
    tokens.join(" ")
}

pub(crate) fn yara_exact(pattern: &Pattern) -> Option<String> {
    pattern
        .bytes()
        .iter()
        .all(|&(_, mask)| matches!(mask, FULL | HIGH | LOW | 0))
        .then(|| format!("{{ {} }}", yara_hex(pattern.bytes())))
}

pub(crate) enum Part {
    Plain(Vec<(u8, u8)>),
    Either(Vec<(u8, u8)>, Vec<(u8, u8)>),
}

pub(crate) fn yara_parts(parts: &[Part]) -> String {
    let tokens: Vec<String> = parts
        .iter()
        .map(|part| match part {
            Part::Plain(bytes) => yara_hex(bytes),
            Part::Either(own, other) => format!("( {} | {} )", yara_hex(own), yara_hex(other)),
        })
        .collect();
    tokens.join(" ")
}

pub(crate) fn plain_runs(parts: &[Part]) -> Vec<&[(u8, u8)]> {
    parts
        .iter()
        .filter_map(|part| match part {
            Part::Plain(bytes) => Some(bytes.as_slice()),
            Part::Either(..) => None,
        })
        .collect()
}

pub(crate) fn yara_rule(body: &str, name: &str) -> String {
    format!(
        "rule {name}\n{{\n    strings:\n        $code = {{ {body} }}\n    condition:\n        $code\n}}\n"
    )
}

pub(crate) struct Atom {
    pub(crate) score: i32,
    pub(crate) run: usize,
    pub(crate) offset: usize,
    pub(crate) bytes: Vec<(u8, u8)>,
}

pub(crate) fn best_atom(runs: &[&[(u8, u8)]]) -> Option<Atom> {
    runs.iter()
        .enumerate()
        .flat_map(|(run, bytes)| {
            windows(&widened(bytes))
                .into_iter()
                .map(move |(offset, bytes)| Atom {
                    score: quality(&bytes),
                    run,
                    offset,
                    bytes,
                })
        })
        .fold(None, |best: Option<Atom>, next| match best {
            Some(kept) if kept.score >= next.score => Some(kept),
            _ => Some(next),
        })
}

pub(crate) fn slow(score: i32) -> bool {
    score < SLOW
}

pub(crate) fn atom_text(runs: &[&[(u8, u8)]]) -> String {
    let Some(Atom {
        score,
        run,
        offset,
        bytes: atom,
    }) = best_atom(runs)
    else {
        return "atom     none: every byte is free\n".to_string();
    };
    let place = if runs.len() > 1 {
        format!("byte {offset} of run {}", run + 1)
    } else {
        format!("byte {offset}")
    };
    let verdict = if slow(score) {
        format!("YARA warns below {SLOW}, so it will say this string may slow down scanning")
    } else {
        format!("YARA warns below {SLOW}")
    };
    format!(
        "atom     {} at {place} scores {score}; {verdict}\n",
        yara_hex(&atom)
    )
}

pub(crate) fn widened(bytes: &[(u8, u8)]) -> Vec<(u8, u8)> {
    bytes
        .iter()
        .map(|&(value, mask)| match mask {
            FULL | HIGH | LOW => (value & mask, mask),
            _ => (0, 0),
        })
        .collect()
}

fn windows(bytes: &[(u8, u8)]) -> Vec<(usize, Vec<(u8, u8)>)> {
    (0..=bytes.len().saturating_sub(ATOM))
        .filter_map(|start| {
            let window = bytes.get(start..bytes.len().min(start + ATOM))?;
            let first = window.iter().position(|&(_, mask)| mask != 0)?;
            let last = window.iter().rposition(|&(_, mask)| mask != 0)?;
            Some((start + first, window.get(first..=last)?.to_vec()))
        })
        .collect()
}

fn quality(atom: &[(u8, u8)]) -> i32 {
    let mut seen = [false; 256];
    let (mut points, mut unique, mut length) = (0i32, 0i32, 0i32);
    for &(value, mask) in atom {
        length += 1;
        points += match mask {
            FULL => byte_points(value),
            HIGH | LOW => 4,
            _ => -10,
        };
        let slot = &mut seen[usize::from(value)];
        if mask == FULL && !*slot {
            *slot = true;
            unique += 1;
        }
    }
    let filler = FILLER.iter().any(|&byte| seen[usize::from(byte)]);
    if unique == 1 && filler {
        points - 10 * length
    } else {
        points + 2 * unique
    }
}

fn byte_points(value: u8) -> i32 {
    if COMMON.contains(&value) {
        12
    } else if value.is_ascii_alphabetic() {
        18
    } else {
        20
    }
}
