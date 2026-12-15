const HASH_DIGITS: usize = 16;
const MOST_PARTS: usize = 256;

fn parts(name: &str) -> Option<Vec<&[u8]>> {
    let body = name.strip_prefix("_ZN")?.as_bytes();
    let mut pos = 0;
    let mut parts = Vec::new();
    while body.get(pos) != Some(&b'E') {
        let digits = body
            .get(pos..)?
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        let len: usize = std::str::from_utf8(body.get(pos..pos + digits)?)
            .ok()?
            .parse()
            .ok()?;
        pos += digits;
        parts.push(body.get(pos..pos.checked_add(len)?)?);
        pos += len;
        if parts.len() > MOST_PARTS {
            return None;
        }
    }
    let rest = body.get(pos + 1..)?;
    let hash = parts.pop()?;
    let hashed = hash.len() == HASH_DIGITS + 1
        && hash.first() == Some(&b'h')
        && hash.iter().skip(1).all(u8::is_ascii_hexdigit);
    (hashed && !parts.is_empty() && (rest.is_empty() || rest.first() == Some(&b'.')))
        .then_some(parts)
}

pub(in crate::loader::demangle) fn demangle(name: &str) -> Option<String> {
    let parts = parts(name)?;
    let shown: Option<Vec<String>> = parts.iter().map(|part| decoded(part)).collect();
    Some(shown?.join("::"))
}

fn decoded(part: &[u8]) -> Option<String> {
    let mut rest = if part.starts_with(b"_$") {
        part.get(1..)?
    } else {
        part
    };
    let mut text = String::new();
    while let Some(&byte) = rest.first() {
        let (piece, used) = match byte {
            b'$' => escape(rest)?,
            b'.' if rest.get(1) == Some(&b'.') => ("::".to_string(), 2),
            _ => (char::from(byte).to_string(), 1),
        };
        text.push_str(&piece);
        rest = rest.get(used..)?;
    }
    Some(text)
}

fn escape(rest: &[u8]) -> Option<(String, usize)> {
    let end = rest.iter().skip(1).position(|&byte| byte == b'$')? + 1;
    let code = std::str::from_utf8(rest.get(1..end)?).ok()?;
    let text = match code {
        "SP" => "@".to_string(),
        "BP" => "*".to_string(),
        "RF" => "&".to_string(),
        "LT" => "<".to_string(),
        "GT" => ">".to_string(),
        "LP" => "(".to_string(),
        "RP" => ")".to_string(),
        "C" => ",".to_string(),
        _ => {
            let value = u32::from_str_radix(code.strip_prefix('u')?, 16).ok()?;
            char::from_u32(value)?.to_string()
        }
    };
    Some((text, end + 1))
}
