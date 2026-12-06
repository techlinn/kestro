use crate::loader::fields::bytes_at;
use crate::loader::overview::readable;

const CERTIFICATE_HEADER: usize = 8;
const PKCS_SIGNED_DATA: u16 = 2;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const OBJECT: u8 = 0x06;
const CONTEXT_ZERO: u8 = 0xa0;
const BMP_STRING: u8 = 0x1e;
const COMMON_NAME: [u8; 3] = [0x55, 0x04, 0x03];
const ORGANIZATION: [u8; 3] = [0x55, 0x04, 0x0a];
const MOST_CHILDREN: usize = 4096;
const LONGEST_NAME: usize = 128;

#[derive(Clone, Copy)]
struct Element<'d> {
    tag: u8,
    body: &'d [u8],
}

pub(super) fn signer(file: &[u8], (offset, size): (u64, u64)) -> Option<(String, String)> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let certificate = bytes_at(file, start, len)?;
    let kind = u16::from_le_bytes([*certificate.get(6)?, *certificate.get(7)?]);
    if kind != PKCS_SIGNED_DATA {
        return None;
    }
    let (content, _) = element(certificate.get(CERTIFICATE_HEADER..)?)?;
    let wrapped = child(content, CONTEXT_ZERO)?;
    let signed = first(wrapped.body)?;
    let parts = children(signed.body);
    let certificates = parts.iter().find(|part| part.tag == CONTEXT_ZERO)?;
    let infos = parts.iter().rev().find(|part| part.tag == SET)?;
    let info = first(infos.body)?;
    let identity = children(info.body)
        .into_iter()
        .find(|part| part.tag == SEQUENCE)?;
    let serial = child(identity, INTEGER)?;
    let tbs = children(certificates.body)
        .into_iter()
        .filter_map(|certificate| first(certificate.body))
        .find(|tbs| child(*tbs, INTEGER).is_some_and(|number| number.body == serial.body))?;
    let names: Vec<Element<'_>> = children(tbs.body)
        .into_iter()
        .filter(|part| part.tag == SEQUENCE)
        .collect();
    let issuer = names.get(1).and_then(|name| name_text(*name))?;
    let subject = names.get(3).and_then(|name| name_text(*name))?;
    Some((subject, issuer))
}

fn element(bytes: &[u8]) -> Option<(Element<'_>, &[u8])> {
    let tag = *bytes.first()?;
    let first_len = *bytes.get(1)?;
    let (len, header) = if first_len < 0x80 {
        (usize::from(first_len), 2)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let digits = bytes.get(2..2 + count)?;
        let len = digits
            .iter()
            .fold(0usize, |len, &digit| (len << 8) | usize::from(digit));
        (len, 2 + count)
    };
    let body = bytes.get(header..header.checked_add(len)?)?;
    Some((Element { tag, body }, bytes.get(header + len..)?))
}

fn children(body: &[u8]) -> Vec<Element<'_>> {
    let mut found = Vec::new();
    let mut rest = body;
    while !rest.is_empty() && found.len() < MOST_CHILDREN {
        let Some((part, after)) = element(rest) else {
            break;
        };
        found.push(part);
        rest = after;
    }
    found
}

fn first(body: &[u8]) -> Option<Element<'_>> {
    element(body).map(|(part, _)| part)
}

fn child(parent: Element<'_>, tag: u8) -> Option<Element<'_>> {
    children(parent.body)
        .into_iter()
        .find(|part| part.tag == tag)
}

fn name_text(name: Element<'_>) -> Option<String> {
    let mut organization = None;
    for set in children(name.body) {
        let pair = first(set.body).map(|pair| children(pair.body));
        let Some([kind, value]) = pair.as_deref() else {
            continue;
        };
        if kind.tag != OBJECT {
            continue;
        }
        if kind.body == COMMON_NAME {
            return Some(text(*value));
        }
        if kind.body == ORGANIZATION {
            organization = Some(text(*value));
        }
    }
    organization
}

fn text(value: Element<'_>) -> String {
    let body = &value.body[..value.body.len().min(LONGEST_NAME)];
    let decoded: String = if value.tag == BMP_STRING {
        let units = body
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_be_bytes(pair));
        char::decode_utf16(units)
            .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect()
    } else {
        std::str::from_utf8(body).map_or_else(|_| readable(body), str::to_string)
    };
    decoded
        .chars()
        .map(|letter| if letter.is_control() { '?' } else { letter })
        .collect()
}
