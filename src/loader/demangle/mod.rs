mod itanium;
mod msvc;
mod rust;

use std::borrow::Cow;

const LONGEST_SHOWN: usize = 4096;

pub(crate) fn shown_name(raw: &str) -> Cow<'_, str> {
    display_name(raw).map_or(Cow::Borrowed(raw), Cow::Owned)
}

pub(crate) fn may_be_mangled(raw: &str) -> bool {
    let name = raw.split_once('!').map_or(raw, |(_, name)| name);
    name.starts_with('?')
        || name.starts_with("_R")
        || name.starts_with("_Z")
        || name.starts_with("__Z")
}

fn display_name(raw: &str) -> Option<String> {
    let (module, name) = match raw.split_once('!') {
        Some((module, name)) => (Some(module), name),
        None => (None, raw),
    };
    let (bare, version) = match name.split_once('@') {
        Some((bare, version)) if !name.starts_with('?') => (bare, Some(version)),
        _ => (name, None),
    };
    let demangled = demangle(bare).filter(|shown| shown.len() <= LONGEST_SHOWN && shown != bare)?;
    let shown = match version {
        Some(version) => format!("{demangled}@{version}"),
        None => demangled,
    };
    Some(match module {
        Some(module) => format!("{module}!{shown}"),
        None => shown,
    })
}

fn demangle(name: &str) -> Option<String> {
    if name.starts_with('?') {
        return msvc::demangle(name);
    }
    if name.starts_with("_R") {
        return rust::v0::demangle(name);
    }
    if name.starts_with("_Z") || name.starts_with("__Z") {
        return rust::legacy::demangle(name).or_else(|| itanium::demangle(name));
    }
    None
}

pub(super) fn itanium_class(type_name: &str) -> Option<String> {
    let starts = type_name.starts_with(|byte: char| byte.is_ascii_digit() || byte == 'N');
    if !starts {
        return None;
    }
    let shown = itanium::demangle(&format!("_ZTS{type_name}"))?;
    shown.strip_prefix("typeinfo name for ").map(str::to_string)
}

pub(super) fn msvc_class(type_name: &str) -> Option<String> {
    let shown = msvc::demangle(&format!("??_7{type_name}6B@"))?;
    let class = shown.strip_prefix("const ")?.strip_suffix("::`vftable'")?;
    Some(class.to_string())
}
