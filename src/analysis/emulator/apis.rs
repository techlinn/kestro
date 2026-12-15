use std::sync::OnceLock;

use crate::analysis::hashing::FastMap;

const TABLE: &str = include_str!("api_arguments.txt");
const INLINE: [(&str, &str, u64); 5] = [
    ("kernel32", "InterlockedIncrement", 4),
    ("kernel32", "InterlockedDecrement", 4),
    ("kernel32", "InterlockedExchange", 8),
    ("kernel32", "InterlockedExchangeAdd", 8),
    ("kernel32", "InterlockedCompareExchange", 12),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Cleanup {
    Callee(u64),
    Caller,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Returns {
    Pointer,
    Truth,
    Status,
    Number,
    Nothing,
}

pub(super) struct Api {
    pub(super) dll: &'static str,
    pub(super) name: &'static str,
    pub(super) cleanup: Cleanup,
    pub(super) returns: Returns,
}

struct Table {
    apis: Vec<Api>,
    by_name: FastMap<&'static str, Vec<usize>>,
}

fn table() -> &'static Table {
    static PARSED: OnceLock<Table> = OnceLock::new();
    PARSED.get_or_init(parse)
}

fn parse() -> Table {
    let mut dll = "";
    let mut apis = Vec::new();
    for line in TABLE.lines() {
        if let Some(section) = line
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            dll = section;
            continue;
        }
        let mut fields = line.split(' ');
        let (Some(name), Some(size)) = (fields.next(), fields.next()) else {
            continue;
        };
        let cleanup = match size {
            "c" => Cleanup::Caller,
            bytes => Cleanup::Callee(bytes.parse().unwrap_or(0)),
        };
        let returns = match fields.next() {
            Some("p") => Returns::Pointer,
            Some("b") => Returns::Truth,
            Some("s") => Returns::Status,
            Some("v") => Returns::Nothing,
            _ => Returns::Number,
        };
        apis.push(Api {
            dll,
            name,
            cleanup,
            returns,
        });
    }
    apis.extend(INLINE.iter().map(|&(dll, name, bytes)| Api {
        dll,
        name,
        cleanup: Cleanup::Callee(bytes),
        returns: Returns::Number,
    }));
    let mut by_name: FastMap<&'static str, Vec<usize>> = FastMap::default();
    for (index, api) in apis.iter().enumerate() {
        by_name.entry(api.name).or_default().push(index);
    }
    Table { apis, by_name }
}

pub(super) fn module_key(module: &str) -> String {
    let file = module.rsplit(['\\', '/']).next().unwrap_or(module);
    let lower = file.to_ascii_lowercase();
    let bare = lower.strip_suffix(".dll").unwrap_or(&lower);
    match bare {
        "kernelbase" => "kernel32".to_string(),
        other => other.to_string(),
    }
}

pub(super) fn lookup(procedure: &str) -> Option<&'static Api> {
    let (module, name) = procedure.rsplit_once('!').unwrap_or(("", procedure));
    let module = module_key(module);
    let table = table();
    let candidates = table.by_name.get(name)?;
    let mut apis = candidates.iter().map(|&index| &table.apis[index]);
    let first = apis.clone().next();
    apis.find(|api| api.dll == module).or(first)
}

pub(super) fn exports(module: &str) -> Vec<&'static str> {
    let key = module_key(module);
    table()
        .apis
        .iter()
        .filter(|api| api.dll == key)
        .map(|api| api.name)
        .collect()
}
