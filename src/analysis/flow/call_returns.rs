use std::collections::HashMap;

use crate::analysis::code_map::{MOST_FUNCTIONS, NO_OWNER};

const DISTINCT_RETURNS: usize = 4;
const NO_LINK: u32 = u32::MAX;

pub(super) struct Resume {
    pub(super) call: u64,
    pub(super) shift: i64,
}

#[derive(Clone, Copy)]
struct Chain {
    first: u32,
    last: u32,
}

const EMPTY_CHAIN: Chain = Chain {
    first: NO_LINK,
    last: NO_LINK,
};

struct Links<T> {
    items: Vec<T>,
    next: Vec<u32>,
}

impl<T: Copy> Links<T> {
    fn new() -> Self {
        Links {
            items: Vec::new(),
            next: Vec::new(),
        }
    }

    fn append(&mut self, chain: &mut Chain, item: T) {
        let Ok(index) = u32::try_from(self.items.len()) else {
            return;
        };
        self.items.push(item);
        self.next.push(NO_LINK);
        match chain.last {
            NO_LINK => chain.first = index,
            last => self.next[last as usize] = index,
        }
        chain.last = index;
    }

    fn last(&self, chain: Chain) -> Option<T> {
        self.items.get(chain.last as usize).copied()
    }

    fn collect_into(&self, chain: Chain, out: &mut Vec<T>) {
        let mut link = chain.first;
        for _ in 0..self.items.len() {
            let Some(&item) = self.items.get(link as usize) else {
                return;
            };
            out.push(item);
            link = self.next[link as usize];
        }
    }
}

struct Function {
    entry: u64,
    shifts: [i64; DISTINCT_RETURNS],
    shift_count: usize,
    waiting: Chain,
    dependents: Chain,
}

impl Function {
    fn shifts(&self) -> &[i64] {
        &self.shifts[..self.shift_count]
    }
}

pub(crate) struct CallReturns {
    functions: Vec<Function>,
    ids: HashMap<u64, u32>,
    waiting: Links<u64>,
    dependents: Links<u32>,
    pending: Vec<u32>,
    calls: Vec<u64>,
}

impl CallReturns {
    pub(super) fn new() -> Self {
        CallReturns {
            functions: Vec::new(),
            ids: HashMap::new(),
            waiting: Links::new(),
            dependents: Links::new(),
            pending: Vec::new(),
            calls: Vec::new(),
        }
    }

    pub(super) fn function_id(&mut self, entry: u64) -> u32 {
        if let Some(&id) = self.ids.get(&entry) {
            return id;
        }
        let Ok(id) = u32::try_from(self.functions.len()) else {
            return NO_OWNER;
        };
        if self.functions.len() >= MOST_FUNCTIONS {
            return NO_OWNER;
        }

        self.functions.push(Function {
            entry,
            shifts: [0; DISTINCT_RETURNS],
            shift_count: 0,
            waiting: EMPTY_CHAIN,
            dependents: EMPTY_CHAIN,
        });
        self.ids.insert(entry, id);
        id
    }

    pub(super) fn known_function(&self, entry: u64) -> Option<u32> {
        self.ids.get(&entry).copied()
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = u64> + '_ {
        self.functions.iter().map(|function| function.entry)
    }

    pub(crate) fn entry(&self, id: u32) -> Option<u64> {
        self.functions
            .get(id as usize)
            .map(|function| function.entry)
    }

    pub(super) fn return_shifts(&self, id: u32) -> &[i64] {
        self.functions
            .get(id as usize)
            .map_or(&[], Function::shifts)
    }

    pub(super) fn wait_for_return(&mut self, callee: u32, call: u64) {
        if let Some(function) = self.functions.get_mut(callee as usize) {
            self.waiting.append(&mut function.waiting, call);
        }
    }

    pub(super) fn record_return(&mut self, function: u32, shift: i64, resumes: &mut Vec<Resume>) {
        self.pending.clear();
        self.pending.push(function);

        while let Some(id) = self.pending.pop() {
            let Some(function) = self.functions.get_mut(id as usize) else {
                continue;
            };
            if function.shifts().contains(&shift) || function.shift_count >= DISTINCT_RETURNS {
                continue;
            }

            function.shifts[function.shift_count] = shift;
            function.shift_count += 1;
            let (waiting, dependents) = (function.waiting, function.dependents);

            self.calls.clear();
            self.waiting.collect_into(waiting, &mut self.calls);
            resumes.extend(self.calls.iter().map(|&call| Resume { call, shift }));
            self.dependents.collect_into(dependents, &mut self.pending);
        }
    }

    pub(super) fn returns_like(
        &mut self,
        dependent: u32,
        provider: u32,
        resumes: &mut Vec<Resume>,
    ) {
        if dependent == provider || dependent == NO_OWNER {
            return;
        }
        let Some(function) = self.functions.get_mut(provider as usize) else {
            return;
        };
        if self.dependents.last(function.dependents) != Some(dependent) {
            self.dependents.append(&mut function.dependents, dependent);
        }

        let (shifts, count) = (function.shifts, function.shift_count);
        for &shift in &shifts[..count] {
            self.record_return(dependent, shift, resumes);
        }
    }
}
