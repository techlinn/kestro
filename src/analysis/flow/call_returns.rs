use crate::analysis::code_map::{MOST_FUNCTIONS, NO_OWNER};
use crate::analysis::hashing::{FastMap, FastSet};

const DISTINCT_RETURNS: usize = 4;
const NO_LINK: u32 = u32::MAX;

// the callee overwrote its return address; each call site is emulated
pub(super) const REWRITTEN_RETURN: i64 = i64::MIN;
pub(super) const FRAME_RETURN: i64 = i64::MIN + 1;
pub(super) const FRAME_WORDS: usize = 4;

pub(super) fn frame_return_words(shift: i64) -> Option<usize> {
    let words = usize::try_from(shift.checked_sub(FRAME_RETURN)?).ok()?;
    (words < FRAME_WORDS).then_some(words)
}

pub(super) struct Resume {
    pub(super) call: u64,
    pub(super) shift: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Exit {
    Unseen,
    Balanced {
        pops: u16,
        gives: Option<(usize, i64)>,
    },
    Registers,
    Reset,
}

impl Exit {
    fn merge(self, other: Exit) -> Exit {
        match (self, other) {
            (Exit::Unseen, exit) | (exit, Exit::Unseen) => exit,
            (Exit::Reset, _) | (_, Exit::Reset) => Exit::Reset,
            (
                Exit::Balanced { pops, gives },
                Exit::Balanced {
                    pops: other_pops,
                    gives: other_gives,
                },
            ) if pops == other_pops => Exit::Balanced {
                pops,
                gives: gives.filter(|_| gives == other_gives),
            },
            _ => Exit::Registers,
        }
    }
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

    fn append(&mut self, chain: &mut Chain, item: T) -> u32 {
        let Ok(index) = u32::try_from(self.items.len()) else {
            return NO_LINK;
        };
        let previous = chain.last;
        self.items.push(item);
        self.next.push(NO_LINK);
        match chain.last {
            NO_LINK => chain.first = index,
            last => self.next[last as usize] = index,
        }
        chain.last = index;
        previous
    }

    fn truncate(&mut self, len: usize, tails: impl Iterator<Item = u32>) {
        self.items.truncate(len);
        self.next.truncate(len);
        for tail in tails {
            if let Some(next) = self.next.get_mut(tail as usize) {
                *next = NO_LINK;
            }
        }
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

#[derive(Clone, Copy)]
struct Function {
    entry: u64,
    shifts: [i64; DISTINCT_RETURNS],
    shift_count: usize,
    exit: Exit,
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
    ids: FastMap<u64, u32>,
    waiting: Links<u64>,
    dependents: Links<u32>,
    linked: FastSet<(u32, u32)>,
    pending: Vec<u32>,
    calls: Vec<u64>,
    journal: Option<CallJournal>,
}

struct CallJournal {
    functions: usize,
    waiting: usize,
    dependents: usize,
    changed: Vec<(u32, Function)>,
    waiting_tails: Vec<u32>,
    dependent_tails: Vec<u32>,
    linked: Vec<(u32, u32)>,
}

impl CallReturns {
    pub(super) fn new() -> Self {
        CallReturns {
            functions: Vec::new(),
            ids: FastMap::default(),
            waiting: Links::new(),
            dependents: Links::new(),
            linked: FastSet::default(),
            pending: Vec::new(),
            calls: Vec::new(),
            journal: None,
        }
    }

    pub(super) fn release_walk_state(&mut self) {
        self.waiting = Links::new();
        self.dependents = Links::new();
        self.linked = FastSet::default();
        self.pending = Vec::new();
        self.calls = Vec::new();
        self.journal = None;
    }

    pub(super) fn begin_journal(&mut self) {
        self.journal = Some(CallJournal {
            functions: self.functions.len(),
            waiting: self.waiting.items.len(),
            dependents: self.dependents.items.len(),
            changed: Vec::new(),
            waiting_tails: Vec::new(),
            dependent_tails: Vec::new(),
            linked: Vec::new(),
        });
    }

    pub(super) fn end_journal(&mut self) {
        self.journal = None;
    }

    pub(super) fn undo_journal(&mut self) {
        let Some(journal) = self.journal.take() else {
            return;
        };
        for &(id, function) in journal.changed.iter().rev() {
            self.functions[id as usize] = function;
        }
        for function in self.functions.drain(journal.functions..) {
            self.ids.remove(&function.entry);
        }
        for pair in &journal.linked {
            self.linked.remove(pair);
        }
        self.waiting
            .truncate(journal.waiting, journal.waiting_tails.into_iter());
        self.dependents
            .truncate(journal.dependents, journal.dependent_tails.into_iter());
    }

    pub(super) fn forget_newest(&mut self, id: u32) {
        if id as usize + 1 == self.functions.len()
            && let Some(function) = self.functions.pop()
        {
            self.ids.remove(&function.entry);
        }
    }

    fn note_change(&mut self, id: u32) {
        let Some(journal) = &mut self.journal else {
            return;
        };
        if (id as usize) < journal.functions {
            journal.changed.push((id, self.functions[id as usize]));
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
            exit: Exit::Unseen,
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

    pub(super) fn exit(&self, id: u32) -> Exit {
        self.functions
            .get(id as usize)
            .map_or(Exit::Reset, |function| function.exit)
    }

    fn merge_exit(&mut self, id: u32, exit: Exit) {
        let Some(old) = self
            .functions
            .get(id as usize)
            .map(|function| function.exit)
        else {
            return;
        };
        let merged = old.merge(exit);
        if merged != old {
            self.note_change(id);
            self.functions[id as usize].exit = merged;
        }
    }

    pub(super) fn wait_for_return(&mut self, callee: u32, call: u64) {
        if (callee as usize) >= self.functions.len() {
            return;
        }
        self.note_change(callee);
        let function = &mut self.functions[callee as usize];
        let tail = self.waiting.append(&mut function.waiting, call);
        if let Some(journal) = &mut self.journal {
            journal.waiting_tails.push(tail);
        }
    }

    pub(super) fn record_return(
        &mut self,
        function: u32,
        shift: i64,
        exit: Exit,
        resumes: &mut Vec<Resume>,
    ) {
        self.pending.clear();
        self.pending.push(function);

        let mut exit = exit;
        while let Some(id) = self.pending.pop() {
            self.merge_exit(id, exit);
            exit = Exit::Reset;
            let Some(function) = self.functions.get_mut(id as usize) else {
                continue;
            };
            if function.shifts().contains(&shift) || function.shift_count >= DISTINCT_RETURNS {
                continue;
            }

            let (waiting, dependents) = (function.waiting, function.dependents);
            self.note_change(id);
            let function = &mut self.functions[id as usize];
            function.shifts[function.shift_count] = shift;
            function.shift_count += 1;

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
        if dependent == provider || dependent as usize >= self.functions.len() {
            return;
        }
        if (provider as usize) >= self.functions.len() {
            return;
        }
        if self.linked.insert((provider, dependent)) {
            self.note_change(provider);
            let function = &mut self.functions[provider as usize];
            let tail = self.dependents.append(&mut function.dependents, dependent);
            if let Some(journal) = &mut self.journal {
                journal.dependent_tails.push(tail);
                journal.linked.push((provider, dependent));
            }
        }

        let function = &self.functions[provider as usize];
        let (shifts, count) = (function.shifts, function.shift_count);
        for &shift in &shifts[..count] {
            self.record_return(dependent, shift, Exit::Reset, resumes);
        }
    }
}
