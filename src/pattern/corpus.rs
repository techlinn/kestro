use std::fmt::Write as _;
use std::fs::{self, FileType};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::pattern::Pattern;
use crate::pattern::exports::{looks_executable, magic};
use crate::pattern::scan::find_unindexed;

const WORKERS: usize = 4;
const MOST_FILES: usize = 100_000;
const SHOWN_HITS: usize = 4;

enum Outcome {
    NotExecutable,
    Failed,
    Hits(Vec<u64>),
}

pub(crate) fn corpus_text(pattern: &Pattern, dir: &Path, own: &Path) -> Result<String, String> {
    let files = if dir.is_file() {
        vec![dir.to_path_buf()]
    } else if dir.is_dir() {
        files_under(dir)
    } else {
        return Err(format!("{}: no such folder", dir.display()));
    };
    let outcomes = scan_all(&files, pattern);
    let own = fs::canonicalize(own).ok();
    let mut text = format!("\ncorpus {}\n", dir.display());
    let (mut loaded, mut matched, mut other, mut failed) = (0, 0, 0, 0);
    for (file, outcome) in files.iter().zip(&outcomes) {
        let hits = match outcome {
            Some(Outcome::Hits(hits)) => hits,
            Some(Outcome::NotExecutable) => {
                other += 1;
                continue;
            }
            Some(Outcome::Failed) | None => {
                failed += 1;
                continue;
            }
        };
        loaded += 1;
        if hits.is_empty() {
            continue;
        }
        matched += 1;
        let mine = own.is_some() && fs::canonicalize(file).ok() == own;
        text.push_str(&hit_line(file, hits, mine));
    }
    let cut = if files.len() >= MOST_FILES {
        format!(", stopped after {MOST_FILES}")
    } else {
        String::new()
    };
    let _ = writeln!(
        text,
        "{} files{cut}: {loaded} loaded, {matched} with matches, {other} not executable, {failed} failed to load",
        files.len()
    );
    Ok(text)
}

fn hit_line(file: &Path, hits: &[u64], mine: bool) -> String {
    let shown: Vec<String> = hits
        .iter()
        .take(SHOWN_HITS)
        .map(|hit| format!("{hit:#x}"))
        .collect();
    let more = if hits.len() > SHOWN_HITS { ", ..." } else { "" };
    let noun = if hits.len() == 1 { "match" } else { "matches" };
    let note = if mine { " (the input file)" } else { "" };
    format!(
        "{}: {} {noun} at {}{more}{note}\n",
        file.display(),
        hits.len(),
        shown.join(", ")
    )
}

fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut pending = vec![dir.to_path_buf()];
    let mut files = Vec::new();
    while let Some(folder) = pending.pop() {
        let entries: Vec<(PathBuf, FileType)> = fs::read_dir(&folder)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| Some((entry.path(), entry.file_type().ok()?)))
            .collect();
        pending.extend(
            entries
                .iter()
                .filter(|(_, kind)| kind.is_dir())
                .map(|(path, _)| path.clone()),
        );
        files.extend(
            entries
                .into_iter()
                .filter(|(_, kind)| kind.is_file())
                .map(|(path, _)| path),
        );
        if files.len() >= MOST_FILES {
            break;
        }
    }
    files.sort_unstable();
    files.truncate(MOST_FILES);
    files
}

fn scan_all(files: &[PathBuf], pattern: &Pattern) -> Vec<Option<Outcome>> {
    let next = AtomicUsize::new(0);
    let mut outcomes: Vec<Option<Outcome>> = files.iter().map(|_| None).collect();
    let done: Vec<(usize, Outcome)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS.min(files.len()))
            .map(|_| scope.spawn(|| worker(files, &next, pattern)))
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap_or_default())
            .collect()
    });
    for (index, outcome) in done {
        if let Some(slot) = outcomes.get_mut(index) {
            *slot = Some(outcome);
        }
    }
    outcomes
}

fn worker(files: &[PathBuf], next: &AtomicUsize, pattern: &Pattern) -> Vec<(usize, Outcome)> {
    let mut done = Vec::new();
    loop {
        let index = next.fetch_add(1, Ordering::Relaxed);
        let Some(file) = files.get(index) else {
            return done;
        };
        if !magic(file).is_some_and(looks_executable) {
            done.push((index, Outcome::NotExecutable));
            continue;
        }
        let outcome = crate::loader::load(file, None, false).map_or(Outcome::Failed, |program| {
            Outcome::Hits(find_unindexed(&program, pattern))
        });
        done.push((index, outcome));
    }
}
