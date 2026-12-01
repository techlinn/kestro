use std::io::{self, Write};
use std::num::NonZero;
use std::panic;
use std::thread::{self, Scope};

use crate::analysis::{Disassembly, Part, Selection};

const MOST_WORKERS: usize = 8;

pub(super) type FormatPart<'f> = dyn Fn(Part, bool, &mut String) + Sync + 'f;

pub(super) fn write_parts(
    disassembly: &Disassembly<'_>,
    selection: Selection,
    out: &mut dyn Write,
    format_part: &FormatPart<'_>,
) -> io::Result<()> {
    let parts = disassembly.parts(selection);
    let workers = thread::available_parallelism()
        .map_or(1, NonZero::get)
        .min(MOST_WORKERS);
    let mut buffers: Vec<String> = (0..workers).map(|_| String::new()).collect();

    for (batch_index, batch) in parts.chunks(workers).enumerate() {
        let first_index = batch_index * workers;
        buffers = format_batch(batch, first_index, format_part, buffers);
        for text in &buffers[..batch.len()] {
            out.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}

struct Job {
    part: Part,
    first: bool,
    text: String,
}

fn format_batch(
    batch: &[Part],
    first_index: usize,
    format_part: &FormatPart<'_>,
    buffers: Vec<String>,
) -> Vec<String> {
    let mut buffers = buffers.into_iter();
    let jobs: Vec<Job> = batch
        .iter()
        .enumerate()
        .map(|(slot, &part)| Job {
            part,
            first: first_index + slot == 0,
            text: buffers.next().unwrap_or_default(),
        })
        .collect();
    let idle: Vec<String> = buffers.collect();

    let mut done = if jobs.len() == 1 {
        jobs.into_iter()
            .map(|job| run_job(job, format_part))
            .collect()
    } else {
        thread::scope(|scope| run_in_parallel(scope, jobs, format_part))
    };
    done.extend(idle);
    done
}

fn run_in_parallel<'scope, 'env>(
    scope: &'scope Scope<'scope, 'env>,
    jobs: Vec<Job>,
    format_part: &'env FormatPart<'_>,
) -> Vec<String> {
    let handles: Vec<_> = jobs
        .into_iter()
        .map(|job| scope.spawn(move || run_job(job, format_part)))
        .collect();
    handles
        .into_iter()
        .map(|handle| {
            handle
                .join()
                .unwrap_or_else(|payload| panic::resume_unwind(payload))
        })
        .collect()
}

fn run_job(job: Job, format_part: &FormatPart<'_>) -> String {
    let Job {
        part,
        first,
        mut text,
    } = job;
    text.clear();
    format_part(part, first, &mut text);
    text
}
