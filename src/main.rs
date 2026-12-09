mod analysis;
mod cli;
mod loader;
mod output;
mod pattern;

use std::io::{self, Write};
use std::process::ExitCode;

use crate::analysis::Selection;
use crate::cli::{HELP, Invocation, Options, parse_address, parse_arguments};
use crate::output::Mode;

const VERSION: &str = concat!("kestro ", env!("CARGO_PKG_VERSION"), "\n");
const OBJDUMP_VERSION: &str = concat!(
    "kestro ",
    env!("CARGO_PKG_VERSION"),
    " (GNU objdump compatible output)\n"
);
const BUILD: &str = concat!(
    "kestro ",
    env!("CARGO_PKG_VERSION"),
    "\ncommit: ",
    env!("KESTRO_COMMIT"),
    "\ntarget: ",
    env!("KESTRO_TARGET"),
    "\n"
);

fn invoked_as_objdump() -> bool {
    let program = std::env::args_os().next().unwrap_or_default();
    let name = std::path::Path::new(&program)
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    name == "objdump" || name.ends_with("-objdump")
}

fn main() -> ExitCode {
    let invocation = match parse_arguments(std::env::args_os().skip(1), invoked_as_objdump()) {
        Ok(invocation) => invocation,
        Err(message) => return fail(&message),
    };
    let outcome = match invocation {
        Invocation::Help => output::print_plain(HELP),
        Invocation::Version(false) => output::print_plain(VERSION),
        Invocation::Version(true) => output::print_plain(BUILD),
        Invocation::ObjdumpVersion => output::print_plain(OBJDUMP_VERSION),
        Invocation::Completions(shell) => output::print_plain(&cli::completions(shell)),
        Invocation::Manual => output::print_plain(&cli::manual()),
        Invocation::Disassemble(options) => {
            return each_file(options, |options| disassemble(options).map(|()| true));
        }
        Invocation::Check(options) => return each_file(options, check),
        Invocation::Pattern(text, mask, form, json) => pattern::parse(&text, mask.as_deref())
            .and_then(|pattern| {
                let shown = match form {
                    _ if json => pattern::pattern_json(&pattern),
                    Some(form) => pattern::snippet(&pattern, form),
                    None => pattern::describe(&pattern),
                };
                output::print_plain(&shown)
            }),
        Invocation::Scan(options, text, mask) => scan(&options, &text, mask.as_deref()),
        Invocation::ScanList(options, list) => scan_list(&options, &list),
        Invocation::Classes(options, profile) => classes(options, profile),
        Invocation::MakePattern(options, profile) => make_pattern(options, profile, false),
        Invocation::ReferencePattern(options, profile) => make_pattern(options, profile, true),
        Invocation::Diff(options, other) => diff(&options, &other),
    };

    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => fail(&message),
    }
}

fn fail(message: &str) -> ExitCode {
    let _ = writeln!(io::stderr(), "kestro: {message}");
    ExitCode::FAILURE
}

fn scan(options: &Options, text: &str, mask: Option<&str>) -> Result<(), String> {
    let pattern = pattern::parse(text, mask)?;
    let mut text = String::new();
    if !options.file.as_os_str().is_empty() {
        text = pattern::scan_text(&load(options, false)?, &pattern);
    }
    if let Some(dir) = &options.corpus {
        let corpus = pattern::corpus_text(&pattern, dir, &options.file)?;
        text.push_str(if text.is_empty() {
            corpus.trim_start()
        } else {
            &corpus
        });
    }
    output::print_plain(&text)
}

fn read_lines(path: &std::path::Path) -> Result<Vec<String>, String> {
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect())
}

fn scan_list(options: &Options, list: &str) -> Result<(), String> {
    let patterns: Vec<(String, Result<pattern::Pattern, String>)> =
        read_lines(std::path::Path::new(list))?
            .into_iter()
            .map(|line| {
                let mut fields = line.splitn(3, '\t');
                let first = fields.next().unwrap_or_default();
                let (name, body) = match fields.next() {
                    Some(body) => (first.to_string(), body.to_string()),
                    None => match first.split_once(char::is_whitespace) {
                        Some((name, body)) => (name.to_string(), body.trim().to_string()),
                        None => (first.to_string(), String::new()),
                    },
                };
                let parsed = pattern::parse(&body, fields.next());
                (name, parsed)
            })
            .collect();
    let program = load(options, false)?;
    output::print_plain(&pattern::scan_list_text(
        &program,
        &patterns,
        options.view.json,
    ))
}

fn classes(options: Options, profile: pattern::Profile) -> Result<(), String> {
    let program = load(&options, false)?;
    let disassembly = analysis::analyze(&program, options.vendor);
    let query = options.function.unwrap_or_default();
    let selection = disassembly.select(&query, parse_address(&query))?;
    output::print_plain(&pattern::classes_text(&disassembly, selection, profile))
}

fn make_pattern(
    options: Options,
    profile: pattern::Profile,
    reference: bool,
) -> Result<(), String> {
    let program = load(&options, false)?;
    let disassembly = analysis::analyze(&program, options.vendor);
    if let Some(targets) = &options.targets {
        let selections: Vec<_> = read_lines(targets)?
            .into_iter()
            .map(|name| {
                let selection = disassembly.select(&name, parse_address(&name));
                (name, selection)
            })
            .collect();
        let json = options.view.json;
        return output::print_plain(&pattern::batch_text(
            &disassembly,
            &selections,
            profile,
            json,
        )?);
    }
    let query = options.function.unwrap_or_default();
    let selection = disassembly.select(&query, parse_address(&query))?;
    let text = if reference {
        pattern::reference_text(&disassembly, selection, profile)?
    } else {
        let request = pattern::Request {
            own: &options.file,
            against: &options.against,
            corpus: options.corpus.as_deref(),
            form: options.form,
            json: options.view.json,
        };
        pattern::make_text(&disassembly, selection, profile, &request)?
    };
    output::print_plain(&text)
}

fn each_file(mut options: Options, run: fn(&Options) -> Result<bool, String>) -> ExitCode {
    let mut files = vec![std::mem::take(&mut options.file)];
    files.append(&mut options.more);
    let several = files.len() > 1;
    options.view.pager &= !several;
    let headers = several && !options.view.json;
    let (mut gap, mut failed, mut flagged) = ("", false, false);
    for file in files {
        let shown = file.display().to_string();
        options.file = file;
        if headers {
            let _ = output::print_plain(&format!("{gap}==> {shown} <==\n"));
            gap = "\n";
        }
        match run(&options) {
            Ok(clean) => flagged |= !clean,
            Err(message) if several => {
                failed = true;
                let _ = fail(&named_error(&shown, message));
            }
            Err(message) => return fail(&message),
        }
    }
    match (flagged, failed) {
        (true, _) => ExitCode::from(2),
        (false, true) => ExitCode::FAILURE,
        (false, false) => ExitCode::SUCCESS,
    }
}

fn load(options: &Options, describe: bool) -> Result<loader::Program, String> {
    match &options.hex {
        Some(bytes) => loader::load_bytes(bytes.clone(), options.raw, describe),
        None => loader::load_with_debug(
            &options.file,
            options.raw,
            describe,
            options.debug_directories.as_deref(),
        ),
    }
}

fn diff(options: &Options, other: &std::path::Path) -> Result<(), String> {
    let old_program = load(options, false)?;
    let new_program = loader::load(other, options.raw, false)?;
    let old = analysis::analyze(&old_program, options.vendor);
    let new = analysis::analyze(&new_program, options.vendor);
    let files = (options.file.to_string_lossy(), other.to_string_lossy());
    output::print_plain(&pattern::diff_text(
        &old,
        &new,
        (&files.0, &files.1),
        options.view.json,
    ))
}

fn named_error(shown: &str, message: String) -> String {
    if message.starts_with(&format!("{shown}: ")) {
        message
    } else {
        format!("{shown}: {message}")
    }
}

fn check(options: &Options) -> Result<bool, String> {
    let program = load(options, true)?;
    let disassembly = analysis::analyze(&program, options.vendor);
    let name = options.file.to_string_lossy();
    output::check(&disassembly, &name, options.view.json)
}

fn disassemble(options: &Options) -> Result<(), String> {
    let describe = options.view.mode == Mode::Overview;
    let program = load(options, describe)?;
    let disassembly = analysis::analyze(&program, options.vendor);

    if matches!(options.view.mode, Mode::ReferencesTo | Mode::ReferencesFrom) {
        let query = options.function.as_deref().unwrap_or_default();
        let name = options.file.to_string_lossy();
        return output::show_references(
            &disassembly,
            (query, parse_address(query)),
            &options.view,
            &name,
        );
    }
    let range = &options.range;
    let ranged = range.start.is_some() || range.stop.is_some() || range.section.is_some();
    let selection = match &options.function {
        Some(query) => disassembly.select(query, parse_address(query))?,
        None if ranged => {
            disassembly.range_selection(range.section.as_deref(), (range.start, range.stop))?
        }
        None => Selection::Everything,
    };
    let name = options.file.to_string_lossy();
    output::show(&disassembly, selection, &options.view, &name)
}
