mod analysis;
mod cli;
mod loader;
mod output;

use std::io::{self, Write};
use std::process::ExitCode;

use crate::analysis::Selection;
use crate::cli::{HELP, Invocation, Options, parse_address, parse_arguments};
use crate::output::Mode;

const VERSION: &str = concat!("kestro ", env!("CARGO_PKG_VERSION"), "\n");
const BUILD: &str = concat!(
    "kestro ",
    env!("CARGO_PKG_VERSION"),
    "\ncommit: ",
    env!("KESTRO_COMMIT"),
    "\ntarget: ",
    env!("KESTRO_TARGET"),
    "\n"
);

fn main() -> ExitCode {
    let invocation = match parse_arguments(std::env::args_os().skip(1)) {
        Ok(invocation) => invocation,
        Err(message) => return fail(&message),
    };
    let outcome = match invocation {
        Invocation::Help => output::print_plain(HELP),
        Invocation::Version(false) => output::print_plain(VERSION),
        Invocation::Version(true) => output::print_plain(BUILD),
        Invocation::Disassemble(options) => {
            return each_file(options, |options| disassemble(options).map(|()| true));
        }
        Invocation::Check(options) => return each_file(options, check),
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
        None => loader::load(&options.file, options.raw, describe),
    }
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
