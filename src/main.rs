mod analysis;
mod cli;
mod loader;
mod output;

use std::io::{self, Write};
use std::process::ExitCode;

use crate::analysis::Selection;
use crate::cli::{HELP, Invocation, Options, parse_address, parse_arguments};
use crate::output::Mode;

fn main() -> ExitCode {
    let invocation = match parse_arguments(std::env::args_os().skip(1)) {
        Ok(invocation) => invocation,
        Err(message) => return fail(&message),
    };
    let outcome = match invocation {
        Invocation::Help => output::print_plain(HELP),
        Invocation::Version => {
            output::print_plain(concat!("kestro ", env!("CARGO_PKG_VERSION"), "\n"))
        }
        Invocation::Disassemble(options) => disassemble(options),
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

fn disassemble(options: Options) -> Result<(), String> {
    let describe = options.view.mode == Mode::Overview;
    let program = loader::load(&options.file, options.raw, describe)?;
    let disassembly = analysis::analyze(&program, options.vendor);

    let selection = match &options.function {
        Some(query) => disassembly.select(query, parse_address(query))?,
        None => Selection::Everything,
    };
    let name = options.file.to_string_lossy();
    output::show(&disassembly, selection, &options.view, &name)
}
