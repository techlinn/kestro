use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use crate::analysis::CpuVendor;
use crate::loader::{Bitness, RawCode};
use crate::output::{Mode, Syntax, View};

pub(crate) const HELP: &str = "\
kestro - disassemble x86/x64 PE, ELF and raw code by following control flow

usage: kestro [options] <file> [function | import | address]

  -b, --bytes          show the raw bytes of each instruction
      --att            AT&T syntax (default is Intel)
      --list           one line per function: address, size, kind, where
                       the name came from, section and name
      --info           summarise the file, what the loader really maps and
                       where the headers and the loader disagree
      --json           write JSON
      --raw <32|64>    treat the file as raw code of that bitness
      --base <addr>    load address of a raw file (default 0)
      --amd            decode as an AMD CPU does (default is Intel)
      --no-pager       never page the output
  -h, --help           show this help
  -V, --version        show the version

objdump flags -d, -D, -r, -w (also combined, as in -drw), -M intel,
-M att, --no-show-raw-insn and --disassemble=<symbol> are accepted.

examples:
  kestro app.exe                 whole listing
  kestro app.exe main            one function by name
  kestro libfoo.so 0x4a10        the function containing an address
  kestro app.exe CreateFileW     every instruction that uses an import
  kestro --list app.exe          functions, tab-separated
  kestro --info sample.exe       format, runtime, layout and header anomalies
  kestro -b --raw 32 --base 0x401000 shellcode.bin
  kestro --json app.exe | jq '.lines[] | select(.kind == \"junk\")'
";

const SHORT_FLAGS: &str = "bdDrw";

pub(crate) struct Options {
    pub(crate) file: PathBuf,
    pub(crate) function: Option<String>,
    pub(crate) raw: Option<RawCode>,
    pub(crate) vendor: CpuVendor,
    pub(crate) view: View,
}

struct Arguments {
    file: PathBuf,
    function: Option<String>,
    show_bytes: bool,
    syntax: Syntax,
    json: bool,
    mode: Mode,
    raw: Option<Bitness>,
    base: Option<u64>,
    vendor: CpuVendor,
    pager: bool,
}

impl Arguments {
    fn into_options(self) -> Options {
        let view = View {
            mode: self.mode,
            json: self.json,
            syntax: self.syntax,
            show_bytes: self.show_bytes,
            pager: self.pager,
        };
        let base = self.base.unwrap_or(0);
        Options {
            file: self.file,
            function: self.function,
            raw: self.raw.map(|bitness| RawCode { bitness, base }),
            vendor: self.vendor,
            view,
        }
    }
}

pub(crate) enum Invocation {
    Disassemble(Options),
    Help,
    Version,
}

pub(crate) fn parse_arguments(
    arguments: impl Iterator<Item = OsString>,
) -> Result<Invocation, String> {
    let mut options = Arguments {
        file: PathBuf::new(),
        function: None,
        show_bytes: false,
        syntax: Syntax::Intel,
        json: false,
        mode: Mode::Listing,
        raw: None,
        base: None,
        vendor: CpuVendor::Intel,
        pager: true,
    };
    let mut positional = Vec::new();
    let mut arguments = arguments;

    while let Some(argument) = arguments.next() {
        if argument == "-h" || argument == "--help" {
            return Ok(Invocation::Help);
        }
        if argument == "-V" || argument == "--version" {
            return Ok(Invocation::Version);
        }
        if !is_flag(&argument) {
            positional.push(argument);
            continue;
        }
        let flag = text(argument, "option")?;
        match short_cluster(&flag) {
            Some(flags) => apply_flags(&mut options, &flags, &mut arguments)?,
            None => apply_flag(&mut options, &flag, &mut arguments)?,
        }
    }
    if options.base.is_some() && options.raw.is_none() {
        return Err("--base only applies to raw code given with --raw".to_string());
    }

    let mut positional = positional.into_iter();
    options.file = positional
        .next()
        .ok_or("no input file (try --help)")?
        .into();
    let named = positional
        .next()
        .map(|name| text(name, "function name"))
        .transpose()?;
    options.function = options.function.or(named);
    if positional.next().is_some() {
        return Err("too many arguments (try --help)".to_string());
    }
    if options.mode != Mode::Listing && options.function.is_some() {
        return Err("--list and --info show the whole file and take no function".to_string());
    }
    Ok(Invocation::Disassemble(options.into_options()))
}

fn is_flag(argument: &OsStr) -> bool {
    argument.as_encoded_bytes().starts_with(b"-") && argument != "-"
}

fn text(argument: OsString, role: &str) -> Result<String, String> {
    argument
        .into_string()
        .map_err(|argument| format!("{role} is not valid UTF-8: {}", argument.display()))
}

fn apply_flag(
    options: &mut Arguments,
    flag: &str,
    rest: &mut impl Iterator<Item = OsString>,
) -> Result<(), String> {
    let (name, inline) = match flag.split_once('=') {
        Some((name, value)) => (name, Some(value.to_string())),
        None => (flag, None),
    };
    let mut value = || match inline.clone() {
        Some(value) => Ok(value),
        None => text(
            rest.next().ok_or(format!("{name} needs a value"))?,
            &format!("value of {name}"),
        ),
    };

    match name {
        "-b" | "--bytes" | "--show-raw-insn" => options.show_bytes = true,
        "--no-show-raw-insn" => options.show_bytes = false,
        "--att" | "-Matt" => options.syntax = Syntax::Att,
        "--json" => options.json = true,
        "--list" => options.mode = Mode::Functions,
        "--info" => options.mode = Mode::Overview,
        "--amd" => options.vendor = CpuVendor::Amd,
        "--no-pager" => options.pager = false,
        "--raw" => options.raw = Some(parse_bitness(&value()?)?),
        "--base" | "--adjust-vma" => {
            options.base = Some(parse_address(&value()?).ok_or("--base needs a hex address")?);
        }
        "--disassemble" => options.function = inline,
        "-M" | "--disassembler-options" => options.syntax = parse_syntax(&value()?, options.syntax),
        "-Mintel" => options.syntax = Syntax::Intel,
        "-d" | "-D" | "-r" | "-w" | "--wide" | "--disassemble-all" | "--reloc" => {}
        _ => return Err(format!("unknown option {name} (try --help)")),
    }
    Ok(())
}

fn short_cluster(argument: &str) -> Option<Vec<String>> {
    let letters = argument
        .strip_prefix('-')
        .filter(|letters| letters.len() > 1 && !letters.starts_with('-'))?;
    let known = letters.chars().all(|letter| SHORT_FLAGS.contains(letter));
    known.then(|| letters.chars().map(|letter| format!("-{letter}")).collect())
}

fn apply_flags(
    options: &mut Arguments,
    flags: &[String],
    rest: &mut impl Iterator<Item = OsString>,
) -> Result<(), String> {
    for flag in flags {
        apply_flag(options, flag, rest)?;
    }
    Ok(())
}

fn parse_bitness(text: &str) -> Result<Bitness, String> {
    match text {
        "32" => Ok(Bitness::Bits32),
        "64" => Ok(Bitness::Bits64),
        _ => Err("--raw takes 32 or 64".to_string()),
    }
}

fn parse_syntax(text: &str, current: Syntax) -> Syntax {
    let mut syntax = current;
    for option in text.split(',') {
        match option {
            "intel" | "intel-mnemonic" => syntax = Syntax::Intel,
            "att" | "att-mnemonic" => syntax = Syntax::Att,
            _ => {}
        }
    }
    syntax
}

pub(crate) fn parse_address(text: &str) -> Option<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u64::from_str_radix(digits, 16).ok()
}
