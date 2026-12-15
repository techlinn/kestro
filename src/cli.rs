use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use crate::analysis::CpuVendor;
use crate::loader::{Bitness, RawCode};
use crate::output::{ColorChoice, Columns, Mode, Syntax, View, parse_color};

pub(crate) const HELP: &str = "\
kestro - disassemble x86/x64 PE, ELF and raw code by following control flow

usage: kestro [options] <file> [function | import | address]
       kestro --list | --info | --check [options] <file>...
       (a file named - is read from standard input)

  -b, --bytes          show the raw bytes of each instruction
      --att            AT&T syntax (default is Intel)
      --list           one line per function: address, size, kind, where
                       the name came from, section and name
      --info           summarise the file, what the loader really maps and
                       where the headers and the loader disagree
      --xrefs          list every call, jump, branch, read and pointer that
                       reaches a function, import, label or address, with
                       the function it sits in and its instruction
      --xrefs-from     list what a function calls, reads and points at,
                       and the jumps that leave it
      --check          print the anomalies and the anti-disassembly
                       findings --info lists, and exit 2 when there are
                       any, 0 when there are none
      --json           write JSON
      --jsonl          write JSON Lines: a header object, then one object
                       per listing line or function, streamed
      --raw <32|64>    treat the file as raw code of that bitness
      --base <addr>    load address of a raw file (default 0)
      --hex <bytes>    decode these bytes in place of a file, as 64-bit
                       code unless --raw 32 is given
      --start-address <addr>, --stop-address <addr>
                       list only the code from one address up to another
  -j, --section <name> list only one section
      --amd            decode as an AMD CPU does (default is Intel)
      --no-pager       never page the output
      --color[=WHEN]   colour the listing: always, auto or never (default
                       auto, which honours NO_COLOR, CLICOLOR_FORCE and
                       CLICOLOR=0); --color alone means always
  -h, --help           show this help
  -V, --version        show the version
  -v, --verbose        with --version, also the commit and the target

Short options combine one letter at a time, and -- ends the options.

examples:
  kestro app.exe                 whole listing
  kestro app.exe main            one function by name
  kestro libfoo.so 0x4a10        the function containing an address
  kestro app.exe CreateFileW     every instruction that uses an import
  kestro --xrefs app.exe Sleep   every call, jump and read that reaches Sleep
  kestro --list app.exe          functions, tab-separated
  kestro --info sample.exe       format, runtime, layout and header anomalies
  kestro -b --raw 32 --base 0x401000 shellcode.bin
  kestro --json app.exe | jq '.lines[] | select(.kind == \"junk\")'
";

const NO_VALUE: [&str; 14] = [
    "--check",
    "--xrefs",
    "--xrefs-from",
    "--jsonl",
    "--help",
    "--version",
    "--verbose",
    "--bytes",
    "--att",
    "--json",
    "--list",
    "--info",
    "--amd",
    "--no-pager",
];

pub(crate) struct Range {
    pub(crate) start: Option<u64>,
    pub(crate) stop: Option<u64>,
    pub(crate) section: Option<String>,
}

pub(crate) struct Options {
    pub(crate) range: Range,
    pub(crate) file: PathBuf,
    pub(crate) more: Vec<PathBuf>,
    pub(crate) hex: Option<Vec<u8>>,
    pub(crate) function: Option<String>,
    pub(crate) raw: Option<RawCode>,
    pub(crate) vendor: CpuVendor,
    pub(crate) view: View,
}

struct Arguments {
    file: PathBuf,
    more: Vec<PathBuf>,
    hex: Option<Vec<u8>>,
    function: Option<String>,
    bytes: bool,
    syntax: Syntax,
    json: Json,
    mode: Mode,
    raw: Option<Bitness>,
    base: Option<u64>,
    vendor: CpuVendor,
    pager: bool,
    color: ColorChoice,
    early: Option<Invocation>,
    verbosity: u8,
    start: Option<u64>,
    stop: Option<u64>,
    section: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Json {
    Off,
    Document,
    Lines,
}

impl Arguments {
    fn into_options(self) -> Options {
        let view = View {
            mode: self.mode,
            json: self.json != Json::Off,
            jsonl: self.json == Json::Lines,
            syntax: self.syntax,
            columns: Columns { bytes: self.bytes },
            pager: self.pager,
            color: self.color,
        };
        let base = self.base.unwrap_or(0);
        Options {
            range: Range {
                start: self.start,
                stop: self.stop,
                section: self.section,
            },
            file: self.file,
            more: self.more,
            hex: self.hex,
            function: self.function,
            raw: self.raw.map(|bitness| RawCode { bitness, base }),
            vendor: self.vendor,
            view,
        }
    }
}

pub(crate) enum Invocation {
    Disassemble(Options),
    Check(Options),
    Help,
    Version(bool),
}

fn blank_arguments() -> Arguments {
    Arguments {
        file: PathBuf::new(),
        more: Vec::new(),
        hex: None,
        function: None,
        bytes: false,
        syntax: Syntax::Intel,
        json: Json::Off,
        mode: Mode::Listing,
        raw: None,
        base: None,
        vendor: CpuVendor::Intel,
        pager: true,
        color: ColorChoice::Auto,
        early: None,
        verbosity: 0,
        start: None,
        stop: None,
        section: None,
    }
}

pub(crate) fn parse_arguments(
    arguments: impl Iterator<Item = OsString>,
) -> Result<Invocation, String> {
    let mut options = blank_arguments();
    let mut positional = Vec::new();
    let mut arguments = arguments;

    while let Some(argument) = arguments.next() {
        if argument == "--" {
            positional.extend(arguments.by_ref());
            break;
        }
        if !is_flag(&argument) {
            positional.push(argument);
            continue;
        }
        let flag = text(argument, "option")?;
        if flag.starts_with("--") {
            apply_flag(&mut options, &flag, &mut arguments)?;
        } else {
            apply_short(&mut options, &flag, &mut arguments)?;
        }
    }
    if let Some(early) = options.early {
        return Ok(match early {
            Invocation::Version(_) => Invocation::Version(options.verbosity > 0),
            other => other,
        });
    }
    finish(options, positional)
}

fn finish(mut options: Arguments, positional: Vec<OsString>) -> Result<Invocation, String> {
    let hex = options.hex.is_some();
    if hex {
        _ = options.raw.get_or_insert(Bitness::Bits64);
    }
    if options.verbosity > 0 {
        return Err("--verbose only goes with --version".to_string());
    }
    if options.base.is_some() && options.raw.is_none() {
        return Err("--base only applies to raw code given with --raw or --hex".to_string());
    }
    if options.json == Json::Lines && !matches!(options.mode, Mode::Listing | Mode::Functions) {
        return Err("--jsonl goes with the listing and --list".to_string());
    }
    let mut positional = positional.into_iter();
    options.file = if hex {
        PathBuf::from("<hex>")
    } else if let Some(file) = positional.next() {
        file.into()
    } else {
        return Err("no input file (try --help)".to_string());
    };
    let whole = matches!(options.mode, Mode::Functions | Mode::Overview | Mode::Check);
    if whole && !hex {
        options.more = positional.by_ref().map(PathBuf::from).collect();
    }
    options.function = positional
        .next()
        .map(|name| text(name, "function name"))
        .transpose()?;
    if positional.next().is_some() {
        return Err("too many arguments (try --help)".to_string());
    }
    check_selection(&options, whole)?;
    if options.mode == Mode::Check {
        return Ok(Invocation::Check(options.into_options()));
    }
    Ok(Invocation::Disassemble(options.into_options()))
}

fn check_selection(options: &Arguments, whole: bool) -> Result<(), String> {
    let ranged = options.start.is_some() || options.stop.is_some() || options.section.is_some();
    if ranged && options.function.is_some() {
        return Err("--start-address, --stop-address and -j select part of the listing and take no function".to_string());
    }
    if whole && (options.function.is_some() || ranged) {
        return Err(
            "--list, --info and --check show the whole file and take no function".to_string(),
        );
    }
    if options.function.is_some() {
        return Ok(());
    }
    match options.mode {
        Mode::ReferencesTo => Err("--xrefs needs a function, import, label or address".to_string()),
        Mode::ReferencesFrom => Err("--xrefs-from needs a function name or address".to_string()),
        _ => Ok(()),
    }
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
    if inline.is_some() && NO_VALUE.contains(&name) {
        return Err(format!("{name} takes no value"));
    }
    let mut value = || match inline.clone() {
        Some(value) => Ok(value),
        None => text(
            rest.next().ok_or(format!("{name} needs a value"))?,
            &format!("value of {name}"),
        ),
    };
    if mode_flag(options, name)? {
        return Ok(());
    }
    match name {
        "--bytes" => options.bytes = true,
        "--att" => options.syntax = Syntax::Att,
        "--json" if options.json == Json::Off => options.json = Json::Document,
        "--json" => {}
        "--jsonl" => options.json = Json::Lines,
        "--amd" => options.vendor = CpuVendor::Amd,
        "--no-pager" => options.pager = false,
        "--color" | "--colour" => options.color = parse_color(inline.as_deref())?,
        "--help" => _ = options.early.get_or_insert(Invocation::Help),
        "--version" => _ = options.early.get_or_insert(Invocation::Version(false)),
        "--verbose" => options.verbosity = options.verbosity.saturating_add(1),
        "--hex" => options.hex = Some(hex_bytes(&value()?)?),
        "--raw" => options.raw = Some(parse_bitness(&value()?)?),
        "--base" => {
            options.base = Some(parse_address(&value()?).ok_or("--base needs a hex address")?);
        }
        "--start-address" => options.start = Some(address_value(name, &value()?)?),
        "--stop-address" => options.stop = Some(address_value(name, &value()?)?),
        "--section" => options.section = Some(value()?),
        _ => return Err(format!("unknown option {name} (try --help)")),
    }
    Ok(())
}

fn mode_flag(options: &mut Arguments, name: &str) -> Result<bool, String> {
    let mode = match name {
        "--list" => Mode::Functions,
        "--info" => Mode::Overview,
        "--check" => Mode::Check,
        "--xrefs" => Mode::ReferencesTo,
        "--xrefs-from" => Mode::ReferencesFrom,
        _ => return Ok(false),
    };
    if options.mode != Mode::Listing && options.mode != mode {
        return Err(
            "--list, --info, --check, --xrefs and --xrefs-from cannot be given together"
                .to_string(),
        );
    }
    options.mode = mode;
    Ok(true)
}

fn apply_short(
    options: &mut Arguments,
    flag: &str,
    rest: &mut impl Iterator<Item = OsString>,
) -> Result<(), String> {
    let letters = flag.get(1..).unwrap_or_default();
    for (at, letter) in letters.char_indices() {
        match letter {
            'b' => options.bytes = true,
            'h' => _ = options.early.get_or_insert(Invocation::Help),
            'V' => _ = options.early.get_or_insert(Invocation::Version(false)),
            'v' => options.verbosity = options.verbosity.saturating_add(1),
            'j' => return short_section(options, letters.get(at + 1..), rest),
            other => return Err(format!("unknown option -{other} (try --help)")),
        }
    }
    Ok(())
}

fn short_section(
    options: &mut Arguments,
    attached: Option<&str>,
    rest: &mut impl Iterator<Item = OsString>,
) -> Result<(), String> {
    let attached = attached.unwrap_or_default();
    options.section = Some(if attached.is_empty() {
        text(rest.next().ok_or("-j needs a value")?, "value of -j")?
    } else {
        attached.to_string()
    });
    Ok(())
}

fn parse_bitness(text: &str) -> Result<Bitness, String> {
    match text {
        "32" => Ok(Bitness::Bits32),
        "64" => Ok(Bitness::Bits64),
        _ => Err("--raw takes 32 or 64".to_string()),
    }
}

fn hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = text
        .replace("\\x", "")
        .replace("0x", "")
        .replace("0X", "")
        .bytes()
        .filter(|byte| !matches!(byte, b' ' | b',' | b'{' | b'}' | b'"' | b'\t'))
        .collect();
    let bad = || format!("--hex takes whole hex bytes, without wildcards, not {text:?}");
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return Err(bad());
    }
    digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).map_err(|_| bad())?;
            u8::from_str_radix(pair, 16).map_err(|_| bad())
        })
        .collect()
}

fn address_value(name: &str, text: &str) -> Result<u64, String> {
    parse_address(text).ok_or(format!("{name} needs a hex address, not {text:?}"))
}

pub(crate) fn parse_address(text: &str) -> Option<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u64::from_str_radix(digits, 16).ok()
}
