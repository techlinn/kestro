mod docs;

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use crate::analysis::CpuVendor;
use crate::loader::{Bitness, RawCode};
use crate::output::{
    ArrowStyle, ColorChoice, Columns, Mode, SourceMode, SourceSettings, Syntax, View, parse_color,
};
use crate::pattern::{Profile, Snippet, parse_profile, parse_snippet};
pub(crate) use docs::{Shell, completions, manual};

pub(crate) const HELP: &str = "\
kestro - disassemble x86/x64 PE, ELF and raw code by following control flow

usage: kestro [options] <file> [function | import | address]
       kestro --list | --info | --strings | --check [options] <file>...
       kestro --diff [options] <old file> <new file>
       (a file named - is read from standard input)

  -b, --bytes          show the raw bytes of each instruction
      --att            AT&T syntax (default is Intel)
      --list           one line per function: address, size, kind, where
                       the name came from, section and name
      --info           summarise the file, what the loader really maps and
                       where the headers and the loader disagree
      --strings        list the strings the code uses, each with the
                       functions that use it
      --graph          print a function's blocks and edges as Graphviz
                       DOT, or as JSON with --json
      --xrefs          list every call, jump, branch, read and pointer that
                       reaches a function, import, label or address, with
                       the function it sits in and its instruction
      --xrefs-from     list what a function calls, reads and points at,
                       and the jumps that leave it
      --depth <n>      with --xrefs, also list the callers of each caller,
                       n levels deep, indented
      --check          print the anomalies and the anti-disassembly
                       findings --info lists, and exit 2 when there are
                       any, 0 when there are none
      --json           write JSON
      --jsonl          write JSON Lines: a header object, then one object
                       per listing line or function, streamed
      --raw <32|64>    treat the file as raw code of that bitness (objdump's
                       --target=binary with -m i386 or -m i386:x86-64 also
                       works; -b stays the short form of --bytes)
      --scan <pattern> find a pattern in the code sections of the file and
                       print address, RVA and file offset of each hit
      --mask <mask>    the x and ? mask of a C string or byte array pattern
      --classes        print each byte of a function's instructions with
                       its class: opcode, register field, branch, address,
                       and the masked bytes a pattern would use
      --make-pattern   print the shortest pattern that matches only the
                       given function's code in the file
      --diff           compare two builds: list the functions that changed,
                       were renamed, removed or added, matched by name and
                       then by code with addresses masked
      --reference-pattern
                       a pattern over code that calls or addresses the
                       function, with the numbers that resolve the target
      --against <file> with --make-pattern, test the pattern on another
                       build; give it again for more builds
      --corpus <dir>   with --scan or --make-pattern, scan every file under
                       the folder with 4 workers and list the files that
                       match; --scan then needs no file of its own (run
                       kestro under nice for low priority)
      --targets <file>
                       with --make-pattern, make a pattern for every name or
                       address in the file, one per line, as CSV or JSON
      --scan-list <file>
                       scan for every pattern in the file, one name and
                       pattern per line, as CSV or JSON
      --format <rust|c>
                       with --pattern or --make-pattern, print only the
                       pattern as code with a find function
      --profile <strict|normal|loose>
                       which bytes --classes and --make-pattern mask
                       (default normal)
      --pattern <text> [mask]
                       read a byte pattern (IDA, x64dbg, nibble, C string
                       or byte array with mask) and print it in every form
      --base <addr>    load address of a raw file (default 0)
      --hex <bytes>    decode these bytes in place of a file, as 64-bit
                       code unless --raw 32 is given, in any form
                       --pattern reads
      --start-address <addr>, --stop-address <addr>
                       list only the code from one address up to another
  -j, --section <name> list only one section
  -S, --source         show the source line of each run of instructions from
                       the DWARF line table, mark inlined calls and print a
                       repeated line once; -l, --line-numbers shows only file
                       and line
      --prefix <dir>, --prefix-strip <n>
                       look for source files under another folder: drop the
                       first n folders of each absolute path, then put dir
                       in front
      --debug-file-directory <dir>
                       also look here for separate debug files by build ID
                       and debug link (/usr/lib/debug is always searched)
      --amd            decode as an AMD CPU does (default is Intel)
      --no-pager       never page the output
      --visualize-jumps[=STYLE]
                       draw the jumps inside each function as arrows in a
                       fixed gutter before the instruction, loops in their
                       own line style; STYLE is color, unicode or off
      --objdump-format
                       write the listing the way GNU objdump -d does, byte
                       for byte where it can, for perf annotate, Compiler
                       Explorer and scripts; AT&T syntax and raw bytes by
                       default, and on when kestro runs as objdump
      --color[=WHEN]   colour the listing: always, auto or never (default
                       auto, which honours NO_COLOR, CLICOLOR_FORCE and
                       CLICOLOR=0); --color alone means always
  -h, --help           show this help
  -V, --version        show the version
  -v, --verbose        with --version, also the commit and the target
      --completions <bash|zsh|fish>
                       print a completion script for the shell
      --man            print this help as a manual page

objdump flags -d, -D, -r, -w (also combined, as in -drw), -M intel,
-M att, --no-show-raw-insn, --no-addresses, --x86-asm-syntax=<intel|att>,
--disassemble=<symbol> and --disassemble-symbols=<symbol> are accepted.
-C, -z and --insn-width are accepted too and change nothing here:
names are always demangled and every byte is always shown.
Short options combine one letter at a time, and -- ends the options.

examples:
  kestro app.exe                 whole listing
  kestro app.exe main            one function by name
  kestro libfoo.so 0x4a10        the function containing an address
  kestro app.exe CreateFileW     every instruction that uses an import
  kestro -S ./app main           main with its source lines from DWARF
  kestro --xrefs app.exe Sleep   every call, jump and read that reaches Sleep
  kestro --list app.exe          functions, tab-separated
  kestro --info sample.exe       format, runtime, layout and header anomalies
  kestro -b --raw 32 --base 0x401000 shellcode.bin
  kestro --json app.exe | jq '.lines[] | select(.kind == \"junk\")'
";

const DEBUG_DIRECTORY: &str = "/usr/lib/debug";

const NO_VALUE: [&str; 32] = [
    "--check",
    "--objdump-format",
    "--graph",
    "--xrefs",
    "--xrefs-from",
    "--strings",
    "--jsonl",
    "--no-addresses",
    "--source",
    "--line-numbers",
    "--disassemble-zeroes",
    "--help",
    "--version",
    "--verbose",
    "--man",
    "--diff",
    "--bytes",
    "--show-raw-insn",
    "--no-show-raw-insn",
    "--att",
    "--json",
    "--list",
    "--info",
    "--amd",
    "--no-pager",
    "--pattern",
    "--classes",
    "--make-pattern",
    "--reference-pattern",
    "--wide",
    "--disassemble-all",
    "--reloc",
];

pub(crate) struct Range {
    pub(crate) start: Option<u64>,
    pub(crate) stop: Option<u64>,
    pub(crate) section: Option<String>,
}

pub(crate) struct Options {
    pub(crate) against: Vec<PathBuf>,
    pub(crate) corpus: Option<PathBuf>,
    pub(crate) form: Option<Snippet>,
    pub(crate) targets: Option<PathBuf>,
    pub(crate) range: Range,
    pub(crate) file: PathBuf,
    pub(crate) more: Vec<PathBuf>,
    pub(crate) hex: Option<Vec<u8>>,
    pub(crate) function: Option<String>,
    pub(crate) raw: Option<RawCode>,
    pub(crate) vendor: CpuVendor,
    pub(crate) view: View,
    pub(crate) debug_directories: Option<Vec<PathBuf>>,
}

struct Arguments {
    file: PathBuf,
    more: Vec<PathBuf>,
    hex: Option<Vec<u8>>,
    function: Option<String>,
    columns: Columns,
    instruction_bytes: Option<bool>,
    syntax: Option<Syntax>,
    json: bool,
    jsonl: bool,
    mode: Mode,
    raw: Option<Bitness>,
    base: Option<u64>,
    vendor: CpuVendor,
    pager: bool,
    color: ColorChoice,
    early: Option<Invocation>,
    verbosity: u8,
    command: Command,
    mask: Option<String>,
    profile: Option<String>,
    against: Vec<PathBuf>,
    corpus: Option<PathBuf>,
    form: Option<Snippet>,
    targets: Option<PathBuf>,
    start: Option<u64>,
    stop: Option<u64>,
    section: Option<String>,
    machine: Option<String>,
    target: Option<String>,
    source: SourceSettings,
    debug_directories: Vec<PathBuf>,
    depth: usize,
    arrows: ArrowStyle,
}

#[derive(PartialEq, Eq)]
enum Command {
    Disassemble,
    Pattern,
    Scan(String),
    ScanList(String),
    Classes,
    MakePattern,
    ReferencePattern,
    Diff,
}

impl Arguments {
    fn into_options(self) -> Options {
        let gnu = self.mode == Mode::Objdump;
        let default_syntax = if gnu { Syntax::Att } else { Syntax::Intel };
        let columns = Columns {
            bytes: self.instruction_bytes.unwrap_or(gnu),
            addresses: self.columns.addresses,
        };
        let debug_directories = (self.source.mode != SourceMode::Off || self.source.numbers)
            .then_some(())
            .map(|()| {
                let mut directories = self.debug_directories.clone();
                directories.push(PathBuf::from(DEBUG_DIRECTORY));
                directories
            });
        let view = View {
            mode: self.mode,
            json: self.json,
            jsonl: self.jsonl,
            syntax: self.syntax.unwrap_or(default_syntax),
            columns,
            pager: self.pager,
            color: self.color,
            source: self.source,
            depth: self.depth,
            arrows: self.arrows,
        };
        let base = self.base.unwrap_or(0);
        Options {
            against: self.against,
            corpus: self.corpus,
            form: self.form,
            targets: self.targets,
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
            debug_directories,
        }
    }
}

pub(crate) enum Invocation {
    Disassemble(Options),
    Pattern(String, Option<String>, Option<Snippet>, bool),
    Scan(Options, String, Option<String>),
    Check(Options),
    ScanList(Options, String),
    Classes(Options, Profile),
    MakePattern(Options, Profile),
    ReferencePattern(Options, Profile),
    Diff(Options, PathBuf),
    Help,
    Version(bool),
    ObjdumpVersion,
    Completions(Shell),
    Manual,
}

fn blank_arguments() -> Arguments {
    Arguments {
        file: PathBuf::new(),
        more: Vec::new(),
        hex: None,
        function: None,
        columns: Columns {
            bytes: false,
            addresses: true,
        },
        instruction_bytes: None,
        syntax: None,
        json: false,
        jsonl: false,
        mode: Mode::Listing,
        raw: None,
        base: None,
        vendor: CpuVendor::Intel,
        pager: true,
        color: ColorChoice::Auto,
        early: None,
        verbosity: 0,
        command: Command::Disassemble,
        mask: None,
        profile: None,
        against: Vec::new(),
        corpus: None,
        form: None,
        targets: None,
        start: None,
        stop: None,
        section: None,
        machine: None,
        target: None,
        source: SourceSettings {
            mode: SourceMode::Off,
            numbers: false,
            prefix: None,
            strip: 0,
        },
        debug_directories: Vec::new(),
        depth: 1,
        arrows: ArrowStyle::Off,
    }
}

pub(crate) fn parse_arguments(
    arguments: impl Iterator<Item = OsString>,
    objdump: bool,
) -> Result<Invocation, String> {
    let mut options = blank_arguments();
    if objdump {
        options.mode = Mode::Objdump;
    }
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
        return Ok(early_invocation(early, (options.verbosity, options.mode)));
    }
    finish(options, positional)
}

fn early_invocation(early: Invocation, (verbosity, mode): (u8, Mode)) -> Invocation {
    match early {
        Invocation::Version(_) if mode == Mode::Objdump => Invocation::ObjdumpVersion,
        Invocation::Version(_) => Invocation::Version(verbosity > 0),
        other => other,
    }
}

fn finish(mut options: Arguments, positional: Vec<OsString>) -> Result<Invocation, String> {
    apply_machine(&mut options)?;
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
    let mut positional = positional.into_iter();
    if options.command == Command::Pattern {
        return pattern_invocation(positional, (options.form, options.json));
    }
    check_companions(&options)?;
    options.file = if hex {
        PathBuf::from("<hex>")
    } else if let Some(file) = positional.next() {
        file.into()
    } else if options.corpus.is_some() && matches!(options.command, Command::Scan(_)) {
        PathBuf::new()
    } else {
        return Err("no input file (try --help)".to_string());
    };
    let whole = !matches!(
        options.mode,
        Mode::Listing | Mode::Graph | Mode::ReferencesTo | Mode::ReferencesFrom | Mode::Objdump
    );
    if whole && !hex {
        options.more = positional.by_ref().map(PathBuf::from).collect();
    }
    let named = positional
        .next()
        .map(|name| text(name, "function name"))
        .transpose()?;
    if options.function.is_some() && named.is_some() {
        return Err("the function is named twice, by --disassemble and as an argument".to_string());
    }
    options.function = options.function.or(named);
    if positional.next().is_some() {
        return Err("too many arguments (try --help)".to_string());
    }
    let ranged = options.start.is_some() || options.stop.is_some() || options.section.is_some();
    if ranged && (options.function.is_some() || options.command != Command::Disassemble) {
        return Err("--start-address, --stop-address and -j select part of the listing and take no function".to_string());
    }
    needs_target(&options)?;
    if whole && (options.function.is_some() || ranged) {
        return Err(
            "--list, --info, --strings and --check show the whole file and take no function"
                .to_string(),
        );
    }
    let command = std::mem::replace(&mut options.command, Command::Disassemble);
    invocation(options, command)
}

fn invocation(mut options: Arguments, command: Command) -> Result<Invocation, String> {
    let mask = options.mask.take();
    let named = options.function.is_some() || options.targets.is_some();
    match command {
        Command::Scan(pattern) if options.function.is_none() => {
            Ok(Invocation::Scan(options.into_options(), pattern, mask))
        }
        Command::ScanList(list) if options.function.is_none() => {
            Ok(Invocation::ScanList(options.into_options(), list))
        }
        Command::Scan(_) | Command::ScanList(_) => {
            Err("--scan searches the whole file and takes no function".to_string())
        }
        Command::Classes if options.function.is_some() => {
            let profile = parse_profile(options.profile.as_deref().unwrap_or("normal"))?;
            Ok(Invocation::Classes(options.into_options(), profile))
        }
        Command::Classes => Err("--classes needs a function name or address".to_string()),
        Command::MakePattern if options.targets.is_some() && options.function.is_some() => {
            Err("--targets replaces the function name".to_string())
        }
        Command::MakePattern if named => {
            let profile = parse_profile(options.profile.as_deref().unwrap_or("normal"))?;
            Ok(Invocation::MakePattern(options.into_options(), profile))
        }
        Command::MakePattern => Err("--make-pattern needs a function name or address".to_string()),
        Command::ReferencePattern if options.function.is_some() => {
            let profile = parse_profile(options.profile.as_deref().unwrap_or("normal"))?;
            Ok(Invocation::ReferencePattern(
                options.into_options(),
                profile,
            ))
        }
        Command::ReferencePattern => {
            Err("--reference-pattern needs a function name or address".to_string())
        }
        Command::Diff => match options.function.take() {
            Some(other) => Ok(Invocation::Diff(
                options.into_options(),
                PathBuf::from(other),
            )),
            None => Err("--diff needs an old and a new file".to_string()),
        },
        _ if options.mode == Mode::Check => Ok(Invocation::Check(options.into_options())),
        _ => Ok(Invocation::Disassemble(options.into_options())),
    }
}

fn check_companions(options: &Arguments) -> Result<(), String> {
    let lines_shape = options.command == Command::Disassemble
        && matches!(options.mode, Mode::Listing | Mode::Functions);
    if options.jsonl && !lines_shape {
        return Err("--jsonl goes with the listing and --list".to_string());
    }
    if options.mode != Mode::Listing && options.command != Command::Disassemble {
        return Err(
            "--list and --info show the disassembly and do not combine with pattern modes"
                .to_string(),
        );
    }
    if !options.against.is_empty() && options.command != Command::MakePattern {
        return Err("--against only goes with --make-pattern".to_string());
    }
    if options.targets.is_some() && options.command != Command::MakePattern {
        return Err("--targets only goes with --make-pattern".to_string());
    }
    if options.form.is_some() && options.command != Command::MakePattern {
        return Err("--format only goes with --pattern and --make-pattern".to_string());
    }
    let checked = matches!(options.command, Command::MakePattern | Command::Scan(_));
    if options.corpus.is_some() && !checked {
        return Err("--corpus only goes with --scan and --make-pattern".to_string());
    }
    if options.mask.is_some() && !matches!(options.command, Command::Scan(_)) {
        return Err("--mask only goes with --scan".to_string());
    }
    Ok(())
}

fn pattern_invocation(
    mut positional: impl Iterator<Item = OsString>,
    (form, json): (Option<Snippet>, bool),
) -> Result<Invocation, String> {
    let text = text(
        positional.next().ok_or("--pattern needs a pattern")?,
        "pattern",
    )?;
    let mask = positional
        .next()
        .map(|mask| self::text(mask, "mask"))
        .transpose()?;
    if positional.next().is_some() {
        return Err("--pattern takes a pattern and at most a mask".to_string());
    }
    Ok(Invocation::Pattern(text, mask, form, json))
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

    if objdump_flag(options, (name, inline.as_deref()), &mut value)?
        || mode_flag(options, name)?
        || early_flag(options, name, &mut value)?
    {
        return Ok(());
    }
    match name {
        "--bytes" => options.instruction_bytes = Some(true),
        "--att" => options.syntax = Some(Syntax::Att),
        "--json" => options.json = true,
        "--jsonl" => {
            options.json = true;
            options.jsonl = true;
        }
        "--amd" => options.vendor = CpuVendor::Amd,
        "--no-pager" => options.pager = false,
        "--color" | "--colour" => options.color = parse_color(inline.as_deref())?,
        "--visualize-jumps" => options.arrows = arrow_style(inline.as_deref())?,
        "--pattern" => set_command(options, Command::Pattern)?,
        "--scan" => set_command(options, Command::Scan(value()?))?,
        "--classes" => set_command(options, Command::Classes)?,
        "--make-pattern" => set_command(options, Command::MakePattern)?,
        "--reference-pattern" => set_command(options, Command::ReferencePattern)?,
        "--diff" => set_command(options, Command::Diff)?,
        "--mask" => options.mask = Some(value()?),
        "--profile" => options.profile = Some(value()?),
        "--against" => options.against.push(PathBuf::from(value()?)),
        "--corpus" => options.corpus = Some(PathBuf::from(value()?)),
        "--format" => options.form = Some(parse_snippet(&value()?)?),
        "--targets" => options.targets = Some(PathBuf::from(value()?)),
        "--hex" => options.hex = Some(crate::pattern::exact_bytes(&value()?)?),
        "--scan-list" => set_command(options, Command::ScanList(value()?))?,
        "--raw" => options.raw = Some(parse_bitness(&value()?)?),
        "--base" => {
            options.base = Some(parse_address(&value()?).ok_or("--base needs a hex address")?);
        }
        _ => return Err(format!("unknown option {name} (try --help)")),
    }
    Ok(())
}

fn early_flag(
    options: &mut Arguments,
    name: &str,
    value: &mut dyn FnMut() -> Result<String, String>,
) -> Result<bool, String> {
    let early = match name {
        "--help" => Invocation::Help,
        "--version" => Invocation::Version(false),
        "--man" => Invocation::Manual,
        "--completions" => Invocation::Completions(docs::parse_shell(&value()?)?),
        "--verbose" => {
            options.verbosity = options.verbosity.saturating_add(1);
            return Ok(true);
        }
        _ => return Ok(false),
    };
    _ = options.early.get_or_insert(early);
    Ok(true)
}

fn objdump_flag(
    options: &mut Arguments,
    (name, inline): (&str, Option<&str>),
    value: &mut dyn FnMut() -> Result<String, String>,
) -> Result<bool, String> {
    match name {
        "--show-raw-insn" => options.instruction_bytes = Some(true),
        "--no-show-raw-insn" => options.instruction_bytes = Some(false),
        "--no-addresses" => options.columns.addresses = false,
        "--adjust-vma" => options.base = Some(adjust_vma(&value()?)?),
        "--disassemble" => options.function = inline.map(str::to_string),
        "--disassembler-options" | "--x86-asm-syntax" => {
            options.syntax = chosen_syntax(&value()?, options.syntax);
        }
        "--disassemble-symbols" => options.function = Some(one_symbol(&value()?)?),
        "--insn-width" => _ = value()?,
        "--start-address" => options.start = Some(address_value(name, &value()?)?),
        "--stop-address" => options.stop = Some(address_value(name, &value()?)?),
        "--section" => options.section = Some(value()?),
        "--architecture" => options.machine = Some(value()?),
        "--target" => options.target = Some(value()?),
        "--source" => options.source.mode = SourceMode::Text,
        "--line-numbers" => line_numbers(&mut options.source),
        "--prefix" => options.source.prefix = Some(value()?),
        "--prefix-strip" => {
            let level = value()?;
            options.source.strip = level
                .parse()
                .map_err(|_| format!("--prefix-strip needs a number, not {level}"))?;
        }
        "--debug-file-directory" => options.debug_directories.push(PathBuf::from(value()?)),
        "--depth" => {
            let depth = value()?;
            options.depth = depth
                .parse()
                .ok()
                .filter(|&depth| depth > 0)
                .ok_or(format!("--depth needs a number above 0, not {depth}"))?;
        }
        "--wide" | "--disassemble-all" | "--reloc" | "--demangle" | "--disassemble-zeroes" => {}
        _ => return Ok(false),
    }
    Ok(true)
}

fn apply_machine(options: &mut Arguments) -> Result<(), String> {
    let bitness = match options.machine.as_deref() {
        None => None,
        Some(machine) => Some(parse_machine(machine, &mut options.syntax)?),
    };
    if options.target.as_deref() != Some("binary") {
        return Ok(());
    }
    let bitness = bitness.ok_or("--target=binary needs -m i386 or -m i386:x86-64")?;
    options.raw = Some(bitness);
    Ok(())
}

fn parse_machine(machine: &str, syntax: &mut Option<Syntax>) -> Result<Bitness, String> {
    let (architecture, intel) = match machine.strip_suffix(":intel") {
        Some(architecture) => (architecture, true),
        None => (machine, false),
    };
    if intel {
        *syntax = Some(Syntax::Intel);
    }
    match architecture {
        "i386:x86-64" | "x86-64" | "i386:x64-32" => Ok(Bitness::Bits64),
        "i386" => Ok(Bitness::Bits32),
        _ => Err(format!(
            "-m takes i386 or i386:x86-64, as 32 and 64 bit code are what kestro reads, not {machine:?}"
        )),
    }
}

fn one_symbol(list: &str) -> Result<String, String> {
    match list.split_once(',') {
        None if !list.is_empty() => Ok(list.to_string()),
        _ => Err("--disassemble-symbols takes one symbol here".to_string()),
    }
}

fn arrow_style(value: Option<&str>) -> Result<ArrowStyle, String> {
    match value {
        None => Ok(ArrowStyle::Ascii),
        Some("off") => Ok(ArrowStyle::Off),
        Some("color" | "extended-color") => Ok(ArrowStyle::Color),
        Some("unicode") => Ok(ArrowStyle::Unicode),
        Some(other) => Err(format!(
            "--visualize-jumps takes off, color, extended-color or unicode, not {other}"
        )),
    }
}

fn needs_target(options: &Arguments) -> Result<(), String> {
    if options.depth != 1 && options.mode != Mode::ReferencesTo {
        return Err("--depth goes with --xrefs".to_string());
    }
    if options.function.is_some() {
        return Ok(());
    }
    match options.mode {
        Mode::Graph => Err("--graph needs a function name or address".to_string()),
        Mode::ReferencesTo => Err("--xrefs needs a function, import, label or address".to_string()),
        Mode::ReferencesFrom => Err("--xrefs-from needs a function name or address".to_string()),
        _ => Ok(()),
    }
}

fn mode_flag(options: &mut Arguments, name: &str) -> Result<bool, String> {
    let mode = match name {
        "--list" => Mode::Functions,
        "--info" => Mode::Overview,
        "--strings" => Mode::Strings,
        "--graph" => Mode::Graph,
        "--check" => Mode::Check,
        "--xrefs" => Mode::ReferencesTo,
        "--xrefs-from" => Mode::ReferencesFrom,
        "--objdump-format" => Mode::Objdump,
        _ => return Ok(false),
    };
    set_mode(options, mode)?;
    Ok(true)
}

fn set_mode(options: &mut Arguments, mode: Mode) -> Result<(), String> {
    if options.mode != Mode::Listing && options.mode != mode {
        return Err(
            "--list, --info, --strings, --graph and --check cannot be given together".to_string(),
        );
    }
    options.mode = mode;
    Ok(())
}

fn set_command(options: &mut Arguments, command: Command) -> Result<(), String> {
    if options.command != Command::Disassemble && options.command != command {
        return Err(
            "--pattern, --scan, --scan-list, --classes, --make-pattern, --reference-pattern and --diff cannot be combined"
                .to_string(),
        );
    }
    options.command = command;
    Ok(())
}

fn apply_short(
    options: &mut Arguments,
    flag: &str,
    rest: &mut impl Iterator<Item = OsString>,
) -> Result<(), String> {
    let letters = flag.get(1..).unwrap_or_default();
    for (at, letter) in letters.char_indices() {
        match letter {
            'b' => options.instruction_bytes = Some(true),
            'h' => _ = options.early.get_or_insert(Invocation::Help),
            'V' => _ = options.early.get_or_insert(Invocation::Version(false)),
            'v' if options.mode == Mode::Objdump => {
                _ = options.early.get_or_insert(Invocation::Version(false));
            }
            'v' => options.verbosity = options.verbosity.saturating_add(1),
            'S' => options.source.mode = SourceMode::Text,
            'l' => line_numbers(&mut options.source),
            'd' | 'D' | 'r' | 'w' | 'C' | 'z' => {}
            'M' | 'j' | 'm' => {
                let attached = letters.get(at + 1..).unwrap_or_default();
                return short_value(options, (letter, attached), rest);
            }
            other => return Err(format!("unknown option -{other} (try --help)")),
        }
    }
    Ok(())
}

fn short_value(
    options: &mut Arguments,
    (letter, attached): (char, &str),
    rest: &mut impl Iterator<Item = OsString>,
) -> Result<(), String> {
    let value = if attached.is_empty() {
        text(
            rest.next().ok_or(format!("-{letter} needs a value"))?,
            &format!("value of -{letter}"),
        )?
    } else {
        attached.to_string()
    };
    match letter {
        'j' => options.section = Some(value),
        'm' => options.machine = Some(value),
        _ => options.syntax = chosen_syntax(&value, options.syntax),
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

fn line_numbers(source: &mut SourceSettings) {
    source.numbers = true;
    if source.mode == SourceMode::Off {
        source.mode = SourceMode::Lines;
    }
}

fn chosen_syntax(text: &str, current: Option<Syntax>) -> Option<Syntax> {
    let intel = parse_syntax(text, Syntax::Intel);
    if intel == parse_syntax(text, Syntax::Att) {
        return Some(intel);
    }
    current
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

fn address_value(name: &str, text: &str) -> Result<u64, String> {
    parse_vma(text).ok_or(format!(
        "{name} needs a number, as 4096, 0x1000 or 010000, not {text:?}"
    ))
}

fn adjust_vma(text: &str) -> Result<u64, String> {
    parse_vma(text).ok_or(format!(
        "--adjust-vma needs a number, as 4096, 0x1000 or 010000, not {text:?}"
    ))
}

fn parse_vma(text: &str) -> Option<u64> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    match text.strip_prefix('0') {
        Some(octal) if !octal.is_empty() => u64::from_str_radix(octal, 8).ok(),
        _ => text.parse().ok(),
    }
}

pub(crate) fn parse_address(text: &str) -> Option<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u64::from_str_radix(digits, 16).ok()
}
