use std::fmt::Write as _;

use super::HELP;

const CONTINUED: usize = 10;

#[derive(Clone, Copy)]
pub(crate) enum Shell {
    Bash,
    Zsh,
    Fish,
}

pub(crate) fn parse_shell(text: &str) -> Result<Shell, String> {
    match text {
        "bash" => Ok(Shell::Bash),
        "zsh" => Ok(Shell::Zsh),
        "fish" => Ok(Shell::Fish),
        _ => Err(format!("unknown shell {text}: use bash, zsh or fish")),
    }
}

enum Value {
    Nothing,
    Free,
    File,
    Folder,
    Choice(Vec<String>),
}

struct Flag {
    short: Option<char>,
    long: String,
    value: Value,
    text: String,
}

fn options_block() -> &'static str {
    HELP.split("\n\n")
        .find(|block| block.starts_with("  -"))
        .unwrap_or_default()
}

fn entries(block: &str) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = Vec::new();
    for line in block.lines() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if trimmed.starts_with('-') && indent < CONTINUED {
            let (spec, text) = trimmed.split_once("  ").unwrap_or((trimmed, ""));
            entries.push((spec.to_string(), text.trim().to_string()));
        } else if let Some(last) = entries.last_mut() {
            last.1 = format!("{} {trimmed}", last.1).trim().to_string();
        }
    }
    entries
}

fn flags() -> Vec<Flag> {
    let mut flags = Vec::new();
    for (spec, text) in entries(options_block()) {
        spec_flags(&spec, &text, &mut flags);
    }
    flags
}

fn spec_flags(spec: &str, text: &str, flags: &mut Vec<Flag>) {
    let mut short = None;
    for item in spec.split(", ") {
        match item.strip_prefix("--") {
            Some(long) => flags.push(flag(short.take(), long, text)),
            None => short = item.chars().nth(1),
        }
    }
}

fn flag(short: Option<char>, item: &str, text: &str) -> Flag {
    let long = item
        .chars()
        .take_while(|&letter| letter != ' ' && letter != '[')
        .collect();
    let inner = item
        .split_once('<')
        .and_then(|(_, after)| after.split_once('>'))
        .map(|(inner, _)| inner);
    let value = match inner {
        None => Value::Nothing,
        Some("file") => Value::File,
        Some("dir") => Value::Folder,
        Some(inner) if inner.contains('|') => {
            Value::Choice(inner.split('|').map(str::to_string).collect())
        }
        Some(_) => Value::Free,
    };
    Flag {
        short,
        long,
        value,
        text: text.to_string(),
    }
}

pub(crate) fn completions(shell: Shell) -> String {
    let flags = flags();
    match shell {
        Shell::Bash => bash(&flags),
        Shell::Zsh => zsh(&flags),
        Shell::Fish => fish(&flags),
    }
}

fn bash(flags: &[Flag]) -> String {
    let mut text = String::from(
        "_kestro() {\n    COMPREPLY=()\n    local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]}\n    case $prev in\n",
    );
    for flag in flags {
        let reply = match &flag.value {
            Value::Nothing => continue,
            Value::Free => "return".to_string(),
            Value::File => "COMPREPLY=($(compgen -f -- \"$cur\")); return".to_string(),
            Value::Folder => "COMPREPLY=($(compgen -d -- \"$cur\")); return".to_string(),
            Value::Choice(words) => format!(
                "COMPREPLY=($(compgen -W \"{}\" -- \"$cur\")); return",
                words.join(" ")
            ),
        };
        let names = match flag.short {
            Some(short) => format!("-{short}|--{}", flag.long),
            None => format!("--{}", flag.long),
        };
        let _ = writeln!(text, "        {names}) {reply};;");
    }
    let all: Vec<String> = flags
        .iter()
        .map(|flag| format!("--{}", flag.long))
        .collect();
    let _ = write!(
        text,
        "    esac\n    if [[ $cur == -* ]]; then\n        COMPREPLY=($(compgen -W \"{}\" -- \"$cur\"))\n    else\n        COMPREPLY=($(compgen -f -- \"$cur\"))\n    fi\n}}\ncomplete -o filenames -F _kestro kestro\n",
        all.join(" ")
    );
    text
}

fn zsh(flags: &[Flag]) -> String {
    let mut text = String::from("#compdef kestro\n\n_arguments -s \\\n");
    for flag in flags {
        let names = match flag.short {
            Some(short) => format!("{{-{short},--{}}}'", flag.long),
            None => format!("'--{}", flag.long),
        };
        let action = match &flag.value {
            Value::Nothing => String::new(),
            Value::Free => ":value: ".to_string(),
            Value::File => ":file:_files".to_string(),
            Value::Folder => ":folder:_files -/".to_string(),
            Value::Choice(words) => format!(":value:({})", words.join(" ")),
        };
        let shown = flag
            .text
            .replace('\'', "'\\''")
            .replace('[', "\\[")
            .replace(']', "\\]");
        let _ = writeln!(text, "  {names}[{shown}]{action}' \\");
    }
    text.push_str("  '*:file:_files'\n");
    text
}

fn fish(flags: &[Flag]) -> String {
    let mut text = String::new();
    for flag in flags {
        let short = flag
            .short
            .map(|short| format!(" -s {short}"))
            .unwrap_or_default();
        let value = match &flag.value {
            Value::Nothing => String::new(),
            Value::Free => " -x".to_string(),
            Value::File => " -r -F".to_string(),
            Value::Folder => " -x -a '(__fish_complete_directories)'".to_string(),
            Value::Choice(words) => format!(" -x -a '{}'", words.join(" ")),
        };
        let shown = flag.text.replace('\\', "\\\\").replace('\'', "\\'");
        let _ = writeln!(
            text,
            "complete -c kestro{short} -l {}{value} -d '{shown}'",
            flag.long
        );
    }
    text
}

pub(crate) fn manual() -> String {
    let mut text = format!(
        ".TH KESTRO 1 \"\" \"kestro {}\" \"User Commands\"\n",
        env!("CARGO_PKG_VERSION")
    );
    for block in HELP.split("\n\n") {
        push_block(&mut text, block);
    }
    text
}

fn section_of(first: &str) -> &'static str {
    if first.starts_with("usage:") {
        "SYNOPSIS"
    } else if first.starts_with("examples:") {
        "EXAMPLES"
    } else if first.starts_with("  -") {
        "OPTIONS"
    } else if first.starts_with("kestro ") {
        "NAME"
    } else {
        "NOTES"
    }
}

fn push_block(text: &mut String, block: &str) {
    let first = block.lines().next().unwrap_or_default();
    let section = section_of(first);
    let _ = writeln!(text, ".SH {section}");
    match section {
        "SYNOPSIS" | "EXAMPLES" => {
            text.push_str(".nf\n");
            for line in block.lines().filter(|line| *line != "examples:") {
                let shown = line.strip_prefix("usage: ").unwrap_or(line).trim_start();
                let _ = writeln!(text, "{}", roff(shown));
            }
            text.push_str(".fi\n");
        }
        "OPTIONS" => {
            for (spec, about) in entries(block) {
                let _ = writeln!(text, ".TP\n.B {}\n{}", roff(&spec), roff(&about));
            }
        }
        _ => {
            for line in block.lines() {
                let _ = writeln!(text, "{}", roff(line.trim()));
            }
        }
    }
}

fn roff(line: &str) -> String {
    let escaped = line.replace('\\', "\\e").replace('-', "\\-");
    if escaped.starts_with(['.', '\'']) {
        format!("\\&{escaped}")
    } else {
        escaped
    }
}
