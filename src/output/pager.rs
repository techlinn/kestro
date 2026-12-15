use std::io::{self, BufWriter, Write};
use std::process::{Child, Command, Stdio};

const DEFAULT_PAGER: &str = "less";
const LESS_OPTIONS: &str = "FRX"; // quit if one screen, keep colors, leave the screen as is
const BUFFER_BYTES: usize = 1 << 16;

pub(super) struct Output {
    writer: BufWriter<Box<dyn Write>>,
    pager: Option<(Child, String)>,
}

impl Output {
    pub(super) fn open(use_pager: bool) -> Self {
        let mut pager = if use_pager { spawn_pager() } else { None };
        let sink: Box<dyn Write> = match pager.as_mut().and_then(|(child, _)| child.stdin.take()) {
            Some(pipe) => Box::new(pipe),
            None => Box::new(io::stdout().lock()),
        };
        Output {
            writer: BufWriter::with_capacity(BUFFER_BYTES, sink),
            pager,
        }
    }

    pub(super) fn writer(&mut self) -> &mut dyn Write {
        &mut self.writer
    }

    pub(super) fn finish(self) -> io::Result<()> {
        let Output { mut writer, pager } = self;
        let flushed = writer.flush();
        drop(writer);

        if let Some((mut child, command)) = pager {
            let status = child.wait()?;
            if !status.success() {
                return Err(io::Error::other(format!(
                    "the pager {command:?} failed ({status}), so the output was not shown"
                )));
            }
        }
        flushed
    }
}

fn spawn_pager() -> Option<(Child, String)> {
    let configured = std::env::var("PAGER").unwrap_or_else(|_| DEFAULT_PAGER.to_string());
    let (program, rest) = split_first(&configured)?;
    if program == "cat" {
        return None;
    }
    let less = std::path::Path::new(&program)
        .file_name()
        .is_some_and(|name| name == DEFAULT_PAGER);
    let mut command = pager_command(&configured, (&program, rest), less);
    command.stdin(Stdio::piped());
    if std::env::var_os("LESS").is_none() {
        command.env("LESS", LESS_OPTIONS);
    }
    match command.spawn() {
        Ok(child) => Some((child, configured)),
        Err(error) => {
            let _ = writeln!(
                io::stderr(),
                "kestro: cannot start the pager {configured:?} ({error}), writing to the terminal"
            );
            None
        }
    }
}

fn split_first(line: &str) -> Option<(String, &str)> {
    let line = line.trim();
    let quote = line
        .chars()
        .next()
        .filter(|&first| first == '"' || first == '\'');
    let (program, rest) = match quote {
        Some(quote) => line.get(1..)?.split_once(quote)?,
        None => line.split_once(char::is_whitespace).unwrap_or((line, "")),
    };
    (!program.is_empty()).then(|| (program.to_string(), rest))
}

#[cfg(unix)]
fn pager_command(configured: &str, _: (&str, &str), less: bool) -> Command {
    let line = if less {
        format!("{configured} -R")
    } else {
        configured.to_string()
    };
    let mut command = Command::new("sh");
    command.arg("-c").arg(line);
    command
}

#[cfg(not(unix))]
fn pager_command(_: &str, (program, rest): (&str, &str), less: bool) -> Command {
    let mut command = Command::new(program);
    command.args(rest.split_whitespace());
    if less {
        command.arg("-R");
    }
    command
}
