use std::io::{self, BufWriter, Write};
use std::process::{Child, Command, Stdio};

const DEFAULT_PAGER: &str = "less";
const LESS_OPTIONS: &str = "FRX"; // quit if one screen, keep colors, leave the screen as is
const BUFFER_BYTES: usize = 1 << 16;

pub(super) struct Output {
    writer: BufWriter<Box<dyn Write>>,
    pager: Option<Child>,
}

impl Output {
    pub(super) fn open(use_pager: bool) -> Self {
        let mut pager = if use_pager { spawn_pager() } else { None };
        let sink: Box<dyn Write> = match pager.as_mut().and_then(|child| child.stdin.take()) {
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

        if let Some(mut child) = pager {
            child.wait()?;
        }
        flushed
    }
}

fn spawn_pager() -> Option<Child> {
    let configured = std::env::var("PAGER").unwrap_or_else(|_| DEFAULT_PAGER.to_string());
    let mut words = configured.split_whitespace();
    let program = words.next().filter(|&program| program != "cat")?;

    let mut command = Command::new(program);
    command.args(words).stdin(Stdio::piped());
    if std::env::var_os("LESS").is_none() {
        command.env("LESS", LESS_OPTIONS);
    }
    command.spawn().ok()
}
