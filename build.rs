use std::io::{self, Write as _};
use std::path::Path;
use std::process::Command;

fn main() -> io::Result<()> {
    let target = std::env::var("TARGET").unwrap_or_default();
    let commit = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let mut out = io::stdout().lock();
    writeln!(out, "cargo::rustc-env=KESTRO_TARGET={target}")?;
    writeln!(out, "cargo::rustc-env=KESTRO_COMMIT={commit}")?;
    writeln!(out, "cargo::rerun-if-changed=build.rs")?;
    for watched in [".git/HEAD", ".git/refs/heads", ".git/packed-refs"] {
        if Path::new(watched).exists() {
            writeln!(out, "cargo::rerun-if-changed={watched}")?;
        }
    }
    Ok(())
}
