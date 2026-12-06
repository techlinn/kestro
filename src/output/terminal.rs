use std::io::IsTerminal;

pub(super) fn stdout_is_terminal() -> bool {
    std::io::stdout().is_terminal()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ColorChoice {
    Auto,
    Always,
    Never,
}

pub(crate) fn parse_color(text: Option<&str>) -> Result<ColorChoice, String> {
    match text {
        None | Some("always" | "yes" | "force") => Ok(ColorChoice::Always),
        Some("auto" | "tty" | "if-tty") => Ok(ColorChoice::Auto),
        Some("never" | "no" | "none") => Ok(ColorChoice::Never),
        Some(other) => Err(format!(
            "--color takes always, auto or never, not {other:?}"
        )),
    }
}

pub(super) fn use_colors(choice: ColorChoice) -> bool {
    match choice {
        ColorChoice::Always => {
            let _ = console_accepts_escapes();
            true
        }
        ColorChoice::Never => false,
        ColorChoice::Auto => auto_colors() && console_accepts_escapes(),
    }
}

fn auto_colors() -> bool {
    if anstyle_query::no_color() {
        return false;
    }
    if anstyle_query::clicolor_force() {
        return true;
    }
    let clicolor = anstyle_query::clicolor();
    clicolor != Some(false)
        && stdout_is_terminal()
        && (anstyle_query::term_supports_ansi_color() || clicolor == Some(true))
}

#[cfg(windows)]
fn console_accepts_escapes() -> bool {
    anstyle_query::windows::enable_ansi_colors() == Some(true)
}

#[cfg(not(windows))]
fn console_accepts_escapes() -> bool {
    true
}
