use std::io::IsTerminal;

pub(super) fn stdout_is_terminal() -> bool {
    std::io::stdout().is_terminal()
}

pub(super) fn use_colors() -> bool {
    let wanted = !anstyle_query::no_color()
        && stdout_is_terminal()
        && anstyle_query::term_supports_ansi_color();
    wanted && console_accepts_escapes()
}

#[cfg(windows)]
fn console_accepts_escapes() -> bool {
    anstyle_query::windows::enable_ansi_colors() == Some(true)
}

#[cfg(not(windows))]
fn console_accepts_escapes() -> bool {
    true
}
