//! Terminal styling for the text output: colours and the start-up banner.
//!
//! Every writer in `main.rs` and `diff.rs` always emits ANSI styles; the stream they write
//! to (`anstream::AutoStream`) strips them when colour is off (`--color never`, `NO_COLOR`,
//! output piped to a file or another program). Piped text output is therefore byte-for-byte
//! the plain format, and JSON output never contains styles.

use std::fmt;
use std::io::{self, Write};

use anstyle::{AnsiColor, Color, Style};
use jsintel_core::{Confidence, SecretClass};

const fn fg(c: AnsiColor) -> Style {
    Style::new().fg_color(Some(Color::Ansi(c)))
}

pub const BOLD: Style = Style::new().bold();
pub const DIM: Style = Style::new().dimmed();
pub const HEADER: Style = fg(AnsiColor::Cyan).bold();
pub const ROUTE: Style = fg(AnsiColor::Cyan);
pub const GRAPHQL: Style = fg(AnsiColor::Magenta);
pub const DOM: Style = fg(AnsiColor::Red);
pub const LIBRARY: Style = fg(AnsiColor::Blue).bold();
pub const ADVISORY: Style = fg(AnsiColor::Red);
pub const SKIPPED: Style = fg(AnsiColor::Yellow);
pub const ADDED: Style = fg(AnsiColor::Green).bold();
pub const REMOVED: Style = fg(AnsiColor::Red).bold();
pub const CHANGED: Style = fg(AnsiColor::Yellow).bold();
const LOGO: Style = fg(AnsiColor::Cyan).bold();

/// `text` wrapped in `style` (start sequence, text, reset).
pub struct Painted<T>(pub Style, pub T);

impl<T: fmt::Display> fmt::Display for Painted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.0;
        write!(f, "{s}")?;
        // Padding and width flags apply to the text, not to the escape sequences.
        fmt::Display::fmt(&self.1, f)?;
        write!(f, "{s:#}")
    }
}

pub fn paint<T: fmt::Display>(style: Style, text: T) -> Painted<T> {
    Painted(style, text)
}

pub fn confidence(c: Confidence) -> Style {
    match c {
        Confidence::High => fg(AnsiColor::Green).bold(),
        Confidence::Medium => fg(AnsiColor::Yellow),
        Confidence::Low => DIM,
    }
}

pub fn method(m: &str) -> Style {
    match m {
        "GET" | "HEAD" | "OPTIONS" => fg(AnsiColor::Cyan),
        "POST" => fg(AnsiColor::Green),
        "PUT" | "PATCH" => fg(AnsiColor::Yellow),
        "DELETE" => fg(AnsiColor::Red).bold(),
        "?" => DIM,
        _ => fg(AnsiColor::Magenta),
    }
}

pub fn secret(c: SecretClass) -> Style {
    match c {
        SecretClass::Sensitive => fg(AnsiColor::Red).bold(),
        SecretClass::Public => fg(AnsiColor::Yellow),
        SecretClass::Unknown => fg(AnsiColor::Magenta).bold(),
        SecretClass::Example => fg(AnsiColor::BrightBlack),
    }
}

const LOGO_LINES: [&str; 6] = [
    r"   _         _           _            _",
    r"  (_)  ___  (_)  _ __   | |_    ___  | |",
    r"  | | / __| | | | '_ \  | __|  / _ \ | |",
    r"  | | \__ \ | | | | | | | |_  |  __/ | |",
    r" _/ | |___/ |_| |_| |_|  \__|  \___| |_|",
    r"|__/",
];

/// The logo as plain text, for `--help`.
pub const LOGO_PLAIN: &str = concat!(
    r"   _         _           _            _", "\n",
    r"  (_)  ___  (_)  _ __   | |_    ___  | |", "\n",
    r"  | | / __| | | | '_ \  | __|  / _ \ | |", "\n",
    r"  | | \__ \ | | | | | | | |_  |  __/ | |", "\n",
    r" _/ | |___/ |_| |_| |_|  \__|  \___| |_|", "\n",
    r"|__/   static JavaScript attack-surface analysis",
);

/// Start-up banner (written to stderr, only when stderr is a terminal).
pub fn banner(w: &mut impl Write) -> io::Result<()> {
    let (last, rest) = LOGO_LINES.split_last().expect("logo");
    writeln!(w)?;
    for line in rest {
        writeln!(w, "{}", paint(LOGO, line))?;
    }
    writeln!(
        w,
        "{}   {} {}",
        paint(LOGO, last),
        paint(BOLD, "static JavaScript attack-surface analysis"),
        paint(DIM, concat!("v", env!("CARGO_PKG_VERSION")))
    )?;
    writeln!(w, "{}", paint(DIM, "       use only on targets you are authorised to test"))?;
    writeln!(w)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip(s: &str) -> String {
        anstream::adapter::strip_str(s).to_string()
    }

    #[test]
    fn painted_text_strips_to_the_plain_text() {
        let s = format!("[{}] {:<7}|", paint(confidence(Confidence::High), "high"), paint(method("POST"), "POST"));
        assert!(s.contains('\u{1b}'));
        assert_eq!(strip(&s), "[high] POST   |");
    }

    #[test]
    fn banner_has_the_logo_and_version() {
        let mut out = Vec::new();
        banner(&mut out).unwrap();
        let plain = strip(&String::from_utf8(out).unwrap());
        for line in &LOGO_LINES[..5] {
            assert!(plain.contains(line));
        }
        assert!(plain.contains(concat!("v", env!("CARGO_PKG_VERSION"))));
        assert!(plain.lines().all(|l| l.chars().count() <= 80), "fits an 80-column terminal");
    }

    #[test]
    fn plain_logo_matches_the_banner_logo() {
        for (a, b) in LOGO_PLAIN.lines().zip(LOGO_LINES.iter()) {
            assert!(a.starts_with(b));
        }
    }
}
