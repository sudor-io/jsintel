//! Terminal styling for the text output: colours and the start-up banner.
//!
//! Every writer in `main.rs` and `diff.rs` always emits ANSI styles; the stream they write
//! to (`anstream::AutoStream`) strips them when colour is off (`--color never`, `NO_COLOR`,
//! output piped to a file or another program). Piped text output is therefore byte-for-byte
//! the plain format, and JSON output never contains styles.

use std::fmt;
use std::io::{self, Write};

use anstyle::{Ansi256Color, AnsiColor, Color, RgbColor, Style};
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

/// The JSIntel logo in quadrant block characters: braces around a graph, then the name.
const LOGO_LINES: [&str; 11] = [
    "   ▗▟███▌      ▐███▙▖",
    "  ▗███▀▀▘      ▝▀▀███▖         ▄▄▄   ▄▄▄▄▄▄▄▄ ▄▄▄                          ▗▄▄",
    "  ▐██▌       ▟██▙ ▐██▌         ███ ▟█████████ ███           ▄▄▄            ▐██",
    "  ▐██▌    ▄█▀▝▀▀▘ ▐██▌         ███ ███▖       ███ ▄▄▄▄▄▄▄  ▄███▄▄  ▗▄▄▄▄▄  ▐██",
    "▄▄██▛▄███▄▘   ▗▄▄▖ ▜██▄▄       ███ ▜████▙▄▖   ███ ████████▖██████▗████████▙▐██",
    "███▙▖█████▀▀▀▀▜██▛ ▗▟███       ███   ▀▀█████▄ ███ ███  ▐██▌ ███  ▐██▌   ███▐██",
    "  ▜██▖▀▀▀ ▙▄      ▗██▛         ███       ▝███ ███ ███  ▐██▌ ███  ▐█████████▐██",
    "  ▐██▌     ▀▀▟██▙ ▐██▌    ▄▄▄▄▟███ ▄▄▄▄▄▄▄███ ███ ███  ▐██▌ ███▄▄▐██▙▄▄▄▄▄▖▐██",
    "  ▐██▙       ▝▀▀▘ ▟██▌    ██████▛▘ ████████▀▘ ███ ███  ▐██▌ ▝▜███ ▀▜██████▌▐██",
    "   ▜████▌      ▐████▛",
    "    ▝▀▀▀▘      ▝▀▀▀▘",
];

/// The orange parts of each logo row, as character columns (end exclusive); the rest is the text colour.
const LOGO_ORANGE: [&[(usize, usize)]; 11] = [
    &[],
    &[(31, 45)],
    &[(13, 17), (31, 45)],
    &[(13, 17), (31, 39)],
    &[(5, 10), (14, 18), (31, 43)],
    &[(5, 10), (14, 18), (31, 45)],
    &[(6, 9), (31, 45)],
    &[(13, 17), (26, 45)],
    &[(13, 17), (26, 45)],
    &[],
    &[],
];

const TAGLINE: &str = "static JavaScript attack-surface analysis";

/// The logo's orange (`#E88E03`), or the nearest of the 256 palette colours where the
/// terminal does not announce 24-bit colour.
fn orange() -> Style {
    let truecolor = std::env::var("COLORTERM").is_ok_and(|v| v == "truecolor" || v == "24bit");
    let c = if truecolor { Color::Rgb(RgbColor(232, 142, 3)) } else { Color::Ansi256(Ansi256Color(172)) };
    Style::new().fg_color(Some(c))
}

/// The logo, one line per row. What is black in the original keeps the terminal's own text
/// colour, so it reads on dark and light backgrounds.
fn write_logo(w: &mut impl fmt::Write, orange: Style) -> fmt::Result {
    for (line, spans) in LOGO_LINES.iter().zip(LOGO_ORANGE) {
        for (i, c) in line.chars().enumerate() {
            if spans.iter().any(|s| s.0 == i) {
                write!(w, "{orange}")?;
            }
            w.write_char(c)?;
            if spans.iter().any(|s| s.1 == i + 1) {
                write!(w, "{orange:#}")?;
            }
        }
        writeln!(w)?;
    }
    Ok(())
}

/// The logo and tagline above `--help` (clap drops the colours when they are not wanted).
pub fn help_logo() -> String {
    let mut s = String::new();
    let _ = write_logo(&mut s, orange());
    s + "\n  " + TAGLINE
}

/// Start-up banner (written to stderr, only when stderr is a terminal).
pub fn banner(w: &mut impl Write) -> io::Result<()> {
    let mut logo = String::new();
    write_logo(&mut logo, orange()).map_err(io::Error::other)?;
    writeln!(w, "\n{logo}")?;
    writeln!(w, "  {} {}", paint(BOLD, TAGLINE), paint(DIM, concat!("v", env!("CARGO_PKG_VERSION"))))?;
    writeln!(w, "  {}", paint(DIM, "use only on targets you are authorised to test"))?;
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
        for line in LOGO_LINES {
            assert!(plain.contains(line));
        }
        assert!(plain.contains(concat!("v", env!("CARGO_PKG_VERSION"))));
        assert!(plain.lines().all(|l| l.chars().count() <= 80), "fits an 80-column terminal");
    }

    #[test]
    fn help_logo_strips_to_the_plain_logo() {
        let help = help_logo();
        assert!(help.contains('\u{1b}'));
        assert_eq!(strip(&help), format!("{}\n\n  {TAGLINE}", LOGO_LINES.join("\n")));
    }

    #[test]
    fn orange_spans_start_and_end_on_drawn_cells() {
        for (line, spans) in LOGO_LINES.iter().zip(LOGO_ORANGE) {
            let cells: Vec<char> = line.chars().collect();
            for &(a, b) in spans {
                assert!(a < b && cells[a] != ' ' && cells[b - 1] != ' ', "{a}..{b} in {line}");
            }
        }
    }
}
