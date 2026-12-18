//! Reading inputs safely: decoding, content sniffing, size units and nesting measurement.
//!
//! Coordinates: every analysis runs on the decoded UTF-8 text. Line numbers are the same as
//! in the original file for every supported encoding (line breaks are preserved); columns
//! are UTF-8 byte offsets within the line of the decoded text. For UTF-8 input that is the
//! original byte column; for UTF-16 input it is not (one UTF-16 code unit can be 1–3 UTF-8
//! bytes), and `Report.input.encoding` says which applies.

use std::sync::LazyLock;

use jsintel_core::Diagnostic;
use regex::Regex;

/// `--encoding`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncodingChoice {
    /// UTF-8 (with or without BOM) or UTF-16 with a BOM; BOM-less UTF-16 by a bounded,
    /// conservative heuristic.
    #[default]
    Auto,
    Utf8,
    Utf16Le,
    Utf16Be,
}

/// `--language`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LanguageChoice {
    /// From the file name and the content (HTML documents, TypeScript syntax).
    #[default]
    Auto,
    Javascript,
    Jsx,
    Typescript,
    Tsx,
}

/// Decoded input text.
#[derive(Debug, Clone)]
pub struct Decoded {
    pub text: String,
    /// `utf-8`, `utf-8-bom`, `utf-16le`, `utf-16be`, `utf-32le`, `utf-32be`.
    pub encoding: &'static str,
    /// Some input could not be decoded and was replaced (U+FFFD).
    pub lossy: bool,
    pub diagnostics: Vec<Diagnostic>,
}

pub(crate) fn diag(code: &str, message: impl Into<String>) -> Diagnostic {
    Diagnostic {
        code: code.to_string(),
        message: message.into(),
    }
}

/// Bytes of a BOM-less sample used to recognise UTF-16.
const SNIFF_BYTES: usize = 4096;

/// UTF-16 without a BOM: in text that is mostly ASCII, every other byte is zero. Both byte
/// positions must agree (one side mostly zero, the other mostly not), otherwise the input is
/// left to the UTF-8 path, where stray NULs are reported.
fn bomless_utf16(bytes: &[u8]) -> Option<EncodingChoice> {
    let n = bytes.len().min(SNIFF_BYTES) & !1;
    if n < 8 {
        return None;
    }
    let pairs = (n / 2) as f64;
    let zero_even = bytes[..n].iter().step_by(2).filter(|&&b| b == 0).count() as f64 / pairs;
    let zero_odd = bytes[1..n].iter().step_by(2).filter(|&&b| b == 0).count() as f64 / pairs;
    if zero_odd >= 0.6 && zero_even <= 0.05 {
        Some(EncodingChoice::Utf16Le)
    } else if zero_even >= 0.6 && zero_odd <= 0.05 {
        Some(EncodingChoice::Utf16Be)
    } else {
        None
    }
}

fn utf16(
    bytes: &[u8],
    little: bool,
    label: &'static str,
    mut diagnostics: Vec<Diagnostic>,
) -> Decoded {
    let mut lossy = false;
    if bytes.len() % 2 == 1 {
        lossy = true;
        diagnostics.push(diag(
            "lossy-decoding",
            "odd number of bytes for UTF-16: the last byte was dropped",
        ));
    }
    let units = bytes.chunks_exact(2).map(|c| {
        if little {
            u16::from_le_bytes([c[0], c[1]])
        } else {
            u16::from_be_bytes([c[0], c[1]])
        }
    });
    let mut text = String::with_capacity(bytes.len() / 2 + 16);
    let (mut bad, mut first_bad) = (0usize, None);
    for (i, r) in char::decode_utf16(units).enumerate() {
        match r {
            Ok(c) => text.push(c),
            Err(_) => {
                bad += 1;
                first_bad.get_or_insert(i);
                text.push(char::REPLACEMENT_CHARACTER);
            }
        }
    }
    if bad > 0 {
        lossy = true;
        diagnostics.push(diag(
            "lossy-decoding",
            format!(
                "{bad} unpaired UTF-16 surrogate(s) replaced by U+FFFD (first at code unit {})",
                first_bad.unwrap_or(0)
            ),
        ));
    }
    Decoded {
        text,
        encoding: label,
        lossy,
        diagnostics,
    }
}

/// UTF-32 with a BOM (rare, but valid HTML/JS encodings): invalid scalars and a trailing partial
/// unit become U+FFFD and mark the text lossy.
fn utf32(bytes: &[u8], little: bool, label: &'static str) -> Decoded {
    let mut text = String::with_capacity(bytes.len() / 4 + 1);
    let mut bad = 0usize;
    for ch in bytes.chunks(4) {
        let c = (ch.len() == 4)
            .then(|| {
                let a = [ch[0], ch[1], ch[2], ch[3]];
                char::from_u32(if little { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) })
            })
            .flatten();
        match c {
            Some(c) => text.push(c),
            None => {
                bad += 1;
                text.push(char::REPLACEMENT_CHARACTER);
            }
        }
    }
    let diagnostics =
        if bad > 0 { vec![diag("lossy-decoding", format!("{bad} invalid UTF-32 unit(s) replaced by U+FFFD"))] } else { vec![] };
    Decoded { text, encoding: label, lossy: bad > 0, diagnostics }
}

fn utf8(bytes: &[u8]) -> Decoded {
    let label = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        "utf-8-bom"
    } else {
        "utf-8"
    };
    match std::str::from_utf8(bytes) {
        // The BOM stays in the text (as in 0.1), so offsets and hashes match earlier runs.
        Ok(s) => Decoded {
            text: s.to_string(),
            encoding: label,
            lossy: false,
            diagnostics: vec![],
        },
        Err(e) => {
            let text = String::from_utf8_lossy(bytes).into_owned();
            let bad = text.matches(char::REPLACEMENT_CHARACTER).count();
            Decoded {
                text,
                encoding: label,
                lossy: true,
                diagnostics: vec![diag(
                    "lossy-decoding",
                    format!(
                        "invalid UTF-8 (first at byte {}): {bad} sequence(s) replaced by U+FFFD; use --encoding if the file is UTF-16",
                        e.valid_up_to()
                    ),
                )],
            }
        }
    }
}

/// Decode input bytes. Never fails: undecodable input is replaced and marked `lossy`, which
/// makes the analysis `partial`, never `complete`.
pub fn decode(bytes: &[u8], choice: EncodingChoice) -> Decoded {
    match choice {
        EncodingChoice::Utf8 => utf8(bytes),
        EncodingChoice::Utf16Le => utf16(
            bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes),
            true,
            "utf-16le",
            vec![],
        ),
        EncodingChoice::Utf16Be => utf16(
            bytes.strip_prefix(&[0xFE, 0xFF]).unwrap_or(bytes),
            false,
            "utf-16be",
            vec![],
        ),
        EncodingChoice::Auto => {
            if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
                utf8(bytes)
            } else if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE, 0x00, 0x00]) {
                // UTF-32 BOMs first: the little-endian one starts with the UTF-16 LE BOM.
                utf32(rest, true, "utf-32le")
            } else if let Some(rest) = bytes.strip_prefix(&[0x00, 0x00, 0xFE, 0xFF]) {
                utf32(rest, false, "utf-32be")
            } else if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
                utf16(rest, true, "utf-16le", vec![])
            } else if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
                utf16(rest, false, "utf-16be", vec![])
            } else if std::str::from_utf8(bytes).is_err() {
                match bomless_utf16(bytes) {
                    Some(e) => {
                        let little = e == EncodingChoice::Utf16Le;
                        let label = if little { "utf-16le" } else { "utf-16be" };
                        let d = diag(
                            "encoding-guessed",
                            format!(
                                "no BOM; decoded as {label} from its byte pattern (override with --encoding)"
                            ),
                        );
                        utf16(bytes, little, label, vec![d])
                    }
                    None => utf8(bytes),
                }
            } else {
                utf8(bytes)
            }
        }
    }
}

/// A whole HTML document (not JavaScript that happens to contain markup in a string): only
/// what the text starts with counts, after a BOM, whitespace and HTML comments.
/// HTML-like comments (ECMAScript Annex B, classic scripts): a line whose first non-blank
/// characters are `<!--` or `-->` is a comment to its end. The parser does not accept them, so they
/// become spaces of the same length (offsets and lines unchanged). Only line starts are touched,
/// never `<!--` in the middle of code or strings. `None` when there is none.
pub fn blank_html_like_comments(text: &str) -> Option<String> {
    if !text.contains("<!--") && !text.contains("-->") {
        return None;
    }
    let mut out = text.as_bytes().to_vec();
    let mut changed = false;
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let lead = body.len() - body.trim_start_matches([' ', '\t']).len();
        let rest = &body[lead..];
        if rest.starts_with("<!--") || rest.starts_with("-->") {
            for b in &mut out[start + lead..start + body.len()] {
                *b = b' ';
            }
            changed = true;
        }
        start += line.len();
    }
    // Whole characters (from the marker to the line end) became spaces: still valid UTF-8.
    changed.then(|| String::from_utf8(out).expect("whole characters replaced by spaces"))
}

pub fn looks_like_html(text: &str) -> bool {
    let mut t = text.trim_start_matches('\u{feff}').trim_start();
    for _ in 0..8 {
        match t.strip_prefix("<!--").and_then(|r| r.split_once("-->")) {
            Some((_, rest)) => t = rest.trim_start(),
            None => break,
        }
    }
    let head: String = t.chars().take(16).collect::<String>().to_ascii_lowercase();
    [
        "<!doctype html",
        "<html",
        "<head",
        "<body",
        "<meta ",
        "<meta>",
        "<title",
    ]
    .iter()
    .any(|p| head.starts_with(p))
        || (head.starts_with("<?xml")
            && text
                .get(..4096.min(text.len()))
                .is_some_and(|h| h.to_ascii_lowercase().contains("<html")))
}

/// TypeScript-only syntax, as evidence for retrying a `.js` file as TypeScript after the
/// JavaScript parse failed. Each pattern is invalid JavaScript.
static TS_SYNTAX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?m)\binterface\s+[A-Za-z_$][\w$]*(?:<[^>{}]*>)?\s*(?:extends\b[^{]*)?\{",
        r"|^\s*(?:export\s+)?type\s+[A-Za-z_$][\w$]*(?:<[^>=]*>)?\s*=",
        r"|\benum\s+[A-Za-z_$][\w$]*\s*\{",
        r"|\b(?:private|protected|public|readonly)\s+[A-Za-z_$][\w$]*\s*[:;=?!(]",
        r"|[\w$\)\]]\s*:\s*(?:string|number|boolean|void|any|unknown|never|object)\b(?:\[\])?\s*[,);={]",
        r"|\bas\s+(?:const|string|number|boolean|any|unknown)\b",
        r"|\bimplements\s+[A-Za-z_$]",
        r"|\bdeclare\s+(?:const|let|var|function|class|module|namespace|global)\b"
    ))
    .unwrap()
});

/// JSX elements, to choose TSX over TS.
static JSX_SYNTAX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"</[A-Za-z][\w.]*\s*>|<[A-Za-z][\w.]*(?:\s[^<>]*)?/>").unwrap());

pub fn has_typescript_syntax(text: &str) -> bool {
    TS_SYNTAX.is_match(text)
}

pub fn has_jsx_syntax(text: &str) -> bool {
    JSX_SYNTAX.is_match(text)
}

/// `--max-file-size`: a positive size with an optional unit. Decimal units (`KB`, `MB`,
/// `GB` = 10³, 10⁶, 10⁹ bytes) and binary units (`KiB`, `MiB`, `GiB` = 2¹⁰, 2²⁰, 2³⁰
/// bytes); no unit or `B` means bytes. Case-insensitive.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    if num.is_empty() {
        return Err(format!(
            "'{s}' is not a size: expected a number with an optional unit (B, KB, MB, GB, KiB, MiB, GiB)"
        ));
    }
    let n: u64 = num
        .parse()
        .map_err(|_| format!("'{s}': number too large"))?;
    let mult: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "kb" => 1_000,
        "mb" => 1_000_000,
        "gb" => 1_000_000_000,
        "kib" => 1 << 10,
        "mib" => 1 << 20,
        "gib" => 1 << 30,
        u => {
            return Err(format!(
                "'{s}': unknown unit '{u}' (use B, KB, MB, GB, KiB, MiB or GiB)"
            ));
        }
    };
    let v = n
        .checked_mul(mult)
        .ok_or_else(|| format!("'{s}': size overflows"))?;
    if v == 0 {
        return Err("the size limit must be greater than zero".into());
    }
    Ok(v)
}

/// Maximum `([{` nesting outside strings, comments, template text and regular-expression
/// literals, counting the expressions inside template literals (`${ … }`), which can nest too.
/// See [`nesting`].
pub fn bracket_depth(src: &str) -> usize {
    nesting(src).brackets
}

/// What the pre-parse scan measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Nesting {
    /// Deepest `([{` / `${` nesting (code only).
    pub brackets: usize,
    /// Estimated stack cost of the deepest syntax-tree path, in bracket levels: brackets plus
    /// the unbracketed chains on the path (`a + a + …`, `a ? b : c ? …`, `a => b => …`,
    /// `new new …`, `a.b.c…`, `f()()…`, `if (x) if (y) …`, prefix operators), which build
    /// equally deep trees without any bracket. A chain link costs a third of a bracket level
    /// (measured: the costliest chains, `=>` and `new`, abort at about 3× the depth of the
    /// costliest bracket, `{a: {a: …}}`, on the analysis stack).
    pub cost: usize,
}

/// Unbracketed chain links per bracket level of stack cost (see [`Nesting::cost`]).
const CHAIN_LINKS_PER_LEVEL: usize = 3;

/// Keywords after which `/` starts a regular expression and which do not end an operand.
const OPERATOR_WORDS: &[&[u8]] = &[
    b"return", b"typeof", b"instanceof", b"in", b"of", b"new", b"delete", b"void", b"throw", b"case", b"do", b"else",
    b"yield", b"await",
];
/// Keywords that nest the following statement or operand (one link each).
const NESTING_WORDS: &[&[u8]] = &[b"new", b"typeof", b"void", b"delete", b"await", b"yield", b"in", b"instanceof"];
/// Statement keywords whose body is a nested statement: `if (a) if (b) …` and `else if` chains
/// nest without brackets *across lines*, so they are counted until the next `;`.
const CONTROL_WORDS: &[&[u8]] = &[b"if", b"else", b"for", b"while", b"with", b"do"];

/// Pre-parse scan (one pass, no recursion): bracket nesting and the stack-cost estimate of the
/// deepest path, so inputs that would exhaust the analysis stack are skipped instead of
/// aborting the process. Strings, comments, template text and regular-expression literals
/// are skipped; brackets inside a regular expression's character class do not count, its
/// groups do. Conservative by design: every operator character counts as a link.
pub fn nesting(src: &str) -> Nesting {
    #[derive(Clone, Copy, PartialEq)]
    enum Prev {
        /// Start, an operator or an opening bracket: `/` starts a regular expression.
        Operator,
        /// An operand ended (name, literal, `)`, `]`, `}`): `/` divides, `(` calls.
        Operand,
        /// After `.`: the next word is a property name, even if it is a keyword.
        Dot,
    }
    struct Level {
        chain: usize,
        control: usize,
        /// Opened by `${` of a template literal.
        template: bool,
    }
    let b = src.as_bytes();
    let mut levels: Vec<Level> = vec![Level { chain: 0, control: 0, template: false }];
    let (mut i, mut prev) = (0usize, Prev::Operator);
    // Running sums over `levels`, so the cost is O(1) per token.
    let (mut links, mut max_brackets, mut max_cost) = (0usize, 0usize, 0usize);
    let cost = |levels: &Vec<Level>, links: usize, extra: usize| levels.len() - 1 + extra + links.div_ceil(CHAIN_LINKS_PER_LEVEL);
    macro_rules! link {
        () => {{
            if let Some(l) = levels.last_mut() {
                l.chain += 1;
            }
            links += 1;
            max_cost = max_cost.max(cost(&levels, links, 0));
        }};
    }
    macro_rules! control_link {
        () => {{
            if let Some(l) = levels.last_mut() {
                l.control += 1;
            }
            links += 1;
            max_cost = max_cost.max(cost(&levels, links, 0));
        }};
    }
    macro_rules! reset_chain {
        () => {{
            if let Some(l) = levels.last_mut() {
                links -= l.chain;
                l.chain = 0;
            }
        }};
    }
    macro_rules! open {
        ($template:expr) => {{
            levels.push(Level { chain: 0, control: 0, template: $template });
            max_brackets = max_brackets.max(levels.len() - 1);
            max_cost = max_cost.max(cost(&levels, links, 0));
        }};
    }
    // Template text from `i` (after a backtick or an expression's `}`) to its end (false) or
    // the next `${` (true).
    let template_text = |mut i: usize| -> (usize, bool) {
        while i < b.len() {
            match b[i] {
                b'\\' => i += 2,
                b'`' => return (i + 1, false),
                b'$' if b.get(i + 1) == Some(&b'{') => return (i + 2, true),
                _ => i += 1,
            }
        }
        (i, false)
    };
    let is_word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80;
    while i < b.len() {
        let c = b[i];
        match c {
            b' ' | b'\t' | b'\r' => i += 1,
            b'\n' => {
                i += 1;
                // Automatic semicolon insertion: an operand at the end of a line followed by
                // something that cannot continue the expression starts a new statement.
                if prev == Prev::Operand {
                    let mut j = i;
                    while j < b.len() && matches!(b[j], b' ' | b'\t' | b'\r' | b'\n') {
                        j += 1;
                    }
                    let continues = b.get(j).is_none_or(|&n| {
                        matches!(n, b'.' | b'?' | b'(' | b'[' | b'`' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'='
                            | b'<' | b'>' | b',' | b':' | b')' | b']' | b'}')
                            || b[j..].starts_with(b"in") && !b.get(j + 2).copied().is_some_and(is_word)
                            || b[j..].starts_with(b"instanceof")
                    });
                    if !continues {
                        reset_chain!();
                    }
                }
            }
            b'(' | b'[' | b'{' => {
                // `f()()…`, `a[0][0]…`: a call or index on an operand is one more link.
                if c != b'{' && prev == Prev::Operand {
                    link!();
                }
                open!(false);
                prev = Prev::Operator;
                i += 1;
            }
            b'}' if levels.len() > 1 && levels.last().is_some_and(|l| l.template) => {
                let l = levels.pop().unwrap();
                links -= l.chain + l.control;
                let (next, opened) = template_text(i + 1);
                i = next;
                if opened {
                    open!(true);
                    prev = Prev::Operator;
                } else {
                    prev = Prev::Operand;
                }
            }
            b')' | b']' | b'}' => {
                if levels.len() > 1 {
                    let l = levels.pop().unwrap();
                    links -= l.chain + l.control;
                }
                prev = Prev::Operand;
                i += 1;
            }
            b'`' => {
                if prev == Prev::Operand {
                    link!(); // tagged template: tag`a``b`…
                }
                let (next, opened) = template_text(i + 1);
                i = next;
                if opened {
                    open!(true);
                    prev = Prev::Operator;
                } else {
                    prev = Prev::Operand;
                }
            }
            b'"' | b'\'' => {
                let mut j = i + 1;
                while j < b.len() && b[j] != c && b[j] != b'\n' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                if b.get(j) == Some(&c) {
                    i = j + 1;
                    prev = Prev::Operand;
                } else {
                    // Unterminated on its line: not a string (a quote in JSX text, `don't`),
                    // so the rest of the line is scanned as code.
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
            }
            b'/' if prev != Prev::Operand => {
                // A regular-expression literal ends on its line; otherwise this was not one
                // and the `/` is scanned as an operator.
                let (mut j, mut class, mut groups, mut max_groups) = (i + 1, false, 0usize, 0usize);
                let mut closed = false;
                while j < b.len() && b[j] != b'\n' {
                    match b[j] {
                        b'\\' => j += 1,
                        b'[' => class = true,
                        b']' => class = false,
                        b'(' if !class => {
                            groups += 1;
                            max_groups = max_groups.max(groups);
                        }
                        b')' if !class => groups = groups.saturating_sub(1),
                        b'/' if !class => {
                            closed = true;
                            break;
                        }
                        _ => {}
                    }
                    j += 1;
                }
                if closed {
                    max_cost = max_cost.max(cost(&levels, links, max_groups));
                    max_brackets = max_brackets.max(levels.len() - 1 + max_groups);
                    i = j + 1;
                    while i < b.len() && is_word(b[i]) {
                        i += 1; // flags
                    }
                    prev = Prev::Operand;
                } else {
                    link!();
                    i += 1;
                    prev = Prev::Operator;
                }
            }
            b';' => {
                if let Some(l) = levels.last_mut() {
                    links -= l.chain + l.control;
                    l.chain = 0;
                    l.control = 0;
                }
                prev = Prev::Operator;
                i += 1;
            }
            b',' => {
                reset_chain!();
                prev = Prev::Operator;
                i += 1;
            }
            b'.' if b.get(i + 1).is_some_and(u8::is_ascii_digit) && prev != Prev::Operand => {
                // `.5`: a number
                i += 1;
                while i < b.len() && is_word(b[i]) {
                    i += 1;
                }
                prev = Prev::Operand;
            }
            b'.' if b[i..].starts_with(b"...") => {
                i += 3;
                prev = Prev::Operator;
            }
            b'.' => {
                link!();
                i += 1;
                prev = Prev::Dot;
            }
            _ if is_word(c) => {
                let start = i;
                while i < b.len() && is_word(b[i]) {
                    i += 1;
                }
                // `1.5`, `1.5e3`: the decimal point of a number is not a member access.
                if c.is_ascii_digit() && b.get(i) == Some(&b'.') && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                    while i < b.len() && is_word(b[i]) {
                        i += 1;
                    }
                }
                let w = &b[start..i];
                if prev == Prev::Dot || c.is_ascii_digit() {
                    prev = Prev::Operand;
                } else if CONTROL_WORDS.contains(&w) {
                    control_link!();
                    prev = Prev::Operator;
                } else {
                    if NESTING_WORDS.contains(&w) {
                        link!();
                    }
                    prev = if OPERATOR_WORDS.contains(&w) { Prev::Operator } else { Prev::Operand };
                }
            }
            _ => {
                // Operators, one link per character (`-+-+x`, `a?b:c`, `=>`, `?.`, `??`).
                if !c.is_ascii_whitespace() && c.is_ascii() {
                    link!();
                    // `x++ / 2`, `a?.b`: still after an operand for `/`, `(` and `.` purposes.
                    let postfix = (c == b'+' || c == b'-') && b.get(i + 1) == Some(&c) && prev == Prev::Operand;
                    prev = if postfix { Prev::Operand } else { Prev::Operator };
                    if postfix {
                        link!();
                        i += 1;
                    }
                }
                i += 1;
            }
        }
    }
    Nesting { brackets: max_brackets, cost: max_cost }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn le(s: &str, bom: bool) -> Vec<u8> {
        let mut v = if bom { vec![0xFF, 0xFE] } else { vec![] };
        v.extend(s.encode_utf16().flat_map(|u| u.to_le_bytes()));
        v
    }
    fn be(s: &str, bom: bool) -> Vec<u8> {
        let mut v = if bom { vec![0xFE, 0xFF] } else { vec![] };
        v.extend(s.encode_utf16().flat_map(|u| u.to_be_bytes()));
        v
    }

    const JS: &str = "fetch('/api/users/1');\nconst e = '😀';\r\nfetch(\"/api/x\");\n";

    #[test]
    fn utf32_with_bom() {
        let src = "const u = \"/api/\u{1F600}\";";
        let mut le = vec![0xFF, 0xFE, 0, 0];
        let mut be = vec![0, 0, 0xFE, 0xFF];
        for c in src.chars() {
            le.extend((c as u32).to_le_bytes());
            be.extend((c as u32).to_be_bytes());
        }
        for (bytes, label) in [(le, "utf-32le"), (be, "utf-32be")] {
            let d = decode(&bytes, EncodingChoice::Auto);
            assert_eq!((d.text.as_str(), d.encoding, d.lossy), (src, label, false));
        }
    }

    #[test]
    fn utf8_with_and_without_bom() {
        let d = decode(JS.as_bytes(), EncodingChoice::Auto);
        assert_eq!((d.encoding, d.lossy, d.text.as_str()), ("utf-8", false, JS));
        let mut b = vec![0xEF, 0xBB, 0xBF];
        b.extend(JS.as_bytes());
        let d = decode(&b, EncodingChoice::Auto);
        assert_eq!((d.encoding, d.lossy), ("utf-8-bom", false));
        assert_eq!(d.text, format!("\u{feff}{JS}"));
    }

    #[test]
    fn utf16_with_bom_and_astral_characters() {
        for (bytes, enc) in [(le(JS, true), "utf-16le"), (be(JS, true), "utf-16be")] {
            let d = decode(&bytes, EncodingChoice::Auto);
            assert_eq!((d.encoding, d.lossy, d.text.as_str()), (enc, false, JS));
        }
    }

    #[test]
    fn bomless_utf16_is_guessed_and_says_so() {
        let d = decode(&le(JS, false), EncodingChoice::Auto);
        assert_eq!(
            (d.encoding, d.lossy, d.text.as_str()),
            ("utf-16le", false, JS)
        );
        assert_eq!(d.diagnostics[0].code, "encoding-guessed");
        let d = decode(&be(JS, false), EncodingChoice::Auto);
        assert_eq!((d.encoding, d.text.as_str()), ("utf-16be", JS));
        // an explicit choice needs no guess
        let d = decode(&le(JS, false), EncodingChoice::Utf16Le);
        assert!(d.diagnostics.is_empty() && d.text == JS);
    }

    #[test]
    fn malformed_utf16_is_lossy_not_silent() {
        let mut b = le("ab", true);
        b.extend([0x00, 0xD8]); // unpaired high surrogate
        b.extend(le("c", false));
        let d = decode(&b, EncodingChoice::Auto);
        assert!(d.lossy);
        assert_eq!(d.text, "ab\u{fffd}c");
        assert_eq!(d.diagnostics[0].code, "lossy-decoding");
        let d = decode(&[0xFF, 0xFE, b'a', 0, b'b'], EncodingChoice::Auto);
        assert!(d.lossy && d.text == "a");
    }

    #[test]
    fn invalid_utf8_is_lossy() {
        let d = decode(b"var a = '\xff\xfe\xfd x';", EncodingChoice::Auto);
        assert!(d.lossy, "{d:?}");
        assert_eq!(d.encoding, "utf-8");
    }

    #[test]
    fn a_stray_nul_is_not_utf16() {
        let d = decode(b"var a = 1;\x00var b = 2;", EncodingChoice::Auto);
        assert_eq!((d.encoding, d.lossy), ("utf-8", false));
        assert!(d.text.contains('\0'));
    }

    #[test]
    fn html_documents_only() {
        assert!(looks_like_html("<!DOCTYPE html><html><script>x()</script>"));
        assert!(looks_like_html("\u{feff}  <!-- built --> <html lang=en>"));
        assert!(looks_like_html("<head><script>a()</script></head>"));
        assert!(!looks_like_html(
            "const t = '<html><body>hi</body></html>';"
        ));
        assert!(!looks_like_html("// <html>\nfoo();"));
        assert!(!looks_like_html("<App />;"));
    }

    #[test]
    fn typescript_evidence() {
        assert!(has_typescript_syntax("function f(a: string): void { }"));
        assert!(has_typescript_syntax("interface User { id: number }"));
        assert!(has_typescript_syntax("export type Id = string | number;"));
        assert!(has_typescript_syntax("class A { private x: number = 1 }"));
        assert!(!has_typescript_syntax(
            "const a = { type: 'x', interface: 1 }; f(a ? b : c);"
        ));
        assert!(has_jsx_syntax("return <div>hi</div>;"));
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("20971520"), Ok(20_971_520));
        assert_eq!(parse_size("20MiB"), Ok(20 << 20));
        assert_eq!(parse_size("100MB"), Ok(100_000_000));
        assert_eq!(parse_size("512 kib"), Ok(512 << 10));
        assert_eq!(parse_size("1GB"), Ok(1_000_000_000));
        for bad in [
            "0",
            "0MB",
            "-5MB",
            "abc",
            "10 TB",
            "5.5MB",
            "99999999999999999999",
            "18446744073709551615GiB",
            "",
        ] {
            assert!(parse_size(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn nesting_ignores_regular_expressions_and_counts_chains() {
        // brackets in a character class are text; groups nest
        assert_eq!(bracket_depth(&format!("x = /[{}]/.test(s);", "[".repeat(40))), 1); // `(s)`
        assert_eq!(bracket_depth("x = /((a)(b))/g; y = a / (b / c);"), 2);
        // after `)` a slash divides: brackets that follow on the line are code
        assert_eq!(bracket_depth("if (a) x = b / (c[0]);"), 2);
        // `return /re/`, `typeof /re/`: regular expressions
        assert_eq!(bracket_depth("function f() { return /[(((]/ }"), 1);
        // a quote in JSX text does not hide the code after it
        assert_eq!(bracket_depth("const p = <p>don't {f(g(h()))}</p>;"), 4);
        // chains: a + chain costs a third of a level per link; separators reset it
        assert_eq!(nesting(&format!("x = a{};", " + a".repeat(300))).cost, 101);
        assert_eq!(nesting(&format!("x = [{}];", "a + b, ".repeat(300))).cost, 2);
        assert_eq!(nesting("x = 1.5 * 2.25;").cost, 1);
        // statements on their own lines are separate (automatic semicolons) …
        let asi = "a = b.c\n".repeat(1000);
        assert!(nesting(&asi).cost < 5, "{:?}", nesting(&asi));
        // … but an operator chain or nested `if`s across lines are not
        assert!(nesting(&format!("x = a{}", "\n  + a".repeat(900))).cost >= 300);
        assert!(nesting(&"if (a)\n".repeat(900)).cost >= 300);
    }

    #[test]
    fn nesting_counts_template_expressions() {
        assert_eq!(bracket_depth("f(a[1], {b: 2})"), 2);
        assert_eq!(bracket_depth("'((((' + \"[[[[\" // {{{{\n /* (((( */ x"), 0);
        // brackets in template text don't count; in `${…}` they do
        assert_eq!(bracket_depth("`((((${ a }`"), 1);
        assert_eq!(bracket_depth("`${ f([[1]]) }`"), 4);
        let deep = format!("`${{{}{}}}`", "[".repeat(50), "]".repeat(50));
        assert_eq!(bracket_depth(&deep), 51);
        // nested templates
        assert_eq!(bracket_depth("`a${ `b${ (1) }` }c`"), 3);
    }
}
