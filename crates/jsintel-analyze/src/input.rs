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
    /// `utf-8`, `utf-8-bom`, `utf-16le`, `utf-16be`.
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

/// Maximum `([{` nesting outside strings and comments, counting the expressions inside
/// template literals (`${ … }`), which can nest too. Regular-expression literals are not
/// recognised: brackets inside them are counted, which can only over-count.
pub fn bracket_depth(src: &str) -> usize {
    let b = src.as_bytes();
    let (mut i, mut depth, mut max) = (0usize, 0usize, 0usize);
    // For each open `${`: its depth; the `}` that brings the depth back to it resumes the
    // template text.
    let mut templates: Vec<usize> = Vec::new();
    // Scan a template literal's text from `i` (after the opening backtick or the `}` of an
    // expression) to its end (false) or the next `${` (true).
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
    // `${` counts as one level of nesting, like `{`.
    let open_expr =
        |opened: bool, depth: &mut usize, max: &mut usize, templates: &mut Vec<usize>| {
            if opened {
                *depth += 1;
                *max = (*max).max(*depth);
                templates.push(*depth);
            }
        };
    while i < b.len() {
        match b[i] {
            b'(' | b'[' | b'{' => {
                depth += 1;
                max = max.max(depth);
                i += 1;
            }
            b'}' if templates.last() == Some(&depth) => {
                templates.pop();
                depth -= 1;
                let (next, opened) = template_text(i + 1);
                i = next;
                open_expr(opened, &mut depth, &mut max, &mut templates);
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'`' => {
                let (next, opened) = template_text(i + 1);
                i = next;
                open_expr(opened, &mut depth, &mut max, &mut templates);
            }
            q @ (b'"' | b'\'') => {
                i += 1;
                while i < b.len() && b[i] != q && b[i] != b'\n' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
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
            _ => i += 1,
        }
    }
    max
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
