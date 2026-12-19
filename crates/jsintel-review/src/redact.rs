//! Redaction before anything is sent (S7-DESIGN §4.2): detected secret values, JWT-shaped
//! strings, URL credentials and key-like high-entropy tokens become `«R:secret:N»`. The map
//! (placeholder → original range) stays in memory; quotes are grounded on the redacted text and
//! mapped back.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

static JWT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*").unwrap());
static USERINFO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"://([^/\s:@'"`]{1,128}:[^@\s'"`/]{1,256})@"#).unwrap());
static TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/=_\-.]{20,}").unwrap());
static LITERAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"'([^'\\\n]{4,})'|"([^"\\\n]{4,})"|`([^`\\$]{4,})`"#).unwrap());
static PEM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----").unwrap());

/// Placeholder numbers, shared by a whole run so one value has one placeholder everywhere.
#[derive(Default)]
pub struct Numbers(HashMap<String, usize>);

impl Numbers {
    fn of(&mut self, v: &str) -> usize {
        let n = self.0.len() + 1;
        *self.0.entry(v.to_string()).or_insert(n)
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Debug, Clone, Copy)]
struct Seg {
    red: (usize, usize),
    orig: (usize, usize),
}

/// A chunk's text after redaction, with the way back to the original offsets.
#[derive(Debug, Clone)]
pub struct Redacted {
    pub text: String,
    segs: Vec<Seg>,
}

impl Redacted {
    /// Original offset (relative to the chunk) of a redacted offset. Inside a placeholder, the
    /// start maps to the value's start and an end to the value's end.
    pub fn to_orig(&self, p: usize, is_end: bool) -> usize {
        let mut shift: isize = 0;
        for s in &self.segs {
            if p < s.red.0 {
                break;
            }
            if p < s.red.1 || (is_end && p == s.red.1) {
                return if is_end { s.orig.1 } else { s.orig.0 };
            }
            shift = s.orig.1 as isize - s.red.1 as isize;
        }
        (p as isize + shift) as usize
    }

    /// Whether `[a, b)` (redacted offsets) touches a placeholder.
    pub fn touches_placeholder(&self, a: usize, b: usize) -> bool {
        self.segs.iter().any(|s| s.red.0 < b && a < s.red.1)
    }

    pub fn placeholders(&self) -> usize {
        self.segs.len()
    }
}

fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| -(c as f64 / n) * (c as f64 / n).log2()).sum()
}

/// A token that looks like a key: long, high entropy, letters and at least two digits, at least
/// two character classes; not a path or host name.
fn key_like(t: &str) -> bool {
    let t = t.trim_matches(|c| c == '.' || c == '-' || c == '/');
    if t.len() < 20 || entropy(t) < 4.0 {
        return false;
    }
    let digits = t.bytes().filter(u8::is_ascii_digit).count();
    let upper = t.bytes().any(|b| b.is_ascii_uppercase());
    let lower = t.bytes().any(|b| b.is_ascii_lowercase());
    if digits < 2 || !(upper || lower) || (upper as u8 + lower as u8 + 1) < 2 {
        return false;
    }
    let dots = t.matches('.').count();
    !(t.contains('/') && dots > 0) && dots < 2 && !t.contains("//")
}

/// Redact `text` (one chunk). `values` are secret values the deterministic analysis found.
pub fn redact(text: &str, values: &[String], numbers: &mut Numbers) -> Redacted {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut joined: Vec<&String> = Vec::new();
    for v in values.iter().filter(|v| v.chars().count() >= 5) {
        let before = ranges.len();
        ranges.extend(text.match_indices(v.as_str()).map(|(i, m)| (i, i + m.len())));
        if ranges.len() == before {
            joined.push(v);
        }
    }
    // A value the analysis joined from pieces (`'xoxb-' + '1234…' + …`) is not in the text as
    // written: every string literal that is a piece of it is redacted instead.
    if !joined.is_empty() {
        for c in LITERAL.captures_iter(text) {
            let Some(m) = c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)) else { continue };
            if joined.iter().any(|v| v.contains(m.as_str())) {
                ranges.push((m.start(), m.end()));
            }
        }
    }
    ranges.extend(PEM.find_iter(text).map(|m| (m.start(), m.end())));
    ranges.extend(JWT.find_iter(text).map(|m| (m.start(), m.end())));
    ranges.extend(USERINFO.captures_iter(text).filter_map(|c| c.get(1)).map(|m| (m.start(), m.end())));
    // key-like tokens inside string literals only (identifiers such as `urlBase64ToUint8Array` stay)
    for c in LITERAL.captures_iter(text) {
        let Some(m) = c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)) else { continue };
        ranges.extend(TOKEN.find_iter(m.as_str()).filter(|t| key_like(t.as_str())).map(|t| (m.start() + t.start(), m.start() + t.end())));
    }
    ranges.sort();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (a, b) in ranges {
        match merged.last_mut() {
            Some(last) if a < last.1 => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut segs = Vec::new();
    let mut at = 0;
    for (a, b) in merged {
        out.push_str(&text[at..a]);
        let ph = format!("«R:secret:{}»", numbers.of(&text[a..b]));
        segs.push(Seg { red: (out.len(), out.len() + ph.len()), orig: (a, b) });
        out.push_str(&ph);
        at = b;
    }
    out.push_str(&text[at..]);
    Redacted { text: out, segs }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_and_maps_back() {
        let mut n = Numbers::default();
        let src = concat!("const k = \"sk_l", "ive_Zq81Pm4Tn7Rw2Xy5Kd9Hb3\"; fetch(\"https://u:p4ss@h.example/x\"); const id = crypto.randomUUID();");
        let r = redact(src, &[concat!("sk_l", "ive_Zq81Pm4Tn7Rw2Xy5Kd9Hb3").to_string()], &mut n);
        assert!(!r.text.contains("Zq81"), "{}", r.text);
        assert!(!r.text.contains("p4ss"), "{}", r.text);
        assert!(r.text.contains("crypto.randomUUID()"));
        assert_eq!(r.placeholders(), 2);
        let red_at = r.text.find("fetch").unwrap();
        assert_eq!(&src[r.to_orig(red_at, false)..r.to_orig(red_at + 5, true)], "fetch");
        let p = r.text.find("«R:secret:1»").unwrap();
        assert_eq!(r.to_orig(p, false), src.find("sk_").unwrap());
    }

    #[test]
    fn redacts_pieces_of_joined_values() {
        let mut n = Numbers::default();
        // synthetic pieces, joined at run time so no whole token sits in this source file
        let pieces = ["xo", "xb-", "1000000001-", "2000000002-", "TestPieceA1", "TestPieceB2c3"];
        let src = format!("const t = '{}' + '{}' + '{}' + '{}' + '{}'; const u = 'hello world';",
            pieces[0..2].concat(), pieces[2], pieces[3], pieces[4], pieces[5]);
        let r = redact(&src, &[pieces.concat()], &mut n);
        for piece in ["1000000001", "2000000002", "TestPieceA1", "TestPieceB2c3"] {
            assert!(!r.text.contains(piece), "{}", r.text);
        }
        assert!(r.text.contains("'hello world'"));
    }

    #[test]
    fn leaves_urls_and_identifiers() {
        let mut n = Numbers::default();
        let src = "load('//cdn.example.com/lib/jquery-3.6.0.min.js'); handleUserAuthenticationRequest(); urlBase64ToUint8Array(k); x='main.a3f9c2.js';";
        let r = redact(src, &[], &mut n);
        assert_eq!(r.text, src);
        let jwt = "t='eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVlLWhlcmU'";
        assert!(!redact(jwt, &[], &mut n).text.contains("eyJ"));
    }
}
