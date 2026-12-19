//! Model replies → checked observations (S7-DESIGN §4.5). Nothing the model says about where
//! code is, is trusted: the quote must be found in the text that was sent, and the location is
//! computed from that match.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::prompt::{CATEGORIES, RELEVANCE};

static THINK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<think>.*?</think>").unwrap());
static LINE_PREFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^[ \t]*\d+\t").unwrap());

/// The first JSON object in a reply (reasoning blocks and code fences around it are ignored).
pub fn extract_json(content: &str) -> Result<Value, String> {
    let text = THINK.replace_all(content, "");
    let bytes = text.as_bytes();
    let mut search = 0;
    while let Some(rel) = text[search..].find('{') {
        let start = search + rel;
        let (mut depth, mut in_str, mut esc) = (0i32, false, false);
        for (i, &b) in bytes.iter().enumerate().skip(start) {
            if in_str {
                match (esc, b) {
                    (true, _) => esc = false,
                    (false, b'\\') => esc = true,
                    (false, b'"') => in_str = false,
                    _ => {}
                }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        if let Ok(v) = serde_json::from_str::<Value>(&text[start..=i]) {
                            if v.is_object() {
                                return Ok(v);
                            }
                        }
                        break;
                    }
                }
                _ => {}
            }
        }
        search = start + 1;
    }
    Err("no JSON object in the reply".into())
}

/// An observation as the model wrote it, after the field checks.
#[derive(Debug, Clone)]
pub struct Raw {
    pub category: String,
    pub title: String,
    pub quote: String,
    pub line: Option<u32>,
    pub observed: String,
    pub inferred: String,
    pub relevance: String,
    pub confidence: String,
}

fn text_field(o: &serde_json::Map<String, Value>, k: &str, min: usize, max: usize) -> Result<String, String> {
    let s = o.get(k).and_then(Value::as_str).map(str::trim).ok_or_else(|| format!("'{k}' missing or not a string"))?;
    let n = s.chars().count();
    if n < min || n > max {
        return Err(format!("'{k}' has {n} characters (allowed {min}–{max})"));
    }
    Ok(s.to_string())
}

/// The reply's `observations`, each checked on its own: (valid ones, reasons for invalid ones).
pub fn observations(v: &Value) -> Result<(Vec<Raw>, Vec<String>), String> {
    let list = v.get("observations").and_then(Value::as_array).ok_or("reply has no 'observations' array")?;
    let (mut ok, mut bad) = (Vec::new(), Vec::new());
    for item in list {
        match check(item) {
            Ok(r) => ok.push(r),
            Err(e) => bad.push(e),
        }
    }
    Ok((ok, bad))
}

fn check(item: &Value) -> Result<Raw, String> {
    let o = item.as_object().ok_or("observation is not an object")?;
    let category = text_field(o, "category", 1, 64)?.to_ascii_lowercase();
    if !CATEGORIES.contains(&category.as_str()) {
        return Err(format!("unknown category '{category}'"));
    }
    let relevance = text_field(o, "review_relevance", 1, 32)?.to_ascii_lowercase();
    if !RELEVANCE.contains(&relevance.as_str()) {
        return Err(format!("unknown review_relevance '{relevance}'"));
    }
    let confidence = o.get("confidence").and_then(Value::as_str).map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
    let confidence = if ["low", "medium", "high"].contains(&confidence.as_str()) { confidence } else { "unstated".into() };
    Ok(Raw {
        category,
        title: text_field(o, "title", 3, 120)?,
        quote: text_field(o, "quote", 8, 600)?,
        line: o.get("line").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()),
        observed: text_field(o, "observed", 1, 600)?,
        inferred: o.get("inferred").and_then(Value::as_str).map(|s| s.trim().chars().take(600).collect()).unwrap_or_default(),
        relevance,
        confidence,
    })
}

/// Whitespace-normalised text with each normalised byte's position in the original.
fn normalise(s: &str) -> (String, Vec<usize>) {
    let mut out = String::with_capacity(s.len());
    let mut map = Vec::with_capacity(s.len());
    let mut space = false;
    for (i, c) in s.char_indices() {
        if c.is_whitespace() {
            if !space && !out.is_empty() {
                out.push(' ');
                map.push(i);
            }
            space = true;
            continue;
        }
        space = false;
        let at = out.len();
        out.push(c);
        map.extend(std::iter::repeat_n(i, out.len() - at));
    }
    if out.ends_with(' ') {
        out.pop();
        map.pop();
    }
    (out, map)
}

/// Where `quote` occurs in `text` (the redacted chunk), as `[start, end)` byte offsets, choosing
/// the occurrence nearest the cited line; `None` if it does not occur. The bool says whether the
/// quote occurs more than once. Line-number prefixes copied from the prompt are ignored.
pub fn ground(quote: &str, text: &str, cited_line: Option<u32>, line_of: &dyn Fn(usize) -> u32) -> Option<(usize, usize, bool)> {
    let q = LINE_PREFIX.replace_all(quote, "");
    let (nq, _) = normalise(&q);
    if nq.chars().filter(|c| !c.is_whitespace()).count() < 8 {
        return None;
    }
    let (nt, map) = normalise(text);
    let hits: Vec<(usize, usize)> = nt
        .match_indices(nq.as_str())
        .map(|(i, m)| {
            let last = i + m.len() - 1;
            let end_char = text[map[last]..].chars().next().map_or(1, char::len_utf8);
            (map[i], map[last] + end_char)
        })
        .collect();
    let many = hits.len() > 1;
    let best = match cited_line {
        Some(l) => hits.into_iter().min_by_key(|(a, _)| (line_of(*a) as i64 - l as i64).abs()),
        None => hits.into_iter().next(),
    }?;
    Some((best.0, best.1, many))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_json_from_noisy_replies() {
        let v = extract_json("<think>{not this}</think>Sure!\n```json\n{\"observations\": [{\"a\": \"}\"}]}\n```").unwrap();
        assert!(v["observations"].is_array());
        assert!(extract_json("no json here").is_err());
        assert!(extract_json("{broken").is_err());
    }

    #[test]
    fn grounds_quotes_and_rejects_invented_code() {
        let text = "if (user.role === 'admin') {\n    showAdmin();\n}\nif (user.role === 'admin') { log(); }\n";
        let line_of = |o: usize| text[..o].matches('\n').count() as u32 + 1;
        let (a, b, many) = ground("if (user.role ===   'admin')", text, Some(4), &line_of).unwrap();
        assert!(many);
        assert_eq!(line_of(a), 4);
        assert_eq!(&text[a..b], "if (user.role === 'admin')");
        let (a, b, _) = ground("12\tif (user.role === 'admin') {\n13\t    showAdmin();", text, Some(1), &line_of).unwrap();
        assert_eq!(&text[a..b], "if (user.role === 'admin') {\n    showAdmin();");
        assert!(ground("if (user.isAdmin()) {", text, None, &line_of).is_none());
        assert!(ground("admin", text, None, &line_of).is_none());
    }

    #[test]
    fn field_checks() {
        let v: Value = serde_json::json!({"observations": [
            {"category": "authorization", "title": "Client role check", "quote": "user.role === 'admin'", "observed": "x", "inferred": "y", "review_relevance": "review", "confidence": "medium"},
            {"category": "vulnerability", "title": "Bad", "quote": "user.role === 'admin'", "observed": "x", "review_relevance": "review"},
            {"category": "authorization", "title": "Bad", "quote": "user.role === 'admin'", "observed": "x", "review_relevance": "critical"}
        ]});
        let (ok, bad) = observations(&v).unwrap();
        assert_eq!((ok.len(), bad.len()), (1, 2));
    }
}
