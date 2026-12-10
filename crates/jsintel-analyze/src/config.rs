//! Configuration files that travel with web applications: `.env` files, YAML (CI workflows,
//! compose files, app config), JSON (`config.json`, `appsettings.json`), TOML and
//! `.properties`/`.ini`. They are read as configuration, not parsed as JavaScript, and their
//! named values feed the secret rules: `API_KEY=…` without quotes, `clientSecret: …` under its
//! YAML or JSON key, commented-out assignments (`# STRIPE_SECRET=…`).
//!
//! The readers are deliberately small and forgiving: they only need names, string values and
//! offsets, never a faithful data model.

use crate::secrets::Candidate;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `KEY=value` lines: `.env`, `.env.*`, `*.env`, `.properties`, `.ini`, `.cfg`.
    Dotenv,
    Yaml,
    Json,
    Toml,
}

impl Kind {
    pub fn language(self) -> &'static str {
        match self {
            Kind::Dotenv => "dotenv",
            Kind::Yaml => "yaml",
            Kind::Json => "json",
            Kind::Toml => "toml",
        }
    }
}

/// The configuration format of a file, from its name.
pub fn kind(file: &str) -> Option<Kind> {
    let name = file.rsplit(['/', '\\', '!']).next().unwrap_or(file);
    let name = name.split(['?', '#']).next().unwrap_or(name).to_ascii_lowercase();
    if name == ".env" || name.starts_with(".env.") || name.ends_with(".env") {
        return Some(Kind::Dotenv);
    }
    match name.rsplit_once('.').map_or("", |(_, e)| e) {
        "properties" | "ini" | "cfg" => Some(Kind::Dotenv),
        "yml" | "yaml" => Some(Kind::Yaml),
        "json" | "jsonc" | "json5" | "webmanifest" => Some(Kind::Json),
        "toml" => Some(Kind::Toml),
        _ => None,
    }
}

/// Named string values of a configuration file. `None` when the text is not in that format
/// (a `.json` URL that serves JavaScript): the caller then analyses it as JavaScript.
pub fn candidates(kind: Kind, src: &str) -> Option<Vec<Candidate>> {
    let mut out = Vec::new();
    match kind {
        Kind::Dotenv | Kind::Toml => lines(src, &mut out, kind == Kind::Toml),
        Kind::Yaml => yaml(src, &mut out),
        Kind::Json => {
            let mut j = Json { s: src.as_bytes(), src, i: 0, out: &mut out, depth: 0 };
            j.ws();
            if !matches!(j.s.get(j.i), Some(b'{' | b'[')) || j.value("", "").is_none() {
                return None;
            }
        }
    }
    out.retain(|c| !c.value.is_empty() && c.value.len() <= 8192 && c.name.len() <= 128);
    Some(out)
}

fn push(out: &mut Vec<Candidate>, scope: &str, name: &str, value: String, at: usize) {
    let name = if scope.is_empty() { name.to_string() } else { format!("{scope}.{name}") };
    out.push(Candidate { name, value, at: at as u32 });
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'$'))
}

/// A value after `=`/`:` starting at byte `at` of `src`: quoted (may span lines for `"`, with
/// `\n` escapes), or bare up to an inline ` #` comment. Returns the value and its offset.
fn scalar(src: &str, at: usize, line_end: usize) -> (String, usize) {
    let rest = &src[at..];
    let lead = rest.len() - rest.trim_start_matches([' ', '\t']).len();
    let start = at + lead;
    let first = src.as_bytes().get(start).copied();
    match first {
        Some(q @ (b'"' | b'\'' | b'`')) => {
            let body = &src[start + 1..];
            // a TOML/Python-style triple quote
            let triple = body.starts_with(&[q as char, q as char][..]);
            let (body, skip) = if triple { (&body[2..], 3) } else { (body, 1) };
            let close = if triple {
                body.find(&[q as char, q as char, q as char][..])
            } else if q == b'"' {
                // `"` may span lines; stop at an unescaped quote
                let b = body.as_bytes();
                let mut i = 0;
                loop {
                    match b.get(i) {
                        None => break None,
                        Some(b'\\') => i += 2,
                        Some(&c) if c == q => break Some(i),
                        Some(_) => i += 1,
                    }
                }
            } else {
                body[..body.find('\n').unwrap_or(body.len())].find(q as char)
            };
            let raw = &body[..close.unwrap_or_else(|| body.find('\n').unwrap_or(body.len()))];
            let v = if q == b'"' { raw.replace("\\n", "\n").replace("\\\"", "\"").replace("\\\\", "\\") } else { raw.to_string() };
            (v, start + skip)
        }
        _ => {
            let line = &src[start..line_end.max(start)];
            let cut = line.find(" #").or_else(|| line.find("\t#")).unwrap_or(line.len());
            (line[..cut].trim_end().to_string(), start)
        }
    }
}

/// `KEY=value` / `KEY: value` lines (dotenv, properties, ini, TOML), with `[section]` headers
/// as scopes and commented-out assignments read like live ones.
fn lines(src: &str, out: &mut Vec<Candidate>, toml: bool) {
    let mut section = String::new();
    let mut pos = 0;
    while pos < src.len() {
        let end = src[pos..].find('\n').map_or(src.len(), |i| pos + i);
        let line = &src[pos..end];
        let trimmed = line.trim_start();
        let mut off = pos + (line.len() - trimmed.len());
        let mut body = trimmed;
        for c in ["#", ";", "//"] {
            if let Some(b) = body.strip_prefix(c) {
                let b2 = b.trim_start_matches(['#', ' ', '\t']);
                off += body.len() - b2.len();
                body = b2;
                break;
            }
        }
        if let Some(h) = body.strip_prefix('[').and_then(|b| b.split(']').next()) {
            if is_name(h.trim_matches(['[', ' '])) {
                section = h.trim_matches(['[', ' ']).to_string();
            }
        } else {
            if let Some(b) = body.strip_prefix("export ") {
                off += body.len() - b.len();
                body = b;
            }
            if let Some(i) = body.find(['=', ':']) {
                let name = body[..i].trim().trim_matches(['"', '\'']);
                if is_name(name) {
                    let (v, at) = scalar(src, off + i + 1, end);
                    let scope = if toml { section.as_str() } else { "" };
                    push(out, scope, name, v, at);
                }
            }
        }
        pos = end + 1;
    }
}

/// YAML, the subset configuration files use: nested `key: value` maps by indentation, `- item`
/// lists, quoted and plain scalars, `|`/`>` block scalars (key blocks), `KEY=value` list items
/// (compose `environment:`), and commented-out assignments.
fn yaml(src: &str, out: &mut Vec<Candidate>) {
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut pos = 0;
    let mut block: Option<(usize, String, String, usize, bool)> = None; // (indent, scope, name, at, folded)
    let mut acc = String::new();
    while pos < src.len() {
        let end = src[pos..].find('\n').map_or(src.len(), |i| pos + i);
        let line = src[pos..end].trim_end_matches('\r');
        let trimmed = line.trim_start_matches([' ', '\t']);
        let indent = line.len() - trimmed.len();
        if let Some((bi, scope, name, at, folded)) = block.take() {
            if trimmed.is_empty() || indent > bi {
                if !acc.is_empty() {
                    acc.push(if folded { ' ' } else { '\n' });
                }
                acc.push_str(trimmed);
                block = Some((bi, scope, name, at, folded));
                pos = end + 1;
                continue;
            }
            push(out, &scope, &name, std::mem::take(&mut acc).trim_end().to_string(), at);
        }
        if trimmed.is_empty() || trimmed.starts_with("---") {
            pos = end + 1;
            continue;
        }
        if let Some(c) = trimmed.strip_prefix('#') {
            // `# API_KEY=…`: a commented-out assignment
            let c2 = c.trim_start_matches(['#', ' ', '\t']);
            let off = pos + indent + (trimmed.len() - c2.len());
            if let Some(i) = c2.find('=') {
                let name = c2[..i].trim();
                if is_name(name) {
                    let (v, at) = scalar(src, off + i + 1, end);
                    push(out, "", name, v, at);
                }
            }
            pos = end + 1;
            continue;
        }
        // list markers: `- key: value` opens a map one level deeper
        let mut item = trimmed;
        let mut ind = indent;
        let mut listed = false;
        while let Some(rest) = item.strip_prefix("- ").or_else(|| (item == "-").then_some("")) {
            ind += item.len() - rest.len();
            item = rest.trim_start_matches(' ');
            listed = true;
        }
        while stack.last().is_some_and(|(i, _)| *i >= ind.max(indent + usize::from(listed))) {
            stack.pop();
        }
        let item_off = pos + (line.len() - item.len());
        let parent = stack.last().map(|(_, k)| k.clone()).unwrap_or_default();
        let key_end = yaml_key_end(item);
        match key_end {
            Some(k) => {
                let key = item[..k].trim().trim_matches(['"', '\'']).to_string();
                let rest = item[k + 1..].trim_start_matches([' ', '\t']);
                if rest.is_empty() || rest.starts_with('#') {
                    stack.push((ind, key));
                } else if rest.starts_with('|') || rest.starts_with('>') {
                    block = Some((ind, parent, key, (end + 1).min(src.len()), rest.starts_with('>')));
                } else if !rest.starts_with('&') && !rest.starts_with('*') {
                    let (v, at) = scalar(src, item_off + k + 1, end);
                    push(out, &parent, &key, v, at);
                }
            }
            None if listed => {
                // `- API_KEY=…` (compose environment lists), or a plain item named by its list
                let (v, at) = scalar(src, item_off, end);
                match v.split_once('=') {
                    Some((n, val)) if is_name(n) => push(out, "", n, val.to_string(), at + n.len() + 1),
                    _ => push(out, "", &parent, v, at),
                }
            }
            None => {}
        }
        pos = end + 1;
    }
    if let Some((_, scope, name, at, _)) = block {
        push(out, &scope, &name, acc.trim_end().to_string(), at);
    }
}

/// End of a `key:` (a colon followed by a blank or the line end), outside quotes.
fn yaml_key_end(item: &str) -> Option<usize> {
    let b = item.as_bytes();
    let mut i = 0;
    if let Some(&q @ (b'"' | b'\'')) = b.first() {
        i = 1 + item[1..].find(q as char)? + 1;
    }
    while i < b.len() {
        match b[i] {
            b':' if b.get(i + 1).is_none_or(|c| *c == b' ' || *c == b'\t') => {
                let key = item[..i].trim().trim_matches(['"', '\'']);
                return (!key.is_empty() && key.len() <= 128 && !key.contains(['{', '[', '#'])).then_some(i);
            }
            b' ' if item[..i].contains(": ") => return None,
            _ => i += 1,
        }
    }
    None
}

/// JSON (with comments and trailing commas): string values named `parent.key`, array elements
/// named after their array.
struct Json<'a, 'o> {
    s: &'a [u8],
    src: &'a str,
    i: usize,
    out: &'o mut Vec<Candidate>,
    depth: u32,
}

impl Json<'_, '_> {
    fn ws(&mut self) {
        loop {
            while self.s.get(self.i).is_some_and(|b| b.is_ascii_whitespace()) {
                self.i += 1;
            }
            if self.s[self.i.min(self.s.len())..].starts_with(b"//") {
                self.i = self.src[self.i..].find('\n').map_or(self.s.len(), |n| self.i + n);
            } else if self.s[self.i.min(self.s.len())..].starts_with(b"/*") {
                self.i = self.src[self.i + 2..].find("*/").map_or(self.s.len(), |n| self.i + 2 + n + 2);
            } else {
                return;
            }
        }
    }

    fn string(&mut self) -> Option<(String, usize)> {
        if self.s.get(self.i) != Some(&b'"') {
            return None;
        }
        let at = self.i + 1;
        let mut out = String::new();
        let mut i = at;
        loop {
            match *self.s.get(i)? {
                b'"' => break,
                b'\\' => {
                    let e = *self.s.get(i + 1)?;
                    match e {
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'b' | b'f' => {}
                        b'u' => {
                            let hex = self.src.get(i + 2..i + 6)?;
                            out.push(char::from_u32(u32::from_str_radix(hex, 16).ok()?).unwrap_or('\u{FFFD}'));
                            i += 4;
                        }
                        _ => {
                            // `\"`, `\\`, `\/`, or (malformed) any character, multi-byte included
                            let ch = self.src.get(i + 1..)?.chars().next()?;
                            out.push(ch);
                            i += ch.len_utf8() - 1;
                        }
                    }
                    i += 2;
                }
                _ => {
                    let ch = self.src[i..].chars().next()?;
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
        }
        self.i = i + 1;
        Some((out, at))
    }

    fn value(&mut self, name: &str, parent: &str) -> Option<()> {
        self.depth += 1;
        if self.depth > 512 {
            return None;
        }
        self.ws();
        match *self.s.get(self.i)? {
            b'{' => {
                self.i += 1;
                loop {
                    self.ws();
                    if self.s.get(self.i) == Some(&b'}') {
                        self.i += 1;
                        break;
                    }
                    let (key, _) = self.string()?;
                    self.ws();
                    if self.s.get(self.i) != Some(&b':') {
                        return None;
                    }
                    self.i += 1;
                    self.value(&key, name)?;
                    self.ws();
                    match self.s.get(self.i)? {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.i += 1;
                loop {
                    self.ws();
                    if self.s.get(self.i) == Some(&b']') {
                        self.i += 1;
                        break;
                    }
                    self.value(name, parent)?;
                    self.ws();
                    match self.s.get(self.i)? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => {
                let (v, at) = self.string()?;
                push(self.out, parent, name, v, at);
            }
            _ => {
                let start = self.i;
                while self.s.get(self.i).is_some_and(|b| !matches!(b, b',' | b'}' | b']') && !b.is_ascii_whitespace()) {
                    self.i += 1;
                }
                if self.i == start {
                    return None;
                }
            }
        }
        self.depth -= 1;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(kind: Kind, src: &str) -> Vec<(String, String)> {
        candidates(kind, src).unwrap().into_iter().map(|c| (c.name, c.value)).collect()
    }

    #[test]
    fn formats_by_name() {
        assert_eq!(kind("app/.env"), Some(Kind::Dotenv));
        assert_eq!(kind(".env.production"), Some(Kind::Dotenv));
        assert_eq!(kind("deploy/ci.yml"), Some(Kind::Yaml));
        assert_eq!(kind("https://x.test/config.json?v=2"), Some(Kind::Json));
        assert_eq!(kind("main.js"), None);
        assert_eq!(kind("data.jsonl"), None);
    }

    #[test]
    fn dotenv_lines() {
        let src = "# comment\nexport A_KEY=abc123def456 # note\nB=\"x\\ny\"\n# C_TOKEN=zz9\n[db]\nD = 'q w'\n";
        assert_eq!(
            named(Kind::Dotenv, src),
            [("A_KEY", "abc123def456"), ("B", "x\ny"), ("C_TOKEN", "zz9"), ("D", "q w")].map(|(a, b)| (a.to_string(), b.to_string()))
        );
        assert_eq!(named(Kind::Toml, "[db]\npassword = \"p4ss\"\n"), [("db.password".to_string(), "p4ss".to_string())]);
    }

    #[test]
    fn yaml_maps_lists_blocks() {
        let src = "services:\n  api:\n    environment:\n      - API_KEY=k123\n      SECRET: \"s 1\" # c\n    key: |\n      line1\n      line2\nlist:\n  - one\n";
        let got = named(Kind::Yaml, src);
        assert!(got.contains(&("API_KEY".into(), "k123".into())), "{got:?}");
        assert!(got.contains(&("environment.SECRET".into(), "s 1".into())), "{got:?}");
        assert!(got.contains(&("api.key".into(), "line1\nline2".into())), "{got:?}");
        assert!(got.contains(&("list".into(), "one".into())), "{got:?}");
    }

    #[test]
    fn json_paths_and_offsets() {
        let src = "{\"auth\": {\"clientSecret\": \"a\\u0041b\", \"n\": 1, \"list\": [\"x\", {\"t\": \"y\"}]}, // c\n}";
        let got = candidates(Kind::Json, src).unwrap();
        let pairs: Vec<_> = got.iter().map(|c| (c.name.as_str(), c.value.as_str())).collect();
        assert_eq!(pairs, [("auth.clientSecret", "aAb"), ("auth.list", "x"), ("list.t", "y")]);
        assert_eq!(&src[got[0].at as usize..got[0].at as usize + 1], "a");
        assert!(candidates(Kind::Json, "callback({\"a\": 1})").is_none());
    }
}

#[cfg(test)]
mod robustness {
    use super::*;

    #[test]
    fn malformed_inputs_do_not_panic() {
        for src in ["{\"a\": \"\\é\"}", "{\"a\": \"x", "{\"k\":", "key: |", "a:\n  b: |\n", "\"q", "[\"\\u12\"]", "export =\n"] {
            for k in [Kind::Json, Kind::Yaml, Kind::Dotenv, Kind::Toml] {
                let _ = candidates(k, src);
            }
        }
    }
}
