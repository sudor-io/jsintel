//! Links held as data: JSON blocks and JSON attributes of an HTML page, JSON kept inside a
//! JavaScript string (`JSON.parse('{"href":"/pricing"}')`, the page data frameworks stream), and
//! the templates an AngularJS application loads.
//!
//! The text is read as quoted strings, not parsed as one document: streamed page data and text
//! cut into pieces are not valid JSON, their strings are. JSON inside a JSON string is read too.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use oxc_ast::ast::{Argument, CallExpression, Expression, ObjectProperty, StringLiteral, TemplateLiteral};
use oxc_ast_visit::{Visit, walk};
use regex::Regex;

use crate::calls::{decode_attr, static_asset};
use crate::filter::{host_of, is_absolute, is_script_ref, looks_like_endpoint};

/// JSON strings inside JSON strings are followed this deep.
const MAX_DEPTH: u8 = 3;
const MAX_URL: usize = 2048;

/// A link and the byte offset it is reported at.
pub type Found = (String, u32);

/// JSON-like text worth reading: a quoted key or two quoted list items, and a slash.
fn json_like(s: &str) -> bool {
    s.len() >= 12 && s.contains('/') && (s.contains("\":") || s.contains("\",") || s.contains("\" :"))
}

/// Every link among the string values of `text`. `at` maps an offset in `text` to the one to
/// report.
fn scan(text: &str, at: &dyn Fn(usize) -> u32, depth: u8, out: &mut Vec<Found>) {
    let b = text.as_bytes();
    let mut key = "";
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            // an escaped quote outside a string does not open one
            b'\\' => i += 2,
            b'"' => {
                let start = i + 1;
                let mut end = start;
                let mut escaped = false;
                let mut nested = false;
                while end < b.len() && b[end] != b'"' && b[end] != b'\n' {
                    if b[end] == b'\\' {
                        escaped = true;
                        nested |= b.get(end + 1) == Some(&b'"') || b.get(end + 1) == Some(&b'u');
                        end += 1;
                    }
                    end += 1;
                }
                if end >= b.len() {
                    return;
                }
                i = end + 1;
                // JSON strings hold no line break: this quote belonged to something else
                if b[end] == b'\n' {
                    continue;
                }
                let raw = &text[start..end];
                let next = b[i..].iter().find(|c| !c.is_ascii_whitespace());
                if next == Some(&b':') {
                    key = raw;
                    continue;
                }
                // a value stands between JSON punctuation; a quoted word in prose does not
                let before = b[..start - 1].iter().rfind(|c| !c.is_ascii_whitespace());
                if !matches!(before, Some(b':' | b',' | b'[')) || !matches!(next, None | Some(b',' | b']' | b'}')) {
                    continue;
                }
                let decoded;
                let value = if escaped {
                    decoded = json_unescape(raw);
                    decoded.as_str()
                } else {
                    raw
                };
                if let Some(url) = data_url(key, value) {
                    out.push((url, at(start)));
                } else if nested && depth < MAX_DEPTH && value.contains('"') && value.contains('/') {
                    let here = at(start);
                    scan(value, &|_| here, depth + 1, out);
                }
            }
            _ => i += 1,
        }
    }
}

/// The text of a JSON string. What is not a valid escape is kept as written.
fn json_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        let tail = &rest[i + 1..];
        let Some(c) = tail.chars().next() else {
            return out;
        };
        let mut used = c.len_utf8();
        match c {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'b' | 'f' => out.push(' '),
            'u' => match tail.get(1..5).and_then(|h| u32::from_str_radix(h, 16).ok()) {
                Some(n) => {
                    out.push(char::from_u32(n).unwrap_or('\u{FFFD}'));
                    used = 5;
                }
                None => out.push('u'),
            },
            c => out.push(c),
        }
        rest = &tail[used..];
    }
    out.push_str(rest);
    out
}

/// `/word/gi`: a regular expression written as text.
static REGEX_TEXT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^/[^/]+/[dgimsuy]{1,4}$").unwrap());

/// The link a string value is, fragment removed: an absolute http(s) address or a path from the
/// site's root. Static files, source files, vocabulary names (`https://schema.org/Offer`),
/// encoded data and unfilled templates are not links.
fn data_url(key: &str, value: &str) -> Option<String> {
    if value.len() < 3 || value.len() > MAX_URL || matches!(key, "@context" | "@type" | "$schema" | "xmlns") {
        return None;
    }
    let absolute = is_absolute(value) || value.starts_with("//");
    if !absolute && !value.starts_with('/') {
        return None;
    }
    let url = value.split('#').next().unwrap_or("");
    if url.contains(|c: char| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | '\\' | '^' | '|' | '`' | '\'' | '*'))
        || ["{{", "${", "<%", "[["].iter().any(|t| url.contains(t))
        || !looks_like_endpoint(url)
        || is_script_ref(url)
    {
        return None;
    }
    let lower = url.to_ascii_lowercase();
    let path = lower.split('?').next().unwrap_or("");
    let ext = path.rsplit('/').next().and_then(|l| l.rsplit_once('.')).map_or("", |(_, e)| e);
    let has_path = !absolute || path.split_once("//").is_some_and(|(_, r)| r.contains('/'));
    if has_path
        && (static_asset(path)
            || matches!(ext, "ts" | "tsx" | "jsx" | "cjs" | "vue" | "svelte" | "md" | "mdx" | "scss" | "less" | "yml" | "yaml" | "glb" | "gltf" | "usdz" | "hdr" | "wasm"))
    {
        return None;
    }
    if absolute {
        if lower.starts_with("ws") {
            return None;
        }
        let host = host_of(&lower)?;
        let vocabulary = |h: &str| ["schema.org", "json-schema.org", "purl.org", "w3.org", "example.com", "example.org"].iter().any(|v| h == *v || h.strip_suffix(v).is_some_and(|p| p.ends_with('.')));
        if vocabulary(&host) || host.starts_with("ns.") || host.starts_with("schemas.") {
            return None;
        }
    } else {
        let words = path.split('/').any(|g| g.chars().filter(char::is_ascii_alphabetic).count() >= 2);
        // Base64 has `/`, `+` and `=` in it: not a path.
        let encoded = path.contains('+') || path.ends_with('=') || path.split('/').any(|g| g.len() > 100) || path.starts_with("/9j/");
        if !words || encoded || path.contains("/jcr:") || REGEX_TEXT.is_match(url) {
            return None;
        }
    }
    Some(url.to_string())
}

/// Links in the data blocks (`<script type="application/json">`, `ld+json`, speculation rules)
/// and JSON attributes of an HTML document.
pub fn html_data(html: &str, masked: &str) -> Vec<Found> {
    static BLOCK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<!--.*?-->|<script\b([^>]*)>(.*?)</script\s*>").unwrap());
    static TYPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)(?:^|\s)type\s*=\s*["']?([^"'\s>]*)"#).unwrap());
    static JSON_ATTR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\s[A-Za-z][\w:.-]*\s*=\s*(?:"(\s*[{\[][^"]*)"|'(\s*[{\[][^']*)')"#).unwrap());
    let mut out = Vec::new();
    for c in BLOCK.captures_iter(html) {
        let (Some(attrs), Some(body)) = (c.get(1), c.get(2)) else { continue };
        let ty = TYPE.captures(attrs.as_str()).map(|t| t[1].to_ascii_lowercase()).unwrap_or_default();
        if ty.ends_with("json") || ty == "speculationrules" {
            scan(body.as_str(), &|o| (body.start() + o) as u32, 0, &mut out);
        }
    }
    for c in JSON_ATTR.captures_iter(masked) {
        let Some(m) = c.get(1).or_else(|| c.get(2)) else { continue };
        // the masked copy has the document's offsets; masking can only blank bytes
        let value = decode_attr(html.get(m.start()..m.end()).unwrap_or(""));
        if json_like(&value) {
            scan(&value, &|_| m.start() as u32, 0, &mut out);
        }
    }
    out
}

/// Links in JSON kept inside JavaScript strings, and the templates `templateUrl` names.
#[derive(Default)]
pub struct DataVisitor {
    pub links: Vec<Found>,
    templates: Vec<Found>,
    /// Templates the script carries itself (`$templateCache.put("a.html", "…")`): not loaded.
    bundled: BTreeSet<String>,
}

fn template_file(s: &str) -> bool {
    s.len() < 512 && (s.ends_with(".html") || s.ends_with(".htm")) && !s.contains(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '{' | '*'))
}

impl DataVisitor {
    fn text(&mut self, s: &str, at: u32) {
        if json_like(s) {
            scan(s, &|_| at, 0, &mut self.links);
        }
    }

    /// The templates the application requests, one per address.
    pub fn templates(&self) -> impl Iterator<Item = &Found> {
        self.templates.iter().filter(|(u, _)| !self.bundled.contains(u.trim_start_matches('/')))
    }
}

impl<'a> Visit<'a> for DataVisitor {
    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        self.text(it.value.as_str(), it.span.start);
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        for q in &it.quasis {
            if let Some(c) = &q.value.cooked {
                self.text(c.as_str(), q.span.start);
            }
        }
        walk::walk_template_literal(self, it);
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        if let Expression::StringLiteral(s) = &it.value {
            if it.key.static_name().is_some_and(|k| k == "templateUrl") && template_file(&s.value) {
                self.templates.push((s.value.to_string(), s.span.start));
            }
        }
        walk::walk_object_property(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        if let (Expression::StaticMemberExpression(m), Some(Argument::StringLiteral(s)), true) = (&it.callee, it.arguments.first(), it.arguments.len() > 1) {
            if matches!(m.property.name.as_str(), "put" | "module") && template_file(&s.value) {
                self.bundled.insert(s.value.trim_start_matches('/').to_string());
            }
        }
        walk::walk_call_expression(self, it);
    }
}
