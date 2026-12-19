//! What is reviewed and in which pieces (S7-DESIGN §4.1): first-party code only, split into
//! chunks of original bytes at statement ends.

use oxc_allocator::Allocator;
use oxc_ast::ast::Statement;
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

/// Bytes per token, for estimates (no tokenizer is bundled).
pub const BYTES_PER_TOKEN: f64 = 3.5;

pub fn tokens(bytes: usize) -> usize {
    (bytes as f64 / BYTES_PER_TOKEN).ceil() as usize
}

/// A vendor file by its name: never reviewed.
pub fn vendor_name(file: &str) -> Option<&'static str> {
    let f = file.replace('\\', "/").to_ascii_lowercase();
    let base = f.rsplit('/').next().unwrap_or(&f);
    if f.contains("node_modules/") || f.contains("/vendor/") || f.starts_with("vendor/") {
        return Some("vendor directory");
    }
    if base.starts_with("vendor") || base.contains("vendors~") || base.contains("vendors-") || base.starts_with("chunk-vendors") {
        return Some("vendor bundle");
    }
    if base.starts_with("polyfills") || base.starts_with("framework-") || base.starts_with("framework.") {
        return Some("framework or polyfill bundle");
    }
    if base.ends_with(".d.ts") {
        return Some("type declarations");
    }
    None
}

struct Ends(Vec<u32>);

impl<'a> Visit<'a> for Ends {
    fn visit_statement(&mut self, it: &Statement<'a>) {
        self.0.push(it.span().end);
        walk::walk_statement(self, it);
    }
}

/// Offsets where a chunk may end: after any statement (syntax tree), else after a newline, `;`
/// or `}` (text; strings are not tracked, which only makes a boundary less tidy).
pub fn cut_points(file: &str, text: &str) -> Vec<usize> {
    let mut cuts: Vec<usize> = Vec::new();
    let st = SourceType::from_path(file).unwrap_or_default().with_jsx(true);
    if !jsintel_analyze::input::looks_like_html(text) {
        let alloc = Allocator::default();
        let ret = Parser::new(&alloc, text, st).parse();
        if !ret.panicked {
            let mut v = Ends(Vec::new());
            v.visit_program(&ret.program);
            cuts.extend(v.0.into_iter().map(|e| e as usize));
        }
    }
    cuts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
    cuts.sort_unstable();
    cuts.dedup();
    cuts.retain(|&c| c <= text.len() && text.is_char_boundary(c));
    cuts
}

fn lexical_cut(text: &str, from: usize, to: usize) -> Option<usize> {
    let window = &text.as_bytes()[from..to];
    window.iter().rposition(|&b| b == b';' || b == b'}' || b == b',').map(|i| from + i + 1).filter(|&c| c > from)
}

/// Split `[start, end)` into ranges of at most `max` bytes, ending at cut points when possible.
pub fn split(text: &str, start: usize, end: usize, max: usize, cuts: &[usize]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut at = start;
    while at < end {
        if end - at <= max {
            out.push((at, end));
            break;
        }
        let limit = at + max;
        let lo = cuts.partition_point(|&c| c <= at);
        let hi = cuts.partition_point(|&c| c <= limit);
        // prefer a statement/line end in the second half of the window; otherwise any
        let mut cut = cuts[lo..hi].iter().rev().copied().find(|&c| c >= at + max / 2).or_else(|| cuts[lo..hi].last().copied());
        if cut.is_none() {
            cut = lexical_cut(text, at, limit);
        }
        let mut c = cut.unwrap_or(limit);
        while c < end && !text.is_char_boundary(c) {
            c += 1;
        }
        out.push((at, c));
        at = c;
    }
    out
}

/// `[0, len)` minus the given ranges (merged).
pub fn complement(len: usize, mut skip: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    skip.sort();
    let mut out = Vec::new();
    let mut at = 0;
    for (a, b) in skip {
        let (a, b) = (a.min(len), b.min(len));
        if a > at {
            out.push((at, a));
        }
        at = at.max(b);
    }
    if at < len {
        out.push((at, len));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_names() {
        assert!(vendor_name("dist/vendors~main.3f.js").is_some());
        assert!(vendor_name("site/node_modules/react/index.js").is_some());
        assert!(vendor_name("dist/chunk-vendors.js").is_some());
        assert!(vendor_name("src/auth.js").is_none());
        assert!(vendor_name("dist/app.vendorless.js").is_none());
    }

    #[test]
    fn splits_minified_code_at_statements() {
        let text = "function a(){var x=1;var y=2;return x+y}function b(){if(q){r()}else{s()}}var z=a()+b();".repeat(20);
        let cuts = cut_points("a.js", &text);
        let parts = split(&text, 0, text.len(), 200, &cuts);
        assert!(parts.len() > 5);
        assert_eq!(parts.first().unwrap().0, 0);
        assert_eq!(parts.last().unwrap().1, text.len());
        for w in parts.windows(2) {
            assert_eq!(w[0].1, w[1].0);
        }
        assert!(parts.iter().all(|(a, b)| b - a <= 200));
        assert!(parts.iter().all(|(_, b)| cuts.contains(b) || *b == text.len()));
    }

    #[test]
    fn complement_ranges() {
        assert_eq!(complement(100, vec![(10, 20), (15, 30), (90, 120)]), vec![(0, 10), (30, 90)]);
    }
}
