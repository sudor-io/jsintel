//! Static analysis of JavaScript for attack-surface discovery.
//!
//! Pure: source text in, [`Report`] out. No network, no filesystem.

mod bindings;
mod bigram;
mod calls;
mod config;
mod datalinks;
pub mod deobf;
mod randomness;
mod dom;
pub mod extract;
pub mod fnfp;
pub mod fusion;
pub mod input;
pub mod libdb;
pub mod vdb;
mod filter;
mod graphql;
mod libs;
mod modules;
mod secret_values;
mod secrets;
pub use secrets::rule_table as secret_rule_table;
mod structure;
mod tpl;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use jsintel_core::{AnalysisStatus, Diagnostic, Endpoint, InputInfo, LinkSource, Location, PageLink, Report, ScriptRef, ScriptSource};
use oxc_allocator::Allocator;
use oxc_ast_visit::Visit;
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::SourceType;
use regex::Regex;
use sha2::{Digest, Sha256};

pub use filter::looks_like_endpoint;
pub use input::{Decoded, EncodingChoice, LanguageChoice, Nesting, bracket_depth, decode, nesting, parse_size};
pub use libs::{eol_note, npm_name};
pub use modules::ModuleTable;

/// A report plus what other files of the same build need for linking.
pub struct Analysis {
    pub report: Report,
    /// Exports of the webpack modules defined in this file.
    pub exports: ModuleTable,
    /// Modules this file requires but doesn't define. Analysing the file again with
    /// their exports (see [`analyze_linked`]) can resolve more calls.
    pub needs: Vec<String>,
    /// This file's own function summaries, the starting point of a [`relink`].
    pub prior: Prior,
}

/// Function summaries from a first pass (opaque).
#[derive(Default)]
pub struct Prior(calls::Summaries);

/// Per-stage wall time of one analysis, printed to stderr when `JSINTEL_PROFILE` is set.
struct Profile {
    on: bool,
    file: String,
    last: std::time::Instant,
    stages: Vec<(&'static str, u128)>,
    rss: Vec<(&'static str, u64)>,
}

impl Profile {
    fn new(file: &str) -> Self {
        Profile {
            on: std::env::var_os("JSINTEL_PROFILE").is_some(),
            file: file.to_string(),
            last: std::time::Instant::now(),
            stages: Vec::new(),
            rss: Vec::new(),
        }
    }
    fn mark(&mut self, stage: &'static str) {
        if self.on {
            let now = std::time::Instant::now();
            self.stages.push((stage, (now - self.last).as_micros()));
            self.last = now;
            // Resident memory now (Linux), to see which stage holds memory.
            if let Some(rss) = std::fs::read_to_string("/proc/self/statm")
                .ok()
                .and_then(|s| s.split_whitespace().nth(1).and_then(|p| p.parse::<u64>().ok()))
            {
                self.rss.push((stage, rss * 4 / 1024));
            }
        }
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        if self.on {
            let parts: Vec<String> = self.stages.iter().map(|(s, us)| format!("{s}={}ms", us / 1000)).collect();
            eprintln!("jsintel-profile {} {}", self.file, parts.join(" "));
            let mem: Vec<String> = self.rss.iter().map(|(s, mb)| format!("{s}={mb}MB")).collect();
            eprintln!("jsintel-profile-rss {} {}", self.file, mem.join(" "));
        }
    }
}

/// Stack size callers should give threads that run [`analyze`].
///
/// Parsing and AST walking recurse per nesting level; deeply nested hostile input
/// overflows the default 2 MB stack, and a stack overflow aborts the whole process.
pub const RECOMMENDED_STACK: usize = 512 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Options {
    /// Print secret values in full instead of a redacted preview.
    pub show_secrets: bool,
    /// Skip inputs larger than this many bytes (checked on the raw and the decoded size).
    pub max_bytes: usize,
    /// Skip inputs whose bracket nesting is deeper than this (hostile-input guard; real
    /// bundles stay far below 1 000). At most [`MAX_SAFE_NESTING`].
    pub max_nesting: usize,
    /// Offline release database (`--lib-db`): library versions from each release's strings.
    pub lib_db: Option<std::sync::Arc<libdb::LibDb>>,
    /// Release-level version database (`--lib-db` with a `JSVDB` file): function and string
    /// features of every selected release.
    pub version_db: Option<std::sync::Arc<vdb::VersionDb>>,
    /// Input encoding (`--encoding`).
    pub encoding: EncodingChoice,
    /// Parse mode (`--language`).
    pub language: LanguageChoice,
    /// Library version decision policy (`--lib-version-policy`).
    pub lib_policy: fusion::Policy,
}

/// Default per-input size limit: 20 MiB (20 971 520 bytes).
pub const DEFAULT_MAX_BYTES: usize = 20 * 1024 * 1024;
/// Default nesting limit.
pub const DEFAULT_MAX_NESTING: usize = 10_000;
/// Highest nesting limit the CLI accepts. Every construct probed (`examples/nesting_probe.rs`:
/// arrays, objects, parentheses, calls, blocks, functions, template expressions, arrows,
/// unary, ternary, `new`, `await`; one subprocess each, threads with [`RECOMMENDED_STACK`])
/// was analysed without exhausting the stack at 200 000 levels; this is half of that. Stack
/// overflow aborts the process and cannot be caught, so deeper limits are refused.
pub const MAX_SAFE_NESTING: usize = 100_000;
/// Bound on the pre-parse stack-cost estimate ([`input::Nesting::cost`]): bracket nesting up to
/// `MAX_SAFE_NESTING` plus half as much again in unbracketed chains. Measured on the analysis
/// stack (`RECOMMENDED_STACK`): brackets are safe at 200 000 levels, the costliest chain links
/// (`new`, `=>`) at 600 000; the worst mix allowed here uses under 400 of the 512 MB.
pub const MAX_SAFE_COST: usize = MAX_SAFE_NESTING + MAX_SAFE_NESTING / 2;

impl Default for Options {
    fn default() -> Self {
        Options {
            show_secrets: false,
            max_bytes: DEFAULT_MAX_BYTES,
            max_nesting: DEFAULT_MAX_NESTING,
            lib_db: None,
            version_db: None,
            encoding: EncodingChoice::Auto,
            language: LanguageChoice::Auto,
            lib_policy: fusion::Policy::Conservative,
        }
    }
}

/// What reading the input established before analysis (encoding, losses, original size).
#[derive(Debug, Clone)]
pub struct InputMeta {
    pub encoding: &'static str,
    pub lossy: bool,
    pub diagnostics: Vec<Diagnostic>,
    /// SHA-256 and length of the original bytes, when they differ from the decoded text's.
    pub raw: Option<(String, usize)>,
}

impl Default for InputMeta {
    fn default() -> Self {
        InputMeta { encoding: "utf-8", lossy: false, diagnostics: vec![], raw: None }
    }
}

impl InputMeta {
    /// What decoding `raw` into `d` established.
    pub fn from_bytes(d: &Decoded, raw: &[u8]) -> Self {
        Self::from_decoded(d, raw)
    }

    fn from_decoded(d: &Decoded, raw: &[u8]) -> Self {
        let raw = (d.text.as_bytes() != raw).then(|| (hex(&Sha256::digest(raw)), raw.len()));
        InputMeta { encoding: d.encoding, lossy: d.lossy, diagnostics: d.diagnostics.clone(), raw }
    }
}

/// Decode raw input bytes (`--encoding`) and analyse them. The returned text is what was
/// analysed; keep it for [`relink`].
pub fn analyze_bytes(file: &str, bytes: &[u8], opts: &Options, table: &ModuleTable) -> (Analysis, String) {
    let d = input::decode(bytes, opts.encoding);
    let meta = InputMeta::from_decoded(&d, bytes);
    let a = run(file, &d.text, opts, table, true, calls::Summaries::new(), meta);
    (a, d.text)
}

/// A report for an input that was not read because it is over the size limit.
pub fn oversized(file: &str, size: u64, sha256: String, opts: &Options) -> Report {
    let mut info = input_info(opts, InputMeta::default());
    info.encoding = String::new();
    info.status = AnalysisStatus::Skipped;
    let why = size_message(size, false, opts.max_bytes);
    info.diagnostics.push(input::diag("size-limit", why.clone()));
    Report { file: file.to_string(), sha256, bytes: size as usize, skipped: Some(why), input: Some(info), ..Default::default() }
}

fn size_message(size: u64, decoded: bool, max: usize) -> String {
    format!(
        "larger than {max} bytes ({size} bytes{}); not analysed. Raise the limit with --max-file-size (more memory and time per file)",
        if decoded { " after decoding" } else { "" }
    )
}

fn input_info(opts: &Options, meta: InputMeta) -> InputInfo {
    InputInfo {
        status: if meta.lossy { AnalysisStatus::Partial } else { AnalysisStatus::Complete },
        encoding: meta.encoding.to_string(),
        language: String::new(),
        max_bytes: opts.max_bytes as u64,
        max_nesting: opts.max_nesting as u64,
        nesting: None,
        expression_depth: None,
        diagnostics: meta.diagnostics,
    }
}

/// Byte offset → line/column.
pub struct LineIndex {
    starts: Vec<u32>,
}

impl LineIndex {
    pub fn new(src: &str) -> Self {
        let mut starts = vec![0];
        starts.extend(src.match_indices('\n').map(|(i, _)| i as u32 + 1));
        LineIndex { starts }
    }

    pub fn locate(&self, offset: u32) -> Location {
        let line = self.starts.partition_point(|&s| s <= offset).saturating_sub(1);
        Location { line: line as u32 + 1, column: offset - self.starts[line] }
    }

    /// Location → byte offset (the inverse of [`LineIndex::locate`]).
    pub fn offset(&self, l: Location) -> u32 {
        self.starts.get(l.line.saturating_sub(1) as usize).copied().unwrap_or(0) + l.column
    }
}

/// A comment that documents usage: `@example`, "e.g.", "for example", "Example:", "usage:", or a
/// JSDoc block (`/** … @param … */`), which documents an API.
static DOC_MARKER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)@example|(?-u:\b)e\.g\.|(?-u:\b)for example(?-u:\b)|(?-u:\b)examples?[ \t]*:|(?-u:\b)usage[ \t]*:|(?-u:\b)sample (?:config|usage|code)(?-u:\b)|^/\*\*(?s:.)*@(?:param|returns?|see|type|typedef|api|method|name|description)(?-u:\b)").unwrap()
});

static SOURCEMAP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[#@]\s*sourceMappingURL\s*=\s*(\S+)").unwrap());

pub fn analyze(file: &str, src: &str, opts: &Options) -> Report {
    analyze_linked(file, src, opts, &ModuleTable::default()).report
}

/// Analyse with the exports of webpack modules from other files of the same build.
pub fn analyze_linked(file: &str, src: &str, opts: &Options, table: &ModuleTable) -> Analysis {
    run(file, src, opts, table, true, calls::Summaries::new(), InputMeta::default())
}

/// [`analyze_linked`] for text that was decoded by the caller (e.g. a fetched response).
pub fn analyze_decoded(file: &str, src: &str, meta: InputMeta, opts: &Options, table: &ModuleTable) -> Analysis {
    run(file, src, opts, table, true, calls::Summaries::new(), meta)
}

/// Second pass of a linked build: only the stages that use other files' exports (endpoints,
/// scripts, routes, hosts) are recomputed; secrets, libraries, GraphQL, DOM flows and source
/// maps come from the first pass, `prev`.
pub fn relink(prev: Report, prior: Prior, src: &str, opts: &Options, table: &ModuleTable) -> Report {
    // The first pass's summaries are a fixed point without the table: starting from them,
    // the rounds only have to add what the other files' exports resolve.
    let mut r = run(&prev.file, src, opts, table, false, prior.0, InputMeta::default()).report;
    if r.skipped.is_some() {
        return prev;
    }
    // Same input as the first pass: keep how it was read.
    r.sha256 = prev.sha256;
    r.bytes = prev.bytes;
    r.input = prev.input;
    r.secrets = prev.secrets;
    r.libraries = prev.libraries;
    r.graphql = prev.graphql;
    r.dom_flows = prev.dom_flows;
    r.sourcemaps = prev.sourcemaps;
    r
}

/// [`run_text`], on the decoded text when the file hides its strings in a javascript-obfuscator
/// string array (see `deobf`); locations are mapped back to the original text.
#[allow(clippy::too_many_arguments)]
fn run(
    file: &str,
    src: &str,
    opts: &Options,
    table: &ModuleTable,
    full: bool,
    init: calls::Summaries,
    meta: InputMeta,
) -> Analysis {
    if src.len() <= opts.max_bytes && config::kind(file).is_none() {
        let plan = input_plan(file, src, opts.language);
        if matches!(plan.mask, Mask::None) {
            // Each step may reveal the next (an eval inside packed code): at most three.
            let mut steps: Vec<deobf::Rewrite> = Vec::new();
            while steps.len() < 3 {
                let text = steps.last().map_or(src, |r| r.text.as_str());
                match deobf::rewrite(text, plan.source_type) {
                    Some(rw) if rw.text.len() <= opts.max_bytes && rw.text != text => steps.push(rw),
                    _ => break,
                }
            }
            if let Some(last) = steps.last() {
                let mut meta = meta;
                meta.raw = Some(meta.raw.clone().unwrap_or_else(|| (hex(&Sha256::digest(src.as_bytes())), src.len())));
                for rw in &steps {
                    let what = match rw.what {
                        "packer" => format!("packed code (eval(function(p,a,c,k,e,…)) unpacked ({} block(s))", rw.calls),
                        "eval" => format!("code run through eval/Function from a constant string decoded ({} call(s))", rw.calls),
                        _ => format!("javascript-obfuscator string array decoded ({} strings, {} calls replaced)", rw.strings, rw.calls),
                    };
                    meta.diagnostics.push(input::diag("deobfuscated", format!("{what}; findings are from the decoded text, locations are the original's")));
                }
                let mut a = run_text(file, &last.text, opts, table, full, init, meta);
                remap(&mut a.report, &last.text, src, |at| steps.iter().rev().fold(at, |a, rw| rw.to_original(a)));
                return a;
            }
        }
    }
    run_text(file, src, opts, table, full, init, meta)
}

/// Locations and spans found in a rewritten text, moved to the original text's through `back`
/// (rewritten offset → original offset).
fn remap(r: &mut Report, rewritten: &str, original: &str, back: impl Fn(u32) -> u32) {
    let (new, old) = (LineIndex::new(rewritten), LineIndex::new(original));
    let at = |l: &mut Location| *l = old.locate(back(new.offset(*l)));
    r.endpoints.iter_mut().for_each(|e| at(&mut e.location));
    r.secrets.iter_mut().for_each(|e| at(&mut e.location));
    r.graphql.iter_mut().for_each(|e| at(&mut e.location));
    r.dom_flows.iter_mut().for_each(|e| at(&mut e.location));
    for l in &mut r.libraries {
        for v in &mut l.version_evidence {
            if let Some((a, b)) = v.span {
                let (a2, b2) = (back(a), back(b));
                v.span = Some((a2, b2.max(a2)));
            }
            if let Some(n) = v.provenance.strip_prefix('@').and_then(|n| n.parse::<u32>().ok()) {
                v.provenance = format!("@{}", back(n));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_text(
    file: &str,
    src: &str,
    opts: &Options,
    table: &ModuleTable,
    full: bool,
    init: calls::Summaries,
    meta: InputMeta,
) -> Analysis {
    let (sha256, bytes) = meta.raw.clone().unwrap_or_else(|| (hex(&Sha256::digest(src.as_bytes())), src.len()));
    let mut report = Report { file: file.to_string(), sha256, bytes, ..Default::default() };
    let mut info = input_info(opts, meta);
    let skip = |mut report: Report, mut info: InputInfo, code: &str, why: String| {
        info.status = AnalysisStatus::Skipped;
        info.diagnostics.push(input::diag(code, why.clone()));
        report.skipped = Some(why);
        report.input = Some(info);
        Analysis { report, exports: ModuleTable::default(), needs: vec![], prior: Prior::default() }
    };
    if src.len() > opts.max_bytes {
        let why = size_message(src.len() as u64, info.encoding.starts_with("utf-16"), opts.max_bytes);
        return skip(report, info, "size-limit", why);
    }

    // Configuration files (`.env`, YAML, JSON, TOML, properties): read as configuration; their
    // named values go to the secret rules. JSON that does not parse as JSON (JSONP served as
    // `.json`) falls through to the JavaScript path.
    if opts.language == LanguageChoice::Auto {
        if let Some(kind) = config::kind(file) {
            if let Some(candidates) = config::candidates(kind, src) {
                info.language = kind.language().to_string();
                if full {
                    let lines = LineIndex::new(src);
                    report.secrets = secrets::find_all(src, &lines, true, &candidates, &[]);
                    test_file_confidence(file, &mut report.secrets);
                    redact_report(&mut report, opts.show_secrets);
                }
                report.input = Some(info);
                return Analysis { report, exports: ModuleTable::default(), needs: vec![], prior: Prior::default() };
            }
        }
    }

    let mut prof = Profile::new(file);
    // Choose what to parse and how: HTML documents (inline scripts only), Vue/Svelte
    // components (script blocks only), TypeScript by name, or a caller's `--language`.
    let plan = input_plan(file, src, opts.language);
    let masked;
    // The whole document, for the stages that read raw text (secrets): an HTML page's attributes,
    // data blocks and comments are seen there, while the syntax tree comes from its inline scripts.
    let raw_document = src;
    let mut inline_skipped = Vec::new();
    let mut inline_blocks = 0;
    let text: &str = match plan.mask {
        Mask::None => src,
        Mask::Sfc => {
            masked = sfc_scripts(src);
            masked.as_str()
        }
        Mask::Html => {
            let is = html_inline_scripts(src);
            inline_skipped = is.skipped;
            inline_blocks = is.blocks;
            masked = is.text;
            masked.as_str()
        }
    };
    let mut html_refs = Vec::new();
    if let Mask::Html = plan.mask {
        let hs = extract::html_scripts(src);
        info.diagnostics.push(input::diag(
            "html-content",
            format!(
                "HTML document: {} inline script block(s) analysed in place; {} external script reference(s) listed, not fetched",
                inline_blocks.saturating_sub(inline_skipped.len()),
                hs.external.len()
            ),
        ));
        for why in &inline_skipped {
            info.diagnostics.push(input::diag("inline-block-skipped", why.clone()));
        }
        if !inline_skipped.is_empty() {
            info.status = AnalysisStatus::Partial;
        }
        html_refs.extend(hs.external.into_iter().map(|url| ScriptRef { url, source: ScriptSource::HtmlTag }));
    }
    // The document itself, for the endpoints its markup names (attributes); the analysed text is
    // the masked copy, at the same offsets.
    let html_doc: Option<&str> = matches!(plan.mask, Mask::Html).then_some(src);
    let measured = input::nesting(text);
    let depth = measured.brackets;
    info.nesting = Some(depth as u64);
    info.expression_depth = Some(measured.cost as u64);
    if depth > opts.max_nesting {
        let hint = if opts.max_nesting < MAX_SAFE_NESTING {
            format!("; raise the limit with --max-nesting-depth (at most {MAX_SAFE_NESTING})")
        } else {
            format!("; {MAX_SAFE_NESTING} is the deepest nesting verified safe, so this input cannot be analysed")
        };
        return skip(report, info, "nesting-limit", format!("bracket nesting {depth} exceeds {}{hint}", opts.max_nesting));
    }
    // Operator, member, call and statement chains build trees as deep as brackets do, without
    // any bracket (`a + a + …` 5 million times parses, then exhausts the stack): a fixed safety
    // bound, whatever --max-nesting-depth says.
    if measured.cost > MAX_SAFE_COST {
        return skip(
            report,
            info,
            "expression-depth",
            format!(
                "expression nesting (brackets plus operator, member and call chains) of about {} levels exceeds {MAX_SAFE_COST}, the deepest that can be analysed safely",
                measured.cost
            ),
        );
    }

    // Parse; on errors, a bounded retry: TypeScript when the text has TypeScript-only syntax
    // (auto mode, JavaScript-named input), then spaces for stray NUL characters. A retry is
    // kept only when it has fewer errors. The normal case is one parse.
    let (alloc_a, alloc_b, alloc_c) = (Allocator::default(), Allocator::default(), Allocator::default());
    let mut alloc_d = Allocator::default();
    let mut source_type = plan.source_type;
    let mut parsed = Parser::new(&alloc_a, text, source_type).parse();
    let mut language = plan.language;
    if plan.may_retry_typescript && !parsed.errors.is_empty() && input::has_typescript_syntax(text) {
        let (alt, alt_name) =
            if input::has_jsx_syntax(text) { (SourceType::tsx(), "tsx") } else { (SourceType::ts(), "typescript") };
        let retry = Parser::new(&alloc_b, text, alt).parse();
        if retry.errors.len() < parsed.errors.len() {
            info.diagnostics.push(input::diag(
                "language-fallback",
                format!(
                    "{} parse errors as {language}; TypeScript syntax found, parsed as {alt_name} ({} errors)",
                    parsed.errors.len(),
                    retry.errors.len()
                ),
            ));
            parsed = retry;
            source_type = alt;
            language = alt_name;
        }
    }
    // HTML-like comments (`<!--` / `-->` at a line start) are legal in classic scripts but not
    // accepted by the parser: parse again with them blanked (same length) when that helps.
    let annex_b;
    let mut text = text;
    let alloc_e = Allocator::default();
    if !parsed.errors.is_empty() && plan.mask == Mask::None {
        if let Some(blanked) = input::blank_html_like_comments(text) {
            annex_b = blanked;
            let retry = Parser::new(&alloc_e, &annex_b, source_type).parse();
            if retry.errors.len() < parsed.errors.len() {
                info.diagnostics.push(input::diag(
                    "html-like-comments",
                    "HTML-like comments (`<!--`, `-->`) at line starts read as comments, as browsers do".to_string(),
                ));
                parsed = retry;
                text = annex_b.as_str();
            }
        }
    }
    let nul_fixed;
    if !parsed.errors.is_empty() && text.contains('\0') {
        let n = text.matches('\0').count();
        let first = text.find('\0').unwrap_or(0);
        // Same length (NUL and space are one byte each): offsets and lines are unchanged,
        // and tokens on both sides stay separate.
        nul_fixed = text.replace('\0', " ");
        let retry = Parser::new(&alloc_c, &nul_fixed, source_type).parse();
        if retry.errors.len() < parsed.errors.len() {
            let at = LineIndex::new(text).locate(first as u32);
            info.diagnostics.push(input::diag(
                "nul-recovered",
                format!(
                    "{n} NUL character(s) (first at {}:{}) stopped parsing; parsed with spaces in their place. Strings containing them may be reported differently",
                    at.line, at.column
                ),
            ));
            info.status = AnalysisStatus::Partial;
            parsed = retry;
            text = nul_fixed.as_str();
        }
    }
    // A fatal syntax error (a truncated download, corrupted bytes) makes the parser give up and
    // return no syntax tree at all, so even the intact code before the damage was never analysed.
    // Salvage: parse the longest prefix that ends at a line break or `;` before the first error
    // and parses without giving up (at most 8 bounded attempts, nearest cut first). Stages that
    // read the raw text (secrets, banners) still see the whole file.
    let errors_before_salvage = parsed.errors.len();
    if parsed.panicked {
        let first = parsed
            .errors
            .iter()
            .filter_map(|e| e.labels.as_ref()?.first().map(|l| l.offset()))
            .min()
            .unwrap_or(0)
            .min(text.len());
        let head = &text.as_bytes()[..first];
        let cuts: Vec<usize> = head.iter().enumerate().rev().filter(|(_, b)| **b == b'\n' || **b == b';').map(|(i, _)| i + 1).take(129).collect();
        // nearest first, then exponentially further back
        let mut tries: Vec<usize> = [0usize, 1, 2, 4, 8, 16, 32, 64, 128].iter().filter_map(|&k| cuts.get(k).copied()).collect();
        tries.dedup();
        tries.truncate(8);
        let mut found = None;
        for &cut in &tries {
            let ok = {
                let p = Parser::new(&alloc_d, &text[..cut], source_type).parse();
                !p.panicked && !p.program.body.is_empty()
            };
            alloc_d.reset();
            if ok {
                found = Some(cut);
                break;
            }
        }
        if let Some(cut) = found {
            let at = LineIndex::new(text).locate(first as u32);
            info.diagnostics.push(input::diag(
                "parse-salvage",
                format!(
                    "a syntax error at {}:{} stopped the parser; the {cut} bytes before it (of {}) were analysed, the rest only by the raw-text detectors",
                    at.line,
                    at.column,
                    text.len()
                ),
            ));
            parsed = Parser::new(&alloc_d, &text[..cut], source_type).parse();
        }
    }
    let src = text;
    let lines = LineIndex::new(src);
    info.language = language.to_string();
    report.parse_errors = parsed.errors.len().max(errors_before_salvage);
    if report.parse_errors > 0 {
        info.status = AnalysisStatus::Partial;
        info.diagnostics.push(input::diag(
            "parse-errors",
            format!(
                "{} parse error(s) as {language}; the parser recovered what it could, findings after an error may be missing (try --language)",
                report.parse_errors
            ),
        ));
    }

    // Scope analysis: links every identifier use to its declaration, so `e` in one
    // webpack module is never confused with `e` in another.
    let program = alloc_a.alloc(parsed.program);
    prof.mark("parse");
    let scoping = SemanticBuilder::new().build(program).semantic.into_scoping();
    prof.mark("semantic");
    let mut module_map = modules::ModuleMap::scan(program, &scoping);
    // An ES module is a module of the build too: id from its own file name.
    if module_map.has_esm_exports {
        if let Some(id) = modules::esm_file_id(file) {
            module_map.defined.insert(id.clone());
            module_map.esm_self = Some(id);
        }
    }
    let cx = tpl::Cx { scoping: &scoping, modules: &module_map };

    prof.mark("modules");
    let bindings = bindings::Bindings::collect(program, cx, table);
    // Rounds: each round can turn calls to wrapper functions into endpoints and reveal
    // wrappers of wrappers. Stop when no new summaries appear (at most 4 rounds).
    let mut summaries = init;
    let mut round = 0;
    prof.mark("bindings");
    let request_uses = calls::request_uses(program, &bindings);
    let visitor = loop {
        let mut v = calls::CallVisitor::new(&bindings, &lines, &summaries).with_requests(&request_uses);
        v.visit_program(program);
        round += 1;
        // Worth another round only if the summary of a function that is actually called
        // is new or changed (a wrapper of a wrapper resolves one level per round).
        let grew = v
            .new_summaries
            .iter()
            .any(|(k, list)| v.called.contains(k) && summaries.get(k) != Some(list));
        if std::env::var_os("JSINTEL_PROFILE").is_some() {
            eprintln!("jsintel-profile-round {file} round={round} grew={grew}");
        }
        if !grew || round == 4 {
            break v.into_parts();
        }
        summaries = v.new_summaries;
    };
    prof.mark("calls");
    let exports = exports_of(&bindings, &visitor.summaries, &module_map);
    // A wrapper's own template (`{base}{path}`) is noise once its call sites resolved it; so is
    // a swept string that is the value of a constant a reported call was built from.
    let drop: BTreeSet<usize> = visitor
        .templates
        .iter()
        .filter(|(_, k)| visitor.instantiated.contains(k))
        .map(|(i, _)| *i)
        .chain(visitor.consumed_sweeps())
        .collect();
    let mut endpoints = visitor.out;
    let nav_routes = visitor.nav_routes;
    let mut i = 0;
    endpoints.retain(|_| {
        i += 1;
        !drop.contains(&(i - 1))
    });
    // Links by where they are: markup first, then data.
    let mut links = Vec::new();
    let mut data = Vec::new();
    if let Some(html) = html_doc {
        endpoints.extend(calls::html_document_endpoints(html, &lines));
        let markup = calls::markup_only(html);
        links = calls::html_document_links(html, &markup, &lines);
        data = datalinks::html_data(html, &markup);
    }
    if full {
        let mut v = datalinks::DataVisitor::default();
        v.visit_program(program);
        links.extend(v.templates().map(|(url, at)| PageLink { url: url.clone(), source: LinkSource::Template, location: lines.locate(*at) }));
        data.append(&mut v.links);
    }
    links.extend(data.into_iter().map(|(url, at)| PageLink { url, source: LinkSource::Data, location: lines.locate(at) }));
    prof.mark("exports+merge-prep");
    let mut structure = structure::StructureVisitor::new(src);
    structure.visit_program(program);
    prof.mark("structure");
    if full {
        let mut gql = graphql::GraphqlVisitor::new(&lines);
        gql.visit_program(program);
        report.graphql = gql.out;
        prof.mark("graphql");
        report.dom_flows = dom::find_flows(program, &bindings, src, &lines);
        prof.mark("dom");
        report.libraries = libs::find(file, program, src, &bindings, opts.lib_db.as_deref(), opts.version_db.as_deref(), &opts.lib_policy);
        write_evidence_dump(&report.file, &report.sha256);
    }

    prof.mark("libraries");
    report.endpoints = merge(endpoints);
    // A bare path string that is one of this file's client-side routes is a page
    // link (`routerLink: "/about"`), not a server endpoint.
    drop_client_routes(&mut report.endpoints, &structure.out.routes);
    report.scripts = merge_scripts(visitor.scripts.into_iter().chain(structure.out.scripts).chain(html_refs));
    let mut routes = structure.out.routes;
    routes.extend(nav_routes);
    report.routes = routes.into_iter().collect();
    report.public_path = structure.out.public_path;
    let mut known: HashSet<String> = report.endpoints.iter().map(|e| e.url.clone()).chain(report.routes.iter().cloned()).chain(report.scripts.iter().map(|s| s.url.clone())).collect();
    links.retain(|l| known.insert(l.url.clone()));
    report.links = links;
    prof.mark("endpoints-merge");
    if full {
        // Raw text plus the syntax tree's decoded, context-named values; credentials inside
        // documentation comments are reported as examples.
        let mut candidates = secret_values::candidates(program, &bindings, src, &lines);
        candidates.extend(secrets::escaped_properties(raw_document));
        prof.mark("secret-values");
        if std::env::var_os("JSINTEL_PROFILE").is_some() {
            let bytes: usize = candidates.iter().map(|c| c.name.len() + c.value.len() + 6).sum();
            let comments: usize = program.comments.iter().map(|c| (c.span.end - c.span.start) as usize).sum();
            eprintln!("jsintel-profile-secrets {file} candidates={} virtual_bytes={bytes} comment_bytes={comments} comments={}", candidates.len(), program.comments.len());
        }
        let doc_comments: Vec<(u32, u32)> = program
            .comments
            .iter()
            .filter(|c| src.get(c.span.start as usize..c.span.end as usize).is_some_and(|t| DOC_MARKER.is_match(t)))
            .map(|c| (c.span.start, c.span.end))
            .collect();
        prof.mark("doc-comments");
        // Masked inputs (HTML, components) keep every offset, so the AST candidates line up with
        // the raw document: the raw layer also sees attributes, data blocks and markup comments.
        let secret_text = if plan.mask == Mask::None { src } else { raw_document };
        report.secrets = secrets::find_all(secret_text, &lines, true, &candidates, &doc_comments);
        if plan.mask == Mask::Html {
            demote_markup_name_matches(&mut report.secrets, src, &lines);
        }
        test_file_confidence(file, &mut report.secrets);
    }
    // Only real comments: library code often contains the text
    // `"//# sourceMappingURL=" + url` inside a string.
    prof.mark("secrets");
    report.sourcemaps = if !full { vec![] } else { program
        .comments
        .iter()
        .filter_map(|c| src.get(c.span.start as usize..c.span.end as usize))
        .flat_map(|text| SOURCEMAP.captures_iter(text))
        .map(|c| {
            let v = &c[1];
            if v.starts_with("data:") { "inline (data URI)".to_string() } else { v.to_string() }
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect() };
    report.hosts = report
        .endpoints
        .iter()
        .filter_map(|e| filter::host_of(&e.url))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    prof.mark("tail");
    report.input = Some(info);
    redact_report(&mut report, opts.show_secrets);
    Analysis { report, exports, needs: module_map.needs(), prior: Prior(visitor.summaries) }
}

/// What the modules defined in this file export: clients, wrapper functions, values.
fn exports_of(
    b: &bindings::Bindings,
    summaries: &calls::Summaries,
    m: &modules::ModuleMap,
) -> ModuleTable {
    let ours = |k: &str| modules::module_of(k).is_some_and(|id| m.defined.contains(id));
    let mut t = ModuleTable::default();
    let sums = |k: &str| summaries.get(k).map(|l| l.iter().map(|s| s.foreign(b)).collect::<Vec<_>>());
    for k in b.client_keys().filter(|k| ours(k)) {
        t.clients.insert(k.clone(), modules::foreign(&b.client_base(k).unwrap_or_default()));
    }
    for (k, list) in summaries.iter().filter(|(k, _)| ours(k)) {
        t.summaries.insert(k.clone(), list.iter().map(|s| s.foreign(b)).collect());
    }
    for (k, v) in b.entries().filter(|(k, _)| ours(k)) {
        let c = b.canonical(k);
        // `n.d(t, {Z: () => api})` with `api = new Api()`: export Api's methods as
        // `@88.Z.getUser`, and its clients (`this.http`) as `@88.Z.http`.
        let prefix = format!("{c}.");
        for (sk, list) in summaries.iter().filter(|(sk, _)| sk.starts_with(&prefix)) {
            let name = format!("{k}.{}", &sk[prefix.len()..]);
            t.summaries.entry(name).or_insert_with(|| list.iter().map(|s| s.foreign(b)).collect());
        }
        for ck in b.client_keys().filter(|ck| ck.starts_with(&prefix)) {
            let name = format!("{k}.{}", &ck[prefix.len()..]);
            t.clients.entry(name).or_insert_with(|| modules::foreign(&b.client_base(ck).unwrap_or_default()));
        }
        if b.is_local_client(&c) {
            t.clients.insert(k.clone(), modules::foreign(&b.client_base(&c).unwrap_or_default()));
        } else if let Some(list) = sums(&c) {
            t.summaries.insert(k.clone(), list);
        } else if let Some(v) = v {
            let e = b.expand(v);
            if e.has_literal() {
                t.values.insert(k.clone(), modules::foreign(&e));
            }
        }
    }
    t
}

/// Which part of the input is parsed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mask {
    None,
    /// Vue/Svelte: `<script>` blocks only.
    Sfc,
    /// HTML document: executable inline scripts only.
    Html,
}

struct Plan {
    source_type: SourceType,
    language: &'static str,
    mask: Mask,
    /// Auto mode on a JavaScript-named input: a TypeScript retry is allowed on errors.
    may_retry_typescript: bool,
}

fn input_plan(file: &str, src: &str, choice: LanguageChoice) -> Plan {
    let plan = |source_type, language, mask, may_retry_typescript| Plan { source_type, language, mask, may_retry_typescript };
    match choice {
        LanguageChoice::Javascript => plan(SourceType::unambiguous(), "javascript", Mask::None, false),
        LanguageChoice::Jsx => plan(SourceType::unambiguous().with_jsx(true), "jsx", Mask::None, false),
        LanguageChoice::Typescript => plan(SourceType::ts(), "typescript", Mask::None, false),
        LanguageChoice::Tsx => plan(SourceType::tsx(), "tsx", Mask::None, false),
        // One inline block cut out of a page by a caller (`<page>#inline-N`): JavaScript, whatever
        // the page's own extension says.
        LanguageChoice::Auto if is_inline_block_name(file) => plan(SourceType::unambiguous().with_jsx(true), "javascript", Mask::None, true),
        LanguageChoice::Auto => {
            let (st, sfc) = source_kind(file);
            let ext = extension(file);
            if sfc {
                plan(st, "sfc", Mask::Sfc, false)
            } else if matches!(ext.as_str(), "ts" | "mts" | "cts") {
                plan(st, "typescript", Mask::None, false)
            } else if ext == "tsx" {
                plan(st, "tsx", Mask::None, false)
            } else if matches!(ext.as_str(), "html" | "htm") || input::looks_like_html(src) {
                plan(SourceType::unambiguous().with_jsx(true), "html", Mask::Html, false)
            } else {
                // `.js`, `.mjs`, `.cjs`, `.jsx`, no extension: JavaScript with JSX (as in 0.1)
                plan(st, "javascript", Mask::None, true)
            }
        }
    }
}

/// Redaction for every output surface, in one place: unless the caller asked to see secrets, each
/// detected secret value is masked in `secrets[]` and wherever else it appears in the report
/// (script URLs with keys in their query, endpoints, routes, diagnostics, …). `file` and `sha256`
/// are left as given so results can be joined to inputs. Values under 8 characters are only masked
/// in `secrets[]` (shorter strings would mask unrelated text).
pub fn redact_report(report: &mut Report, show: bool) {
    if show || report.secrets.is_empty() {
        return;
    }
    let mut values: Vec<String> = report.secrets.iter().map(|s| s.value.clone()).filter(|v| v.chars().count() >= 8).collect();
    values.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
    values.dedup();
    for s in &mut report.secrets {
        s.value = secrets::redact(&s.value);
    }
    if values.is_empty() {
        return;
    }
    let Ok(mut v) = serde_json::to_value(&*report) else { return };
    fn walk(v: &mut serde_json::Value, values: &[String], key: Option<&str>) -> bool {
        match v {
            serde_json::Value::String(s) if !matches!(key, Some("file" | "sha256" | "secrets")) => {
                let mut changed = false;
                for x in values {
                    if s.contains(x.as_str()) {
                        *s = s.replace(x.as_str(), &secrets::redact(x));
                        changed = true;
                    }
                }
                changed
            }
            serde_json::Value::Array(a) => a.iter_mut().fold(false, |c, e| walk(e, values, key) | c),
            serde_json::Value::Object(o) => o.iter_mut().fold(false, |c, (k, e)| {
                let inherited = if key == Some("secrets") { Some("secrets") } else { Some(k.as_str()) };
                walk(e, values, inherited) | c
            }),
            _ => false,
        }
    }
    if walk(&mut v, &values, None) {
        if let Ok(r) = serde_json::from_value::<Report>(v) {
            *report = r;
        }
    }
}

/// In HTML markup (outside executable scripts) a value matched only by its name — an attribute
/// or field called `…token`, `…secret`, `…password` — is almost always a server-rendered per-page
/// value (CSRF and link HMACs such as Drupal's `data-contextual-token`, verification meta tags):
/// 0 of 37 such matches were credentials in the v0.2 real-world sample. They stay reported, as
/// `unknown` / low with a note, instead of `sensitive`. Provider-format rules are not affected.
fn demote_markup_name_matches(found: &mut [jsintel_core::Secret], masked: &str, lines: &LineIndex) {
    use jsintel_core::{Confidence, SecretClass};
    const NAME_RULES: &[&str] = &["generic_secret", "password_literal", "credential_url"];
    for s in found.iter_mut().filter(|s| NAME_RULES.contains(&s.kind.as_str())) {
        let at = lines.offset(s.location) as usize;
        let in_markup = masked.as_bytes().get(at).is_none_or(|b| b.is_ascii_whitespace());
        if in_markup && s.class != SecretClass::Public {
            s.class = SecretClass::Unknown;
            s.confidence = Confidence::Low;
            let why = "in page markup, not script: usually a server-rendered per-page token";
            s.note = Some(match s.note.take() {
                Some(n) => format!("{n}; {why}"),
                None => why.to_string(),
            });
        }
    }
}

fn is_inline_block_name(file: &str) -> bool {
    file.rsplit_once("#inline-").is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn extension(file: &str) -> String {
    let name = file.rsplit(['!', '/']).next().unwrap_or(file);
    let name = name.split(['?', '#']).next().unwrap_or(name);
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

/// Keep only the bodies of executable inline `<script>` blocks of an HTML document (no `src`,
/// type empty, JavaScript or `module`; JSON and other data blocks are left out); everything
/// else becomes spaces (newlines kept), so offsets and lines point into the original file.
/// A `;` after each block keeps separate scripts from running into each other.
fn html_inline_scripts(src: &str) -> InlineScripts {
    static SCRIPT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script\s*>").unwrap());
    static SRC_ATTR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)(?:^|\s)src\s*="#).unwrap());
    static TYPE_ATTR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)(?:^|\s)type\s*=\s*["']?([^"'\s>]*)"#).unwrap());
    let mut out: Vec<u8> = src.bytes().map(|b| if b == b'\n' { b'\n' } else { b' ' }).collect();
    let mut res = InlineScripts::default();
    let lines = LineIndex::new(src);
    let mut at = 0;
    // The next script stays the next one while comments before it are skipped: searching again
    // after every comment read a page with thousands of them (Svelte) thousands of times.
    let mut next_script: Option<regex::Captures> = None;
    while at < src.len() {
        // Markup comments outside scripts hide whatever they contain, `<script>` tags included.
        let next_comment = src[at..].find("<!--").map(|i| at + i);
        if next_script.as_ref().is_none_or(|c| c.get(0).unwrap().start() < at) {
            next_script = SCRIPT.captures_at(src, at);
        }
        let Some(c) = &next_script else { break };
        let whole = c.get(0).unwrap();
        if let Some(cs) = next_comment.filter(|&cs| cs < whole.start()) {
            at = src[cs + 4..].find("-->").map(|i| cs + 4 + i + 3).unwrap_or(src.len());
            continue;
        }
        at = whole.end();
        let attrs = &c[1];
        let ty = TYPE_ATTR.captures(attrs).map(|t| t[1].to_ascii_lowercase()).unwrap_or_default();
        let code = ty.is_empty() || ty.contains("javascript") || ty.contains("ecmascript") || ty == "module";
        if SRC_ATTR.is_match(attrs) || !code {
            continue;
        }
        let m = c.get(2).unwrap();
        res.blocks += 1;
        // Each block is checked on its own, as a browser runs it: a block the parser gives up on
        // is left out (and reported) instead of cutting off every later block of the page.
        let body = input::blank_html_like_comments(m.as_str()).unwrap_or_else(|| m.as_str().to_string());
        let fatal = {
            let alloc = Allocator::default();
            Parser::new(&alloc, &body, SourceType::unambiguous().with_jsx(true)).parse().panicked
        };
        if fatal {
            let l = lines.locate(m.start() as u32).line;
            res.skipped.push(format!("inline script block {} (line {l}) does not parse; it was not analysed", res.blocks));
            continue;
        }
        out[m.start()..m.end()].copy_from_slice(body.as_bytes());
        // `</script>` follows the body (9+ bytes free): U+2028 ends a trailing `//` comment for
        // the parser without adding a `\n` (line numbers stay), then `;` ends the statement.
        if m.end() + 4 <= out.len() {
            out[m.end()..m.end() + 4].copy_from_slice("\u{2028};".as_bytes());
        }
    }
    res.text = String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    res
}

/// Inline script bodies of an HTML document laid out at their original offsets.
#[derive(Default)]
struct InlineScripts {
    text: String,
    blocks: usize,
    /// One message per executable block left out because it does not parse.
    skipped: Vec<String>,
}

/// Parser settings for a file name. Bundles are scripts or modules (JSX on, so React
/// sources from maps parse); `.ts`/`.tsx`/`.mts` are TypeScript. The bool is true for
/// single-file components (`.vue`, `.svelte`).
fn source_kind(file: &str) -> (SourceType, bool) {
    let name = file.rsplit(['!', '/']).next().unwrap_or(file);
    let name = name.split(['?', '#']).next().unwrap_or(name);
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    let js = SourceType::unambiguous().with_jsx(true);
    match ext.as_str() {
        "ts" | "mts" | "cts" => (SourceType::ts(), false),
        "tsx" => (SourceType::tsx(), false),
        // `<script lang="ts">` is common in components: TypeScript parses plain JS too.
        "vue" | "svelte" => (SourceType::ts(), true),
        _ => (js, false),
    }
}

/// Keep only the contents of `<script>` blocks; everything else becomes spaces (newlines
/// kept), so offsets and line numbers still point into the original file.
fn sfc_scripts(src: &str) -> String {
    static SCRIPT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<script\b[^>]*>(.*?)</script\s*>").unwrap());
    let mut out: Vec<u8> = src.bytes().map(|b| if b == b'\n' { b'\n' } else { b' ' }).collect();
    for c in SCRIPT.captures_iter(src) {
        let m = c.get(1).unwrap();
        out[m.start()..m.end()].copy_from_slice(&src.as_bytes()[m.start()..m.end()]);
    }
    // Only ASCII bytes were replaced, so this is still valid UTF-8 at the script blocks'
    // boundaries; a lossy conversion guards against splitting a multi-byte character.
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Library findings in `src` alone (fingerprints, banners, version constants): parse, scopes,
/// bindings and the library stage only.
fn libraries_in(file: &str, src: &str, opts: &Options) -> Vec<jsintel_core::Library> {
    let alloc = Allocator::default();
    let st = input_plan(file, src, LanguageChoice::Auto).source_type;
    let parsed = Parser::new(&alloc, src, st).parse();
    if parsed.panicked {
        return vec![];
    }
    let program = alloc.alloc(parsed.program);
    let scoping = SemanticBuilder::new().build(program).semantic.into_scoping();
    let module_map = modules::ModuleMap::scan(program, &scoping);
    let cx = tpl::Cx { scoping: &scoping, modules: &module_map };
    let table = ModuleTable::default();
    let bindings = bindings::Bindings::collect(program, cx, &table);
    let found = libs::find(file, program, src, &bindings, opts.lib_db.as_deref(), opts.version_db.as_deref(), &opts.lib_policy);
    write_evidence_dump(file, "");
    found
}

/// Appends this thread's library evidence records for `file` to the development dump file
/// (`JSINTEL_LIB_EVIDENCE_DUMP`, see [`libs::evidence_dump_path`]); a no-op without it.
fn write_evidence_dump(file: &str, sha256: &str) {
    let Some(path) = libs::evidence_dump_path() else { return };
    let records = libs::take_evidence_dump();
    if records.is_empty() {
        return;
    }
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let line = serde_json::json!({ "schema": "jsintel-lib-evidence/1", "file": file, "sha256": sha256, "libraries": records });
    let _guard = LOCK.lock();
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{line}");
    }
}

/// Most bytes of one package's sources read for its version.
const MAP_PACKAGE_BYTES: usize = 4 << 20;

/// npm packages a source map's paths name (`node_modules/<name>/…`), with a version from the
/// path (pnpm, Bun, Yarn stores), else from the package's own `package.json` when the map embeds
/// it, else from the library detectors run on the package's embedded sources.
pub fn sourcemap_libraries(json: &str, opts: &Options) -> Vec<jsintel_core::Library> {
    let Ok(entries) = extract::sourcemap_entries(json) else { return vec![] };
    #[derive(Default)]
    struct Pkg<'e> {
        files: usize,
        path_versions: BTreeSet<String>,
        manifest: Option<String>,
        sources: Vec<&'e str>,
    }
    let mut pkgs: BTreeMap<String, Pkg> = BTreeMap::new();
    for (path, content) in &entries {
        let Some((name, version)) = extract::package_of(path) else { continue };
        let p = pkgs.entry(name.clone()).or_default();
        p.files += 1;
        p.path_versions.extend(version);
        let own_manifest = path.replace('\\', "/").ends_with(&format!("node_modules/{name}/package.json"));
        match content {
            Some(c) if own_manifest => {
                p.manifest = serde_json::from_str::<serde_json::Value>(c).ok().and_then(|v| v.get("version")?.as_str().map(str::to_string));
            }
            Some(c) => p.sources.push(c.as_str()),
            None => {}
        }
    }
    let norm = |n: &str| n.to_ascii_lowercase().chars().filter(char::is_ascii_alphanumeric).collect::<String>();
    pkgs.into_iter()
        .map(|(name, p)| {
            let mut evidence = format!("source map: {} file(s) under node_modules/{name}/", p.files);
            let (version, how, detector) = if p.path_versions.len() == 1 {
                (p.path_versions.iter().next().cloned(), "package store path (pnpm, Bun or Yarn)".to_string(), "sourcemap_path")
            } else if let Some(v) = p.manifest.clone() {
                (Some(v), "its package.json, embedded in the map".to_string(), "sourcemap_manifest")
            } else if !p.sources.is_empty() {
                let mut text = String::new();
                for s in &p.sources {
                    if text.len() + s.len() > MAP_PACKAGE_BYTES {
                        break;
                    }
                    text.push_str(s);
                    text.push('\n');
                }
                let found = libraries_in(&format!("{name}.js"), &text, opts).into_iter().find(|l| norm(&l.name) == norm(&name) && l.version != "unknown");
                match found {
                    Some(l) => (Some(l.version.clone()), format!("its embedded sources ({})", l.evidence), "sourcemap_sources"),
                    None => (None, String::new(), ""),
                }
            } else {
                (None, String::new(), "")
            };
            if p.path_versions.len() > 1 {
                evidence.push_str(&format!("; several versions in package paths: {}", p.path_versions.iter().cloned().collect::<Vec<_>>().join(", ")));
            }
            let exact = version.is_some();
            let version = version.unwrap_or_else(|| "unknown".into());
            evidence.push_str(&format!("; version: {}", if exact { how.as_str() } else { "not stated" }));
            jsintel_core::Library {
                advisories: if exact { libs::advisories(&name, &version) } else { vec![] },
                advisories_from: "built-in".into(),
                version_status: Some(if exact { "exact" } else { "unknown" }.into()),
                version_policy: Some(opts.lib_policy.label()),
                version_candidates: vec![],
                version_evidence: if exact {
                    vec![jsintel_core::VersionEvidence {
                        detector: detector.into(),
                        family: "explicit_path".into(),
                        status: "candidate".into(),
                        candidates: vec![version.clone()],
                        provenance: "sourcemap".into(),
                        attribution: "verified".into(),
                        span: None,
                        details: how,
                    }]
                } else {
                    vec![]
                },
                version_abstained: vec![],
                possible_advisories: vec![],
                includes: vec![],
                identity_basis: vec!["sourcemap-path".into()],
                // not measured on the development benchmark: no level
                identity_confidence: None,
                extent: Default::default(),
                name_source: Some("sourcemap-path".into()),
                name,
                version,
                evidence,
            }
        })
        .collect()
}

/// Adds `add` to `into`: a library already there keeps its name and decision, gains the other
/// evidence, and takes the other version when its own is unknown.
pub fn merge_libraries(into: &mut Vec<jsintel_core::Library>, add: Vec<jsintel_core::Library>) {
    for l in add {
        match into.iter_mut().find(|x| x.name == l.name) {
            Some(x) => {
                if x.version == "unknown" && l.version != "unknown" {
                    x.version = l.version.clone();
                    x.version_status = l.version_status.clone();
                    x.advisories = l.advisories.clone();
                    x.version_candidates.clear();
                    x.possible_advisories.clear();
                }
                x.version_evidence.extend(l.version_evidence);
                x.evidence = format!("{}; {}", x.evidence, l.evidence);
            }
            None => into.push(l),
        }
    }
}

/// Remove low-confidence string hits that are known client-side routes.
pub fn drop_client_routes<'a>(endpoints: &mut Vec<Endpoint>, routes: impl IntoIterator<Item = &'a String> + Clone) {
    // `admin/checkouts/create` written in a nested route object is the route `/admin/checkouts/create`
    endpoints.retain(|e| {
        e.source != "string"
            || !routes.clone().into_iter().any(|r| r != "/" && (*r == e.url || r.trim_start_matches('/') == e.url.trim_start_matches('/') && e.url.contains('/')))
    });
}

/// One entry per script URL, keeping the most specific way it was found.
pub fn merge_scripts(found: impl IntoIterator<Item = ScriptRef>) -> Vec<ScriptRef> {
    let mut best: BTreeMap<String, ScriptSource> = BTreeMap::new();
    for s in found {
        best.entry(s.url).and_modify(|old| *old = (*old).min(s.source)).or_insert(s.source);
    }
    best.into_iter().map(|(url, source)| ScriptRef { url, source }).collect()
}

/// One entry per (method, url). The highest-confidence finding wins; a method-less
/// string-sweep hit is dropped when a call site already reported the same URL.
fn merge(found: Vec<Endpoint>) -> Vec<Endpoint> {
    let mut by_key: HashMap<(Option<String>, String), Endpoint> = HashMap::new();
    let mut order = Vec::new();
    for e in found {
        let key = (e.method.clone(), e.url.clone());
        match by_key.get_mut(&key) {
            Some(old) => {
                if e.confidence > old.confidence {
                    old.source = e.source.clone();
                    old.confidence = e.confidence;
                    old.location = e.location;
                }
                for (dst, src) in [
                    (&mut old.query_params, e.query_params),
                    (&mut old.body_params, e.body_params),
                    (&mut old.headers, e.headers),
                ] {
                    for x in src {
                        if !dst.contains(&x) {
                            dst.push(x);
                        }
                    }
                }
            }
            None => {
                order.push(key.clone());
                by_key.insert(key, e);
            }
        }
    }
    let called: BTreeSet<String> =
        by_key.values().filter(|e| e.method.is_some()).map(|e| e.url.clone()).collect();
    order
        .into_iter()
        .filter_map(|k| by_key.remove(&k))
        .filter(|e| e.method.is_some() || !called.contains(&e.url))
        .collect()
}

/// A path under a test, fixture, mock, example or demo folder, or a `*.test.js` / `*.spec.js` /
/// `*.stories.js` file (also inside a source map: `app.js.map!webpack:///./src/__tests__/x.js`).
fn test_file(file: &str) -> bool {
    const DIRS: &[&str] = &["test", "tests", "__tests__", "spec", "specs", "__mocks__", "mocks", "__fixtures__", "fixtures", "example", "examples", "demo", "demos"];
    let lower = file.to_ascii_lowercase();
    let name = lower.rsplit(['/', '\\', '!']).next().unwrap_or("");
    lower.split(['/', '\\', '!']).any(|seg| DIRS.contains(&seg))
        || [".test.", ".spec.", ".stories.", "_test.", "-test."].iter().any(|m| name.contains(m))
}

/// Secrets in test and example files: one confidence level lower, said in the note.
fn test_file_confidence(file: &str, secrets: &mut [jsintel_core::Secret]) {
    if !test_file(file) {
        return;
    }
    for s in secrets {
        let lowered = secrets::down(s.confidence);
        if lowered != s.confidence {
            s.confidence = lowered;
            let why = "confidence lowered: in a test or example file";
            s.note = Some(match s.note.take() {
                Some(n) => format!("{n}; {why}"),
                None => why.to_string(),
            });
        }
    }
}

/// Lower-case hex SHA-256 of `bytes`, as reports state it.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
