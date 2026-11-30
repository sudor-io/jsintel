//! Static analysis of JavaScript for attack-surface discovery.
//!
//! Pure: source text in, [`Report`] out. No network, no filesystem.

mod bindings;
mod calls;
mod dom;
pub mod extract;
pub mod fusion;
pub mod input;
pub mod libdb;
mod filter;
mod graphql;
mod libs;
mod modules;
mod secrets;
mod structure;
mod tpl;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;

use jsintel_core::{AnalysisStatus, Diagnostic, Endpoint, InputInfo, Location, Report, ScriptRef, ScriptSource};
use oxc_allocator::Allocator;
use oxc_ast_visit::Visit;
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::SourceType;
use regex::Regex;
use sha2::{Digest, Sha256};

pub use filter::looks_like_endpoint;
pub use input::{Decoded, EncodingChoice, LanguageChoice, bracket_depth, decode, parse_size};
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

impl Default for Options {
    fn default() -> Self {
        Options {
            show_secrets: false,
            max_bytes: DEFAULT_MAX_BYTES,
            max_nesting: DEFAULT_MAX_NESTING,
            lib_db: None,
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
}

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

    let mut prof = Profile::new(file);
    // Choose what to parse and how: HTML documents (inline scripts only), Vue/Svelte
    // components (script blocks only), TypeScript by name, or a caller's `--language`.
    let plan = input_plan(file, src, opts.language);
    let masked;
    let text: &str = match plan.mask {
        Mask::None => src,
        Mask::Sfc => {
            masked = sfc_scripts(src);
            masked.as_str()
        }
        Mask::Html => {
            masked = html_inline_scripts(src);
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
                hs.inline.len(),
                hs.external.len()
            ),
        ));
        html_refs.extend(hs.external.into_iter().map(|url| ScriptRef { url, source: ScriptSource::HtmlTag }));
    }
    let depth = input::bracket_depth(text);
    info.nesting = Some(depth as u64);
    if depth > opts.max_nesting {
        let hint = if opts.max_nesting < MAX_SAFE_NESTING {
            format!("; raise the limit with --max-nesting-depth (at most {MAX_SAFE_NESTING})")
        } else {
            format!("; {MAX_SAFE_NESTING} is the deepest nesting verified safe, so this input cannot be analysed")
        };
        return skip(report, info, "nesting-limit", format!("bracket nesting {depth} exceeds {}{hint}", opts.max_nesting));
    }

    // Parse; on errors, a bounded retry: TypeScript when the text has TypeScript-only syntax
    // (auto mode, JavaScript-named input), then spaces for stray NUL characters. A retry is
    // kept only when it has fewer errors. The normal case is one parse.
    let (alloc_a, alloc_b, alloc_c) = (Allocator::default(), Allocator::default(), Allocator::default());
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
    let nul_fixed;
    let mut text = text;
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
    let src = text;
    let lines = LineIndex::new(src);
    info.language = language.to_string();
    report.parse_errors = parsed.errors.len();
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
    let visitor = loop {
        let mut v = calls::CallVisitor::new(&bindings, &lines, &summaries);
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
    let mut endpoints = visitor.out;
    // A wrapper's own template (`{base}{path}`) is noise once its call sites resolved it.
    let drop: BTreeSet<usize> = visitor
        .templates
        .iter()
        .filter(|(_, k)| visitor.instantiated.contains(k))
        .map(|(i, _)| *i)
        .collect();
    let mut i = 0;
    endpoints.retain(|_| {
        i += 1;
        !drop.contains(&(i - 1))
    });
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
        report.libraries = libs::find(program, src, &bindings, opts.lib_db.as_deref(), &opts.lib_policy);
    }

    prof.mark("libraries");
    report.endpoints = merge(endpoints);
    // A bare path string that is one of this file's client-side routes is a page
    // link (`routerLink: "/about"`), not a server endpoint.
    drop_client_routes(&mut report.endpoints, &structure.out.routes);
    report.scripts = merge_scripts(visitor.scripts.into_iter().chain(structure.out.scripts).chain(html_refs));
    report.routes = structure.out.routes.into_iter().collect();
    report.public_path = structure.out.public_path;
    prof.mark("endpoints-merge");
    if full {
        report.secrets = secrets::find(src, &lines, opts.show_secrets);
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

fn extension(file: &str) -> String {
    let name = file.rsplit(['!', '/']).next().unwrap_or(file);
    let name = name.split(['?', '#']).next().unwrap_or(name);
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
}

/// Keep only the bodies of executable inline `<script>` blocks of an HTML document (no `src`,
/// type empty, JavaScript or `module`; JSON and other data blocks are left out); everything
/// else becomes spaces (newlines kept), so offsets and lines point into the original file.
/// A `;` after each block keeps separate scripts from running into each other.
fn html_inline_scripts(src: &str) -> String {
    static SCRIPT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script\s*>").unwrap());
    static SRC_ATTR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)(?:^|\s)src\s*="#).unwrap());
    static TYPE_ATTR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)(?:^|\s)type\s*=\s*["']?([^"'\s>]*)"#).unwrap());
    let mut out: Vec<u8> = src.bytes().map(|b| if b == b'\n' { b'\n' } else { b' ' }).collect();
    for c in SCRIPT.captures_iter(src) {
        let attrs = &c[1];
        let ty = TYPE_ATTR.captures(attrs).map(|t| t[1].to_ascii_lowercase()).unwrap_or_default();
        let code = ty.is_empty() || ty.contains("javascript") || ty.contains("ecmascript") || ty == "module";
        if SRC_ATTR.is_match(attrs) || !code {
            continue;
        }
        let m = c.get(2).unwrap();
        out[m.start()..m.end()].copy_from_slice(&src.as_bytes()[m.start()..m.end()]);
        // `</script>` follows the body: its first byte is free for the separator.
        if m.end() < out.len() {
            out[m.end()] = b';';
        }
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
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

/// Remove low-confidence string hits that are known client-side routes.
pub fn drop_client_routes<'a>(endpoints: &mut Vec<Endpoint>, routes: impl IntoIterator<Item = &'a String> + Clone) {
    endpoints.retain(|e| {
        e.source != "string" || !routes.clone().into_iter().any(|r| r != "/" && *r == e.url)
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
