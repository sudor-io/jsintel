//! Static analysis of JavaScript for attack-surface discovery.
//!
//! Pure: source text in, [`Report`] out. No network, no filesystem.

mod bindings;
mod calls;
mod dom;
pub mod extract;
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

use jsintel_core::{Endpoint, Location, Report, ScriptRef, ScriptSource};
use oxc_allocator::Allocator;
use oxc_ast_visit::Visit;
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::SourceType;
use regex::Regex;
use sha2::{Digest, Sha256};

pub use filter::looks_like_endpoint;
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
    /// Skip files larger than this many bytes.
    pub max_bytes: usize,
    /// Skip files whose bracket nesting is deeper than this (hostile-input guard;
    /// real bundles stay far below 1 000).
    pub max_nesting: usize,
    /// Offline release database (`--lib-db`): library versions from each release's strings.
    pub lib_db: Option<std::sync::Arc<libdb::LibDb>>,
}

impl Default for Options {
    fn default() -> Self {
        Options { show_secrets: false, max_bytes: 20 * 1024 * 1024, max_nesting: 10_000, lib_db: None }
    }
}

/// Approximate maximum `([{` nesting, skipping strings and comments. Regex literals
/// are not recognised; that can only over-count, which errs on the safe side.
fn bracket_depth(src: &str) -> usize {
    let b = src.as_bytes();
    let (mut i, mut depth, mut max) = (0, 0usize, 0usize);
    while i < b.len() {
        match b[i] {
            b'(' | b'[' | b'{' => {
                depth += 1;
                max = max.max(depth);
            }
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            q @ (b'"' | b'\'' | b'`') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += if b[i] == b'\\' { 2 } else { 1 };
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
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    max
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
    run(file, src, opts, table, true, calls::Summaries::new())
}

/// Second pass of a linked build: only the stages that use other files' exports (endpoints,
/// scripts, routes, hosts) are recomputed; secrets, libraries, GraphQL, DOM flows and source
/// maps come from the first pass, `prev`.
pub fn relink(prev: Report, prior: Prior, src: &str, opts: &Options, table: &ModuleTable) -> Report {
    // The first pass's summaries are a fixed point without the table: starting from them,
    // the rounds only have to add what the other files' exports resolve.
    let mut r = run(&prev.file, src, opts, table, false, prior.0).report;
    if r.skipped.is_some() {
        return prev;
    }
    r.secrets = prev.secrets;
    r.libraries = prev.libraries;
    r.graphql = prev.graphql;
    r.dom_flows = prev.dom_flows;
    r.sourcemaps = prev.sourcemaps;
    r
}

fn run(file: &str, src: &str, opts: &Options, table: &ModuleTable, full: bool, init: calls::Summaries) -> Analysis {
    let mut report = Report {
        file: file.to_string(),
        sha256: hex(&Sha256::digest(src.as_bytes())),
        bytes: src.len(),
        ..Default::default()
    };
    if src.len() > opts.max_bytes {
        report.skipped = Some(format!("larger than {} bytes", opts.max_bytes));
        return Analysis { report, exports: ModuleTable::default(), needs: vec![], prior: Prior::default() };
    }
    let depth = bracket_depth(src);
    if depth > opts.max_nesting {
        report.skipped = Some(format!("bracket nesting {depth} exceeds {}", opts.max_nesting));
        return Analysis { report, exports: ModuleTable::default(), needs: vec![], prior: Prior::default() };
    }

    let lines = LineIndex::new(src);
    let allocator = Allocator::default();
    // Sources recovered from source maps keep their real names (`…!webpack://app/./src/x.tsx`):
    // parse TypeScript as TypeScript, and only the <script> blocks of Vue/Svelte files.
    let (source_type, sfc) = source_kind(file);
    let script_only;
    let src = if sfc {
        script_only = sfc_scripts(src);
        script_only.as_str()
    } else {
        src
    };
    let mut prof = Profile::new(file);
    let parsed = Parser::new(&allocator, src, source_type).parse();
    report.parse_errors = parsed.errors.len();

    // Scope analysis: links every identifier use to its declaration, so `e` in one
    // webpack module is never confused with `e` in another.
    let program = allocator.alloc(parsed.program);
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
        report.libraries = libs::find(program, src, &bindings, opts.lib_db.as_deref());
    }

    prof.mark("libraries");
    report.endpoints = merge(endpoints);
    // A bare path string that is one of this file's client-side routes is a page
    // link (`routerLink: "/about"`), not a server endpoint.
    drop_client_routes(&mut report.endpoints, &structure.out.routes);
    report.scripts = merge_scripts(visitor.scripts.into_iter().chain(structure.out.scripts));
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
