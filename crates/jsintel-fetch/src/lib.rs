//! Acquisition: fetch pages and scripts, follow everything they can load, analyse each.
//!
//! The crawl is a fixpoint loop: HTML → scripts → (chunks, dynamic imports, manifests,
//! source maps) → more scripts … until nothing new turns up or the request budget runs
//! out. All shared state lives in the coordinating loop; request tasks only fetch and
//! analyse, so no locks are needed (except the politeness timer).
//!
//! Linking: webpack chunks call into modules defined in other chunks (`n(1).client`).
//! Every analysis reports its modules' exports; a script that needs modules it doesn't
//! define is held back, and analysed again with all exports once the crawl is done.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use jsintel_analyze::extract::{html_scripts, inline_sourcemap, sourcemap_sources};
use jsintel_analyze::{ModuleTable, Options, analyze, analyze_linked};
use jsintel_core::{Report, ScriptRef, ScriptSource};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use url::Url;

pub mod osv;
pub mod osvdb;
pub mod scope;
use scope::Scope;

#[derive(Debug, Clone)]
pub struct CrawlConfig {
    /// Hard cap on HTTP requests for the whole crawl.
    pub max_requests: usize,
    /// Responses larger than this are cut off and skipped.
    pub max_bytes: usize,
    pub concurrency: usize,
    pub timeout: Duration,
    /// Minimum gap between request starts (politeness / rate limit).
    pub delay: Duration,
    /// Extra hosts or sites in scope besides the seeds' sites (e.g. a CDN).
    pub extra_scope: Vec<String>,
    pub follow_any_host: bool,
    /// Only the seeds' hosts and `extra_scope` hosts exactly, not their whole sites.
    pub exact_hosts: bool,
    /// Keep every fetched page, script and source map under this directory
    /// (`DIR/<host>/<path>`), e.g. to run other tools on the same files later.
    /// `DIR/index.jsonl` maps each saved file to its URL.
    pub save_dir: Option<PathBuf>,
    /// A program scope; replaces the seed-based scope when set.
    pub scope_rules: Option<scope::ScopeRules>,
    /// Try `<script>.map` when a script doesn't reference a source map.
    pub guess_maps: bool,
    /// Also analyse node_modules / bundler-runtime sources from source maps.
    pub include_vendor: bool,
    pub user_agent: String,
    /// Extra request headers, e.g. `Cookie` or `Authorization` for logged-in crawls.
    pub headers: Vec<(String, String)>,
    pub analyze: Options,
    /// Look library versions up in OSV at this API base (e.g. [`osv::OSV_API`]).
    pub osv: Option<String>,
}

impl Default for CrawlConfig {
    fn default() -> Self {
        CrawlConfig {
            max_requests: 1000,
            max_bytes: 20 * 1024 * 1024,
            concurrency: 8,
            timeout: Duration::from_secs(20),
            delay: Duration::ZERO,
            extra_scope: Vec::new(),
            follow_any_host: false,
            exact_hosts: false,
            save_dir: None,
            scope_rules: None,
            guess_maps: true,
            include_vendor: false,
            user_agent: concat!("jsintel/", env!("CARGO_PKG_VERSION")).to_string(),
            headers: Vec::new(),
            analyze: Options::default(),
            osv: None,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct CrawlStats {
    pub requests: usize,
    pub pages: usize,
    pub scripts: usize,
    pub sourcemaps: usize,
    pub original_sources: usize,
    /// Identical bodies seen at more than one URL (analysed once).
    pub duplicates: usize,
    /// Candidate URLs that answered with an error status, HTML (SPA fallback) or nothing.
    pub misses: usize,
    pub out_of_scope: usize,
    pub budget_exhausted: bool,
    /// Scripts analysed again with exports from other chunks.
    pub linked: usize,
    /// Library versions looked up in OSV.
    pub osv_lookups: usize,
    pub errors: Vec<String>,
}

/// Source text held for re-analysis, at most this much in total.
const MAX_HELD_BYTES: usize = 256 * 1024 * 1024;

/// One analysed file, plus what's needed to link it with other files.
#[derive(Default)]
struct Analysed {
    report: Report,
    exports: ModuleTable,
    needs: Vec<String>,
    /// The source, kept when `needs` is not empty.
    src: Option<String>,
}

impl From<Report> for Analysed {
    fn from(report: Report) -> Self {
        Analysed { report, ..Default::default() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A seed: decided by content.
    Auto,
    Page,
    Script,
    Map,
}

/// One thing to fetch, with fallback URLs tried in order (e.g. a chunk whose base
/// path is unknown). The first candidate that returns real content wins.
#[derive(Debug, Clone)]
struct Job {
    kind: Kind,
    candidates: Vec<Url>,
    from: Option<String>,
    /// A miss is expected (guessed `.map`): never reported as an error.
    quiet: bool,
}

/// What a finished job hands back to the coordinator.
#[derive(Default)]
struct Outcome {
    reserved: usize,
    requests: usize,
    misses: usize,
    kind: Option<Kind>,
    reports: Vec<Analysed>,
    jobs: Vec<Job>,
    public_paths: Vec<String>,
    original_sources: usize,
    error: Option<String>,
}

struct Shared {
    client: reqwest::Client,
    cfg: CrawlConfig,
    last_start: Mutex<Instant>,
    /// `--save` index, one JSON line per saved file.
    save_index: Option<std::sync::Mutex<std::fs::File>>,
}

struct Fetched {
    url: Url,
    content_type: String,
    sourcemap_header: Option<String>,
    body: String,
    /// How the body was decoded (UTF-16 with a BOM, lossy UTF-8, …).
    meta: jsintel_analyze::InputMeta,
}

pub fn build_client(cfg: &CrawlConfig, scope: Arc<Scope>) -> Result<reqwest::Client, String> {
    let mut headers = HeaderMap::new();
    for (k, v) in &cfg.headers {
        let name =
            HeaderName::from_bytes(k.trim().as_bytes()).map_err(|e| format!("header {k}: {e}"))?;
        let value = HeaderValue::from_str(v.trim()).map_err(|e| format!("header {k}: {e}"))?;
        headers.insert(name, value);
    }
    // Redirects may not leave the scope, so credentials never follow a redirect elsewhere.
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            attempt.error("too many redirects")
        } else if scope.allows(attempt.url()) {
            attempt.follow()
        } else {
            attempt.stop()
        }
    });
    reqwest::Client::builder()
        .user_agent(cfg.user_agent.clone())
        .default_headers(headers)
        .timeout(cfg.timeout)
        .connect_timeout(Duration::from_secs(10))
        .redirect(policy)
        .build()
        .map_err(|e| e.to_string())
}

/// Crawl from `seeds`, calling `on_report` for every analysed file as soon as it's done.
pub async fn crawl(
    seeds: Vec<Url>,
    cfg: CrawlConfig,
    mut on_report: impl FnMut(Report),
) -> Result<CrawlStats, String> {
    let scope = Arc::new(if let Some(rules) = &cfg.scope_rules {
        Scope::rules(rules)?
    } else if cfg.exact_hosts {
        Scope::exact(&seeds, &cfg.extra_scope)
    } else {
        Scope::new(&seeds, &cfg.extra_scope, cfg.follow_any_host)
    });
    let save_index = match &cfg.save_dir {
        Some(dir) => {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("index.jsonl"))
                .map_err(|e| format!("{}: {e}", dir.display()))?;
            Some(std::sync::Mutex::new(f))
        }
        None => None,
    };
    let shared = Arc::new(Shared {
        client: build_client(&cfg, scope.clone())?,
        cfg: cfg.clone(),
        last_start: Mutex::new(Instant::now()),
        save_index,
    });

    let mut stats = CrawlStats::default();
    let mut queue: VecDeque<Job> = seeds
        .into_iter()
        .map(|u| Job { kind: Kind::Auto, candidates: vec![u], from: None, quiet: false })
        .collect();
    let mut claimed: HashSet<String> = HashSet::new();
    let mut seen_bodies: HashSet<String> = HashSet::new();
    let mut public_paths: Vec<String> = Vec::new();
    let mut in_flight = 0usize; // requests reserved by running tasks
    let mut tasks: JoinSet<Outcome> = JoinSet::new();
    let mut table = ModuleTable::default();
    let mut held: Vec<Analysed> = Vec::new();
    let mut held_bytes = 0usize;

    loop {
        while tasks.len() < cfg.concurrency.max(1) && !stats.budget_exhausted {
            let Some(mut job) = queue.pop_front() else { break };
            job.candidates.retain(|u| {
                let ok = scope.allows(u);
                stats.out_of_scope += !ok as usize;
                ok && !claimed.contains(&key(u))
            });
            if job.candidates.is_empty() {
                continue;
            }
            let room = cfg.max_requests.saturating_sub(stats.requests + in_flight);
            if room == 0 {
                stats.budget_exhausted = true;
                break;
            }
            job.candidates.truncate(room);
            for u in &job.candidates {
                claimed.insert(key(u));
            }
            in_flight += job.candidates.len();
            tasks.spawn(run_job(shared.clone(), job, public_paths.clone()));
        }

        let Some(done) = tasks.join_next().await else { break };
        let out = match done {
            Ok(o) => o,
            Err(e) => {
                stats.errors.push(format!("task failed: {e}"));
                continue;
            }
        };
        in_flight -= out.reserved;
        stats.requests += out.requests;
        stats.misses += out.misses;
        stats.original_sources += out.original_sources;
        match out.kind {
            Some(Kind::Page) => stats.pages += 1,
            Some(Kind::Script) => stats.scripts += 1,
            Some(Kind::Map) => stats.sourcemaps += 1,
            _ => {}
        }
        stats.errors.extend(out.error);
        for p in out.public_paths {
            if !public_paths.contains(&p) {
                public_paths.push(p);
            }
        }
        for mut a in out.reports {
            if !seen_bodies.insert(a.report.sha256.clone()) {
                stats.duplicates += 1;
                continue;
            }
            table.extend(std::mem::take(&mut a.exports));
            let size = a.src.as_ref().map_or(0, String::len);
            let link = !a.needs.is_empty() && size > 0 && held_bytes + size <= MAX_HELD_BYTES;
            if !link {
                a.src = None;
            }
            held_bytes += a.src.as_ref().map_or(0, String::len);
            // With OSV on, files with libraries wait for the lookup at the end.
            if link || (cfg.osv.is_some() && !a.report.libraries.is_empty()) {
                held.push(a);
            } else {
                on_report(a.report);
            }
        }
        queue.extend(out.jobs);
    }
    if !queue.is_empty() {
        stats.budget_exhausted = true;
    }

    // Link: analyse held scripts again now that every chunk's exports are known.
    let table = Arc::new(table);
    let mut last = Vec::with_capacity(held.len());
    for a in held {
        let Some(src) = a.src.filter(|_| table.provides(&a.needs)) else {
            last.push(a.report);
            continue;
        };
        let (file, from) = (a.report.file.clone(), a.report.discovered_from.clone());
        let (sha, bytes, input) = (a.report.sha256.clone(), a.report.bytes, a.report.input.clone());
        let (opts, t) = (cfg.analyze.clone(), table.clone());
        match tokio::task::spawn_blocking(move || analyze_linked(&file, &src, &opts, &t).report).await {
            Ok(mut r) => {
                r.discovered_from = from;
                // Same response as the first pass: keep how it was read.
                (r.sha256, r.bytes, r.input) = (sha, bytes, input);
                stats.linked += 1;
                last.push(r);
            }
            Err(_) => last.push(a.report),
        }
    }

    if let Some(base) = &cfg.osv {
        let libs = osv::unique(last.iter().flat_map(|r| &r.libraries));
        if !libs.is_empty() {
            let found = match osv::Osv::new(base, &cfg.user_agent, cfg.timeout) {
                Ok(o) => o.lookup(&libs).await,
                Err(e) => Err(e),
            };
            match found {
                Ok(adv) => {
                    stats.osv_lookups = libs.len();
                    for r in &mut last {
                        osv::apply(&mut r.libraries, &adv);
                    }
                }
                // Keep the built-in advisories and say why.
                Err(e) => stats.errors.push(format!("OSV lookup failed, built-in advisories kept: {e}")),
            }
        }
    }
    for r in last {
        on_report(r);
    }
    Ok(stats)
}

/// Normalised identity of a URL (fragment removed).
fn key(u: &Url) -> String {
    let mut u = u.clone();
    u.set_fragment(None);
    u.to_string()
}

async fn fetch(shared: &Shared, url: &Url) -> Result<Fetched, String> {
    if !shared.cfg.delay.is_zero() {
        let mut last = shared.last_start.lock().await;
        let next = *last + shared.cfg.delay;
        let now = Instant::now();
        if next > now {
            tokio::time::sleep(next - now).await;
        }
        *last = Instant::now();
    }
    let mut resp = shared.client.get(url.clone()).send().await.map_err(|e| error_chain(&e))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    let header = |name: &str| {
        resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
    };
    let content_type = header(CONTENT_TYPE.as_str()).unwrap_or_default().to_ascii_lowercase();
    let sourcemap_header = header("sourcemap").or_else(|| header("x-sourcemap"));
    let final_url = resp.url().clone();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        body.extend_from_slice(&chunk);
        if body.len() > shared.cfg.max_bytes {
            return Err(format!("larger than {} bytes", shared.cfg.max_bytes));
        }
    }
    // Same decoding as local files: BOMs, UTF-16, and lossy UTF-8 marked as such.
    let decoded = jsintel_analyze::decode(&body, jsintel_analyze::EncodingChoice::Auto);
    let meta = jsintel_analyze::InputMeta::from_bytes(&decoded, &body);
    Ok(Fetched { url: final_url, content_type, sourcemap_header, body: decoded.text, meta })
}

/// "error sending request" alone says nothing: include the causes (TLS, DNS, …).
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let s = c.to_string();
        if !out.contains(&s) {
            out.push_str(": ");
            out.push_str(&s);
        }
        cur = c.source();
    }
    out
}

fn looks_html(f: &Fetched) -> bool {
    f.content_type.contains("html") || f.body.trim_start().starts_with('<')
}

/// Strip the anti-XSSI prefix some servers put in front of JSON.
fn strip_xssi(s: &str) -> &str {
    let t = s.trim_start();
    if t.starts_with(")]}") {
        t.split_once('\n').map(|x| x.1).unwrap_or("")
    } else {
        t
    }
}

fn looks_sourcemap(f: &Fetched) -> bool {
    let t = strip_xssi(&f.body);
    t.starts_with('{') && (t.contains("\"mappings\"") || t.contains("\"sections\""))
}

/// What the fetched body really is, given what we expected. `None` = a miss
/// (most often an SPA serving index.html for every unknown path).
fn classify(expected: Kind, f: &Fetched) -> Option<Kind> {
    match expected {
        Kind::Auto | Kind::Page if looks_html(f) => Some(Kind::Page),
        Kind::Auto if looks_sourcemap(f) => Some(Kind::Map),
        Kind::Auto | Kind::Script if !looks_html(f) => Some(Kind::Script),
        Kind::Map if looks_sourcemap(f) => Some(Kind::Map),
        _ => None,
    }
}

async fn run_job(shared: Arc<Shared>, job: Job, public_paths: Vec<String>) -> Outcome {
    let mut out = Outcome { reserved: job.candidates.len(), ..Default::default() };
    let mut last_err = None;
    for url in &job.candidates {
        out.requests += 1;
        match fetch(&shared, url).await {
            Ok(f) => match classify(job.kind, &f) {
                Some(kind) => {
                    out.kind = Some(kind);
                    if let Some(dir) = &shared.cfg.save_dir {
                        if let Err(e) = save(dir, &f.url, &f.body, kind, shared.save_index.as_ref()) {
                            out.error = Some(format!("saving {}: {e}", f.url));
                        }
                    }
                    process(&shared, kind, f, job.from.clone(), &public_paths, &mut out).await;
                    return out;
                }
                None => out.misses += 1,
            },
            Err(e) => {
                out.misses += 1;
                last_err = Some(e);
            }
        }
    }
    // Only seeds and explicit references are worth an error line; guesses and
    // fallback candidates fail routinely.
    if !job.quiet && job.candidates.len() == 1 {
        if let Some(e) = last_err {
            out.error = Some(format!("{}: {e}", job.candidates[0]));
        }
    }
    out
}

/// Where a fetched URL is stored: `DIR/<host>[_port]/<path>`. Every path segment is
/// reduced to safe characters, so nothing can escape `dir`.
fn save_path(dir: &Path, url: &Url, kind: Kind) -> PathBuf {
    let clean = |s: &str| -> String {
        let c: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect();
        if c.is_empty() || c.chars().all(|c| c == '.') { "_".into() } else { c.chars().take(120).collect() }
    };
    let host = match url.port() {
        Some(p) => format!("{}_{p}", url.host_str().unwrap_or("host")),
        None => url.host_str().unwrap_or("host").to_string(),
    };
    let mut p = dir.join(clean(&host));
    let segs: Vec<&str> = url.path_segments().map(|s| s.filter(|s| !s.is_empty()).collect()).unwrap_or_default();
    for s in &segs {
        p.push(clean(s));
    }
    // A page is always a directory (`/a/b` → `a/b/index.html`), so `/a/b/c` can be saved too.
    if kind == Kind::Page {
        p.push("index.html");
    } else if segs.is_empty() || url.path().ends_with('/') {
        p.push("index");
    }
    // The query goes before the extension (`a.js?v=1.2` → `a__v_1.2.js`), so a saved file keeps
    // the extension that tells a later directory run what it is.
    if let Some(q) = url.query() {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let named = match name.rsplit_once('.') {
            Some((stem, ext))
                if !stem.is_empty() && !ext.is_empty() && ext.len() <= 5 && ext.bytes().all(|b| b.is_ascii_alphanumeric()) =>
            {
                format!("{stem}__{}.{ext}", clean(q))
            }
            _ => format!("{name}__{}", clean(q)),
        };
        p.set_file_name(named);
    }
    p
}

fn save(
    dir: &Path,
    url: &Url,
    body: &str,
    kind: Kind,
    index: Option<&std::sync::Mutex<std::fs::File>>,
) -> std::io::Result<()> {
    use std::io::Write;
    let p = save_path(dir, url, kind);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if let Some(index) = index {
        let kind = match kind {
            Kind::Page => "page",
            Kind::Script => "script",
            Kind::Map => "map",
            Kind::Auto => "auto",
        };
        let rel = p.strip_prefix(dir).unwrap_or(&p).to_string_lossy();
        let line = serde_json::json!({"path": rel, "url": url.as_str(), "kind": kind}).to_string();
        let mut f = index.lock().unwrap_or_else(|e| e.into_inner());
        writeln!(f, "{line}")?;
    }
    std::fs::write(p, body)
}

/// Analyse on a blocking thread: parsing is CPU-bound and recursion-heavy (the runtime
/// gives blocking threads a large stack, see the CLI).
async fn analyze_blocking_with(file: String, src: String, meta: jsintel_analyze::InputMeta, opts: Options) -> Analysed {
    tokio::task::spawn_blocking(move || {
        let a = jsintel_analyze::analyze_decoded(&file, &src, meta, &opts, &ModuleTable::default());
        let keep = !a.needs.is_empty();
        Analysed { report: a.report, exports: a.exports, needs: a.needs, src: keep.then_some(src) }
    })
    .await
    .unwrap_or_else(|e| {
        let why = format!("analysis failed: {e}");
        let input = jsintel_core::InputInfo {
            status: jsintel_core::AnalysisStatus::Failed,
            diagnostics: vec![jsintel_core::Diagnostic { code: "analysis-failed".into(), message: why.clone() }],
            ..Default::default()
        };
        Report { skipped: Some(why), input: Some(input), ..Default::default() }.into()
    })
}

async fn process(
    shared: &Shared,
    kind: Kind,
    f: Fetched,
    from: Option<String>,
    public_paths: &[String],
    out: &mut Outcome,
) {
    let opts = shared.cfg.analyze.clone();
    match kind {
        Kind::Page => {
            let hs = html_scripts(&f.body);
            let base = hs
                .base_href
                .as_deref()
                .and_then(|b| f.url.join(b).ok())
                .unwrap_or_else(|| f.url.clone());
            for src in &hs.external {
                if let Ok(u) = base.join(src) {
                    out.jobs.push(Job {
                        kind: Kind::Script,
                        candidates: vec![u],
                        from: Some(f.url.to_string()),
                        quiet: false,
                    });
                }
            }
            // The page is analysed as one HTML document, as a saved copy would be: its inline
            // scripts (each checked on its own) give the syntax tree, the whole markup goes to the
            // secret rules (attributes, data blocks). Pages without inline code still get the
            // secret pass.
            let mut a = analyze_blocking_with(f.url.to_string(), f.body.clone(), f.meta.clone(), opts.clone()).await;
            a.report.discovered_from = from;
            follow_scripts(&a.report, &base, public_paths, out);
            out.reports.push(a);
        }
        Kind::Script => {
            let mut a = analyze_blocking_with(f.url.to_string(), f.body.clone(), f.meta.clone(), opts.clone()).await;
            a.report.discovered_from = from;
            let r = &a.report;
            if let Some(pp) = &r.public_path {
                out.public_paths.push(pp.clone());
            }
            follow_scripts(r, &f.url, public_paths, out);

            let mut maps: Vec<Url> = Vec::new();
            for m in r.sourcemaps.iter().chain(f.sourcemap_header.iter()) {
                if m.starts_with("inline") {
                    if let Some(json) = inline_sourcemap(&f.body) {
                        let n = analyze_map(shared, &format!("{}!inline-map", f.url), &json, out).await;
                        out.original_sources += n;
                    }
                } else if let Ok(u) = f.url.join(m) {
                    maps.push(u);
                }
            }
            let guessed = maps.is_empty() && r.sourcemaps.is_empty() && shared.cfg.guess_maps;
            if guessed {
                if let Ok(u) = Url::parse(&format!("{}.map", f.url.as_str().split(['?', '#']).next().unwrap_or(""))) {
                    maps.push(u);
                }
            }
            for u in maps {
                out.jobs.push(Job { kind: Kind::Map, candidates: vec![u], from: Some(f.url.to_string()), quiet: guessed });
            }
            out.reports.push(a);
        }
        Kind::Map => {
            let n = analyze_map(shared, f.url.as_str(), &f.body, out).await;
            out.original_sources += n;
        }
        Kind::Auto => {}
    }
}

/// Analyse every recovered original source of a map. Returns how many were analysed.
async fn analyze_map(shared: &Shared, map_name: &str, json: &str, out: &mut Outcome) -> usize {
    let sources = match sourcemap_sources(strip_xssi(json), shared.cfg.include_vendor) {
        Ok(s) => s,
        Err(e) => {
            out.error = Some(format!("{map_name}: {e}"));
            return 0;
        }
    };
    let n = sources.len();
    let opts = shared.cfg.analyze.clone();
    let map_name = map_name.to_string();
    let json = strip_xssi(json).to_string();
    let reports = tokio::task::spawn_blocking(move || {
        let mut out: Vec<_> = sources
            .into_iter()
            .map(|s| {
                let mut r = analyze(&format!("{map_name}!{}", s.path), &s.content, &opts);
                r.discovered_from = Some(map_name.clone());
                // Original sources import modules by bundler path, not by URL: don't follow.
                r.scripts.clear();
                r
            })
            .collect();
        // The npm packages the map's paths name: a report for the map itself.
        let libs = jsintel_analyze::sourcemap_libraries(&json, &opts);
        if !libs.is_empty() {
            let mut r = analyze(&map_name, "", &opts);
            r.bytes = json.len();
            r.sha256 = jsintel_analyze::sha256_hex(json.as_bytes());
            r.libraries = libs;
            out.push(r);
        }
        out
    })
    .await
    .unwrap_or_default();
    out.reports.extend(reports.into_iter().map(Analysed::from));
    n
}

fn follow_scripts(r: &Report, base: &Url, public_paths: &[String], out: &mut Outcome) {
    let mut pps: Vec<String> = r.public_path.iter().cloned().collect();
    pps.extend(public_paths.iter().filter(|p| Some(*p) != r.public_path.as_ref()).cloned());
    for s in &r.scripts {
        let candidates = candidates(s, base, &pps);
        if !candidates.is_empty() {
            out.jobs.push(Job {
                kind: Kind::Script,
                candidates,
                from: Some(r.file.clone()),
                quiet: true,
            });
        }
    }
}

/// Where a script reference may live, most likely first.
///
/// Chunk names like `static/js/12.ab.chunk.js` are relative to webpack's public path,
/// which may be a constant (`r.p="/static/"`), the site root, or "auto" (the directory
/// of the current script). Next.js manifest paths live under `/_next/`.
pub fn candidates(s: &ScriptRef, base: &Url, public_paths: &[String]) -> Vec<Url> {
    let r = s.url.as_str();
    let mut out: Vec<Url> = Vec::new();
    let mut push = |u: Option<Url>| {
        if let Some(u) = u.filter(|u| matches!(u.scheme(), "http" | "https")) {
            if !out.contains(&u) {
                out.push(u);
            }
        }
    };
    if r.contains("://") || r.starts_with("//") || r.starts_with('/') || r.starts_with("./") || r.starts_with("../") {
        push(base.join(r).ok());
        return out;
    }
    if s.source == ScriptSource::NextManifest {
        let prefix = base.path().find("/_next/").map(|i| &base.path()[..i + 7]).unwrap_or("/_next/");
        push(base.join(&format!("{prefix}{r}")).ok());
        return out;
    }
    for pp in public_paths {
        if pp.contains("://") || pp.starts_with('/') {
            push(base.join(pp).ok().and_then(|p| p.join(r).ok()));
        }
    }
    push(base.join(&format!("/{r}")).ok());
    push(base.join(r).ok()); // relative to the current script's directory ("auto")
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_paths_stay_inside_the_directory() {
        let d = Path::new("/out");
        let p = |u: &str, k| save_path(d, &Url::parse(u).unwrap(), k);
        assert_eq!(p("https://app.example.com/", Kind::Page), Path::new("/out/app.example.com/index.html"));
        // The query goes before the extension, so directory mode still recognises the file.
        assert_eq!(p("https://app.example.com/assets/a.js?v=1", Kind::Script), Path::new("/out/app.example.com/assets/a__v_1.js"));
        assert_eq!(
            p("https://app.example.com/j/jquery-3.6.2.min.js?ver=1.2", Kind::Script),
            Path::new("/out/app.example.com/j/jquery-3.6.2.min__ver_1.2.js")
        );
        assert_eq!(p("https://app.example.com/b?node=17", Kind::Page), Path::new("/out/app.example.com/b/index__node_17.html"));
        assert_eq!(p("https://app.example.com/api/data?x=1", Kind::Script), Path::new("/out/app.example.com/api/data__x_1"));
        // Pages are directories, so both /o/r and /o/r/issues can be saved.
        assert_eq!(p("https://github.com/o/r", Kind::Page), Path::new("/out/github.com/o/r/index.html"));
        assert_eq!(p("https://github.com/o/r/issues", Kind::Page), Path::new("/out/github.com/o/r/issues/index.html"));
        // The URL parser resolves `%2e%2e` itself: still inside the host's directory.
        assert_eq!(p("http://127.0.0.1:8080/x/%2e%2e/%2e%2e/etc/passwd", Kind::Script), Path::new("/out/127.0.0.1_8080/etc/passwd"));
        for u in ["https://a.com/../../etc/passwd", "https://a.com/..%2f..%2fetc", "https://a.com/a/./b"] {
            assert!(p(u, Kind::Script).starts_with("/out/a.com"), "{u}");
        }
    }
}
