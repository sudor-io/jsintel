mod ai;
mod diff;
mod output;
mod style;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, ValueEnum};
use jsintel_analyze::{EncodingChoice, LanguageChoice, MAX_SAFE_NESTING, ModuleTable, Options, RECOMMENDED_STACK};
use jsintel_core::{AnalysisStatus, Confidence, Diagnostic, DomFlow, Endpoint, GraphqlOp, InputInfo, Library, Report};
use jsintel_fetch::{CrawlConfig, CrawlStats, crawl, osv};
use rayon::prelude::*;
use style::paint;
use url::Url;
use walkdir::WalkDir;

#[derive(Copy, Clone, ValueEnum)]
enum Format {
    /// One JSON report per file, one per line, then a summary record (schema jsintel-report/1).
    Jsonl,
    /// Human-readable summary.
    Text,
    /// One JSON document: inputs, findings, summary (schema jsintel-report/1).
    Json,
    /// SARIF 2.1.0: sensitive secrets, confirmed advisories, DOM XSS hints.
    Sarif,
}

#[derive(Copy, Clone, ValueEnum)]
enum ColorWhen {
    /// Colour when writing to a terminal (and NO_COLOR is not set).
    Auto,
    Always,
    Never,
}

impl ColorWhen {
    fn choice(self) -> anstream::ColorChoice {
        match self {
            ColorWhen::Auto => anstream::ColorChoice::Auto,
            ColorWhen::Always => anstream::ColorChoice::Always,
            ColorWhen::Never => anstream::ColorChoice::Never,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum EncodingArg {
    /// UTF-8 (BOM optional) or UTF-16 with a BOM; BOM-less UTF-16 by its byte pattern.
    Auto,
    #[value(name = "utf-8")]
    Utf8,
    #[value(name = "utf-16le")]
    Utf16le,
    #[value(name = "utf-16be")]
    Utf16be,
}

#[derive(Copy, Clone, ValueEnum)]
enum LanguageArg {
    /// From the file name and content: HTML documents, TypeScript retry on parse errors.
    Auto,
    Javascript,
    Typescript,
    Jsx,
    Tsx,
}

/// Highest `--max-file-size`. Peak memory measured at about 50 bytes per input byte (1.1 GB
/// for a 20 MB bundle, 4.8 GB for 100 MB; README "Limits"), so 128 MiB needs about 6.5 GB.
const MAX_FILE_SIZE_CAP: u64 = 128 << 20;

fn file_size_arg(s: &str) -> Result<u64, String> {
    let v = jsintel_analyze::parse_size(s)?;
    if v > MAX_FILE_SIZE_CAP {
        return Err(format!("{v} bytes is above the supported maximum of {MAX_FILE_SIZE_CAP} bytes (128 MiB; peak memory is about 50 bytes per input byte)"));
    }
    Ok(v)
}

fn nesting_arg(s: &str) -> Result<u64, String> {
    let v: u64 = s.trim().parse().map_err(|_| format!("'{s}' is not a positive whole number"))?;
    if v == 0 {
        return Err("the nesting limit must be at least 1".into());
    }
    if v > MAX_SAFE_NESTING as u64 {
        return Err(format!(
            "{v} is above {MAX_SAFE_NESTING}, the deepest nesting verified safe for the parser (deeper input can overflow the stack and abort the process)"
        ));
    }
    Ok(v)
}

#[derive(Copy, Clone, ValueEnum)]
enum LibPolicyArg {
    /// Library-specific explicit evidence first; weaker evidence never overrides it;
    /// disagreement and database ties give no version (default).
    Conservative,
    /// Experimental: one vote per independent evidence group.
    Majority,
    /// Experimental: reliability-weighted evidence; needs --lib-weights.
    Weighted,
}

#[derive(Copy, Clone, ValueEnum)]
enum MinConf {
    Low,
    Medium,
    High,
}

/// Static JavaScript analysis for attack-surface discovery.
///
/// Give files/directories to analyse them, or http(s) URLs to crawl: pages, their
/// scripts, every lazy chunk the bundles can load, and their source maps.
///
/// A `.jsonl` input is the output of an earlier run (`-f jsonl`) and is read back as is.
/// With `--diff OLD.jsonl`, only the changes against that earlier run are printed:
/// `jsintel --diff monday.jsonl https://app.example.com/` (exit code 3 = changes).
#[derive(Parser)]
#[command(name = "jsintel", version, before_help = style::help_logo())]
struct Cli {
    /// Files, directories, "-" for stdin, or http(s):// URLs to crawl.
    #[arg(required = true)]
    inputs: Vec<String>,
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Drop endpoints and secrets below this confidence.
    #[arg(short = 'c', long, value_enum, default_value_t = MinConf::Low)]
    min_confidence: MinConf,
    /// Print secret values in full (redacted by default).
    #[arg(long)]
    show_secrets: bool,
    /// Skip inputs larger than this (raw or decoded). Units: B, KB, MB, GB (10³…) or KiB,
    /// MiB, GiB (2¹⁰…); default 20MiB = 20971520 bytes; at most 128MiB. Peak memory is
    /// about 50 bytes per input byte.
    #[arg(long, value_name = "SIZE", value_parser = file_size_arg, default_value = "20MiB")]
    max_file_size: u64,
    /// Skip inputs whose bracket nesting is deeper than this (default 10000; at most
    /// 100000, half of the deepest nesting verified safe).
    #[arg(long, value_name = "N", value_parser = nesting_arg, default_value_t = jsintel_analyze::DEFAULT_MAX_NESTING as u64)]
    max_nesting_depth: u64,
    /// File extensions analysed when walking a directory, comma-separated (files named
    /// explicitly are always analysed). Default: js,mjs,cjs,jsx,ts,tsx,mts,cts,vue,svelte,html,htm
    /// (`.d.ts` declarations are skipped).
    #[arg(long, value_name = "LIST")]
    ext: Option<String>,
    /// Input encoding.
    #[arg(long, value_enum, default_value_t = EncodingArg::Auto)]
    encoding: EncodingArg,
    /// Parse mode. A chosen mode is used as is, without fallbacks.
    #[arg(long, value_enum, default_value_t = LanguageArg::Auto)]
    language: LanguageArg,
    /// Coloured text output.
    #[arg(long, value_enum, default_value_t = ColorWhen::Auto, value_name = "WHEN")]
    color: ColorWhen,
    /// Don't print the logo banner (it is only shown when stderr is a terminal).
    #[arg(long)]
    no_banner: bool,
    /// Print only what changed since an earlier run saved with `-f jsonl`.
    #[arg(long, value_name = "OLD.jsonl")]
    diff: Option<PathBuf>,
    /// Look detected library versions up in OSV (osv.dev) instead of the small
    /// built-in advisory table. Sends package names and versions to api.osv.dev.
    #[arg(long)]
    osv: bool,
    /// Look detected library versions up in an OSV export on disk (a directory of OSV JSON
    /// records, e.g. osv.dev's npm export unzipped, or one JSON file). Nothing is sent anywhere.
    #[arg(long, value_name = "PATH")]
    osv_db: Option<PathBuf>,
    /// Read library versions from an offline release database: a version database built by
    /// tools/libfp/versions_db.py (function and string features of every release; the releases
    /// that fit the file best, ties kept), or the older string database of tools/libfp/releases.py.
    /// Default: the JSINTEL_LIB_DB environment variable, if set.
    #[arg(long, value_name = "PATH")]
    lib_db: Option<PathBuf>,
    /// How library versions are decided from their evidence. The experimental policies are
    /// not calibrated; their support values are not probabilities.
    #[arg(long, value_enum, default_value_t = LibPolicyArg::Conservative)]
    lib_version_policy: LibPolicyArg,
    /// Versioned weights file for --lib-version-policy weighted (schema jsintel-lib-weights/1).
    #[arg(long, value_name = "FILE")]
    lib_weights: Option<PathBuf>,

    /// Crawl: maximum HTTP requests in total.
    #[arg(long, default_value_t = 1000)]
    max_requests: usize,
    /// Crawl: parallel requests.
    #[arg(long, default_value_t = 8)]
    concurrency: usize,
    /// Crawl: minimum milliseconds between request starts.
    #[arg(long, default_value_t = 0)]
    delay_ms: u64,
    /// Crawl: request timeout in seconds.
    #[arg(long, default_value_t = 20)]
    timeout: u64,
    /// Crawl: extra host/site in scope (repeatable), e.g. a CDN domain.
    #[arg(long = "scope")]
    scope: Vec<String>,
    /// Crawl: follow scripts on any host. Use with care.
    #[arg(long)]
    any_host: bool,
    /// Crawl: only the seeds' hosts and --scope hosts exactly (not other hosts of the
    /// same site). For programs whose scope lists hosts.
    #[arg(long)]
    exact_hosts: bool,
    /// Crawl: keep every fetched page, script and source map in this directory
    /// (with DIR/index.jsonl mapping files to URLs).
    #[arg(long, value_name = "DIR")]
    save: Option<PathBuf>,
    /// Crawl: program scope as JSON (roots, include/exclude exact hosts, *.suffixes
    /// and globs; exclusions win). Replaces the seed-based scope.
    #[arg(long, value_name = "FILE")]
    scope_file: Option<PathBuf>,
    /// Crawl: extra request header (repeatable), e.g. -H "Cookie: session=…".
    #[arg(short = 'H', long = "header")]
    headers: Vec<String>,
    /// Crawl: don't try <script>.map when a script names no source map.
    #[arg(long)]
    no_guess_maps: bool,
    /// Also analyse node_modules sources recovered from source maps (crawl and local maps).
    #[arg(long)]
    include_vendor: bool,
    /// Local files: don't read source maps (the `.map` a file references or that sits next to
    /// it as `<file>.map`, or an inline map). Maps name the bundled npm packages and recover the
    /// application's original sources.
    #[arg(long)]
    no_sourcemaps: bool,
    /// Opt-in AI review of the local inputs: PROVIDER:MODEL[:KEY], e.g. `nvidia:MODEL`,
    /// `openrouter:MODEL:free`, `ollama:qwen2.5-coder:7b`. The key comes from the provider's
    /// variable (e.g. NVIDIA_API_KEY), JSINTEL_AI_API_KEY, `:env:NAME`, or the spec itself
    /// (warned: shell history). Code is redacted and sent only after consent. Model output is
    /// reported as inference, separately from the findings. Not with URL inputs.
    #[arg(long, value_name = "PROVIDER:MODEL[:KEY]")]
    ai_scan: Option<String>,
    /// With --ai-scan: print the exact redacted requests on stderr; send nothing.
    #[arg(long, requires = "ai_scan")]
    ai_dry_run: bool,
    /// With --ai-scan: consent without a prompt (scripts, CI).
    #[arg(long, requires = "ai_scan")]
    ai_yes: bool,
    /// With --ai-scan: input-token budget for the run; chunks beyond it are listed as not sent.
    #[arg(long, value_name = "N", requires = "ai_scan", default_value_t = ai::DEFAULT_MAX_TOKENS)]
    ai_max_tokens: usize,
}

/// Extensions picked up when walking a directory: every input type the analyser parses
/// (JavaScript, TypeScript, Vue/Svelte components, HTML pages with inline scripts).
/// `--ext` replaces the list (`--ext js,mjs,cjs,jsx` restores the 0.1 behaviour).
const EXTS: &[&str] = &["js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts", "vue", "svelte", "html", "htm"];

/// Type declarations (`x.d.ts`) hold no runtime code: skipped when walking directories.
fn is_declaration_file(p: &Path) -> bool {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
    [".d.ts", ".d.mts", ".d.cts"].iter().any(|s| name.ends_with(s))
}

/// Source bytes that may be analysed alongside the largest file.
const MIN_BUDGET: u64 = 4 << 20;

/// Caps the total size of files being analysed at once.
struct ByteBudget {
    used: std::sync::Mutex<u64>,
    freed: std::sync::Condvar,
    cap: u64,
}

struct Held<'b> {
    budget: &'b ByteBudget,
    n: u64,
}

impl ByteBudget {
    fn new(cap: u64) -> Self {
        ByteBudget { used: std::sync::Mutex::new(0), freed: std::sync::Condvar::new(), cap }
    }

    /// Waits until `n` more bytes fit (a file larger than the cap runs when nothing else does).
    fn acquire(&self, n: u64) -> Held<'_> {
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        while *used > 0 && *used + n > self.cap {
            used = self.freed.wait(used).unwrap_or_else(|e| e.into_inner());
        }
        *used += n;
        Held { budget: self, n }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        let mut used = self.budget.used.lock().unwrap_or_else(|e| e.into_inner());
        *used -= self.n;
        self.budget.freed.notify_all();
    }
}

fn is_map_file(p: &Path) -> bool {
    p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("map"))
}

/// A source map's packages join `report`'s libraries; its original sources (application code,
/// and vendor code with `--include-vendor`) are analysed as `<map>!<path>`.
fn read_map(map_name: &str, json: &str, report: &mut Report, opts: &Options, include_vendor: bool) -> Vec<Report> {
    let t = json.trim_start();
    // an XSSI guard line (`)]}'`) may precede the JSON
    let json = if t.starts_with(")]}") { t.split_once('\n').map_or("", |x| x.1) } else { t };
    jsintel_analyze::merge_libraries(&mut report.libraries, jsintel_analyze::sourcemap_libraries(json, opts));
    let Ok(sources) = jsintel_analyze::extract::sourcemap_sources(json, include_vendor) else { return vec![] };
    sources
        .into_iter()
        .map(|s| {
            let mut r = jsintel_analyze::analyze(&format!("{map_name}!{}", s.path), &s.content, opts);
            r.discovered_from = Some(map_name.to_string());
            // original sources import modules by bundler path, not by URL
            r.scripts.clear();
            r
        })
        .collect()
}

/// The source maps of a local file: an inline map, the `.map` it references (a relative or
/// `file:` path; no network), or `<file>.map` next to it when it references none.
fn local_maps(file: &Path, report: &mut Report, text: &str, opts: &Options, include_vendor: bool) -> Vec<Report> {
    let dir = file.parent().unwrap_or(Path::new("."));
    let mut maps: Vec<(String, String)> = Vec::new();
    let read = |p: &Path| -> Option<String> {
        let meta = std::fs::metadata(p).ok()?;
        (meta.is_file() && meta.len() <= opts.max_bytes as u64).then(|| std::fs::read(p).ok()).flatten().map(|b| String::from_utf8_lossy(&b).into_owned())
    };
    for m in report.sourcemaps.clone() {
        if m.starts_with("inline") {
            if let Some(json) = jsintel_analyze::extract::inline_sourcemap(text) {
                maps.push((format!("{}!inline-map", file.display()), json));
            }
        } else if !m.contains("://") || m.starts_with("file://") {
            let rel = m.trim_start_matches("file://").split(['?', '#']).next().unwrap_or("");
            let p = dir.join(rel);
            if let Some(json) = read(&p) {
                maps.push((p.display().to_string(), json));
            }
        }
    }
    if report.sourcemaps.is_empty() {
        let mut guess = file.as_os_str().to_owned();
        guess.push(".map");
        let p = PathBuf::from(guess);
        if let Some(json) = read(&p) {
            maps.push((p.display().to_string(), json));
        }
    }
    let mut out = Vec::new();
    for (name, json) in maps {
        out.extend(read_map(&name, &json, report, opts, include_vendor));
    }
    out
}

/// Files given explicitly are always analysed; directories are walked for `exts`
/// (compared case-insensitively). A directory written by `--save` is read completely: files its
/// `index.jsonl` lists as scripts or pages, and older save names that put the query after the
/// extension (`a.js__v_1.2`), are kept whatever their extension. Every other file left out is
/// counted, never dropped silently.
fn collect(paths: &[PathBuf], exts: &[String]) -> Collected {
    let mut c = Collected::default();
    let ext_ok = |e: &str| exts.iter().any(|x| x.eq_ignore_ascii_case(e));
    for p in paths {
        if !p.is_dir() {
            c.files.push(p.clone());
            continue;
        }
        let saved = saved_inputs(p);
        for e in WalkDir::new(p).sort_by_file_name().into_iter().filter_map(Result::ok).filter(|e| e.file_type().is_file()) {
            let f = e.into_path();
            if f.file_name().is_some_and(|n| n == "index.jsonl") || is_declaration_file(&f) {
                continue;
            }
            let by_ext = f.extension().and_then(|e| e.to_str()).is_some_and(ext_ok);
            // `name.js__query` (saves before 0.2): the extension sits before the first `__`.
            let old_save = f
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.split_once("__"))
                .and_then(|(head, _)| head.rsplit_once('.'))
                .is_some_and(|(_, e)| ext_ok(e));
            if by_ext || old_save || saved.contains(&f) {
                c.files.push(f);
            } else {
                c.skipped += 1;
            }
        }
    }
    c
}

#[derive(Default)]
struct Collected {
    files: Vec<PathBuf>,
    /// Files under the given directories left out (extension not in `--ext`).
    skipped: usize,
}

/// Scripts and pages a `--save` directory's `index.jsonl` lists (paths relative to it).
fn saved_inputs(dir: &Path) -> std::collections::HashSet<PathBuf> {
    let Ok(text) = std::fs::read_to_string(dir.join("index.jsonl")) else { return Default::default() };
    text.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| matches!(v.get("kind").and_then(|k| k.as_str()), Some("script" | "page")))
        .filter_map(|v| v.get("path").and_then(|p| p.as_str()).map(|p| dir.join(p)))
        .collect()
}

/// `--ext js,ts` → `["js", "ts"]` (leading dots and blanks ignored).
fn ext_list(arg: &Option<String>) -> Vec<String> {
    match arg {
        None => EXTS.iter().map(|e| e.to_string()).collect(),
        Some(s) => s
            .split(',')
            .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect(),
    }
}

/// An input read with a size limit.
enum Input {
    Bytes(Vec<u8>),
    /// Over the limit: not kept in memory; size and SHA-256 from a streaming pass.
    Oversized(u64, String),
}

/// Read at most `max` bytes into memory. A larger input (including one that grows while it
/// is read) is streamed through SHA-256 instead, so its report still identifies it.
fn read_bounded(p: &Path, max: u64) -> io::Result<Input> {
    use sha2::{Digest, Sha256};
    let mut r: Box<dyn Read> =
        if p == Path::new("-") { Box::new(io::stdin().lock()) } else { Box::new(std::fs::File::open(p)?) };
    let mut buf = Vec::new();
    // `take(max + 1)`: one byte more than allowed tells "exactly at the limit" from "over".
    (&mut r).take(max.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 <= max {
        return Ok(Input::Bytes(buf));
    }
    let mut h = Sha256::new();
    h.update(&buf);
    let mut total = buf.len() as u64;
    drop(buf);
    let mut chunk = vec![0u8; 1 << 16];
    loop {
        let n = r.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        h.update(&chunk[..n]);
        total += n as u64;
    }
    let sha: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok(Input::Oversized(total, sha))
}

fn read(p: &Path) -> io::Result<String> {
    let bytes = if p == Path::new("-") {
        let mut b = Vec::new();
        io::stdin().read_to_end(&mut b)?;
        b
    } else {
        std::fs::read(p)?
    };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Reports saved by an earlier `-f jsonl` run.
fn load_jsonl(p: &Path) -> Result<Vec<Report>, String> {
    let text = read(p).map_err(|e| format!("{}: {e}", p.display()))?;
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        // `type: "summary"` (and any later non-report record) is not a report; 0.1 reports have no type
        .filter(|(_, l)| serde_json::from_str::<serde_json::Value>(l).map_or(true, |v| v.get("type").and_then(|t| t.as_str()).is_none_or(|t| t == "report")))
        .map(|(i, l)| serde_json::from_str(l).map_err(|e| format!("{}:{}: {e}", p.display(), i + 1)))
        .collect()
}

fn is_jsonl(p: &str) -> bool {
    p.ends_with(".jsonl")
}

fn conf_label(c: Confidence) -> &'static str {
    match c {
        Confidence::High => "high",
        Confidence::Medium => "med ",
        Confidence::Low => "low ",
    }
}

fn write_endpoint(w: &mut impl Write, e: &Endpoint, suffix: &str) -> io::Result<()> {
    let m = e.method.as_deref().unwrap_or("?");
    write!(
        w,
        "  [{}] {:<7} {}",
        paint(style::confidence(e.confidence), conf_label(e.confidence)),
        paint(style::method(m), m),
        paint(style::BOLD, &e.url)
    )?;
    write!(w, "   {}", paint(style::DIM, format!("({}{suffix})", e.source)))?;
    for (label, v) in [("query", &e.query_params), ("body", &e.body_params), ("headers", &e.headers)] {
        if !v.is_empty() {
            write!(w, " {}{}", paint(style::DIM, format!("{label}=")), v.join(","))?;
        }
    }
    writeln!(w)
}

fn has_findings(r: &Report) -> bool {
    !(r.endpoints.is_empty()
        && r.secrets.is_empty()
        && r.routes.is_empty()
        && r.scripts.is_empty()
        && r.graphql.is_empty()
        && r.dom_flows.is_empty()
        && r.libraries.is_empty()
        && r.skipped.is_none())
}

fn write_graphql(w: &mut impl Write, g: &GraphqlOp) -> io::Result<()> {
    match (&g.name, &g.hash) {
        (_, Some(h)) => write!(w, "  {} {} sha256:{}…", paint(style::GRAPHQL, "[graphql]"), g.operation, &h[..h.len().min(16)])?,
        (Some(n), None) => write!(w, "  {} {} {}", paint(style::GRAPHQL, "[graphql]"), g.operation, paint(style::BOLD, n))?,
        (None, None) => write!(w, "  {} {} (anonymous)", paint(style::GRAPHQL, "[graphql]"), g.operation)?,
    }
    if !g.variables.is_empty() {
        write!(w, " {}{}", paint(style::DIM, "vars="), g.variables.join(","))?;
    }
    writeln!(w)
}

fn write_flow(w: &mut impl Write, f: &DomFlow, at: &str) -> io::Result<()> {
    write!(w, "  {} {} -> {}{}", paint(style::DOM, "[dom-xss?]"), f.source, paint(style::BOLD, &f.sink), paint(style::DIM, at))?;
    if let Some(n) = &f.note {
        write!(w, " {}", paint(style::DIM, format!("({n})")))?;
    }
    writeln!(w)
}

fn write_library(w: &mut impl Write, l: &Library) -> io::Result<()> {
    if !l.version_is_exact() && !l.version_candidates.is_empty() {
        let cands: Vec<&str> = l.version_candidates.iter().map(|c| c.version.as_str()).collect();
        let status = l.version_status.as_deref().unwrap_or("unknown");
        writeln!(
            w,
            "  {} {} {} {} — {status}: {}",
            paint(style::LIBRARY, "[library]"),
            paint(style::BOLD, &l.name),
            l.version,
            paint(style::DIM, format!("({})", l.evidence)),
            cands.join(", ")
        )?;
        for a in &l.possible_advisories {
            writeln!(w, "      {}", paint(style::DIM, format!("possible: {a}")))?;
        }
        return Ok(());
    }
    write!(w, "  {} {} {} {}", paint(style::LIBRARY, "[library]"), paint(style::BOLD, &l.name), l.version, paint(style::DIM, format!("({})", l.evidence)))?;
    if l.advisories.is_empty() {
        // a weak identity's advisories are possible only (they apply if the name is right)
        if !l.possible_advisories.is_empty() {
            writeln!(w, " — {} {}:", l.identity_confidence.as_deref().unwrap_or("weak"), paint(style::DIM, "identity, possible advisories"))?;
            for a in &l.possible_advisories {
                writeln!(w, "      {}", paint(style::DIM, format!("possible: {a}")))?;
            }
            return Ok(());
        }
        if l.advisories_from.starts_with("osv") {
            write!(w, " — no known vulnerabilities in OSV")?;
        }
        return writeln!(w);
    }
    let n = format!("{} advisor{}", l.advisories.len(), if l.advisories.len() == 1 { "y" } else { "ies" });
    writeln!(w, " — {} ({}):", paint(style::ADVISORY, n), l.advisories_from)?;
    for a in &l.advisories {
        writeln!(w, "      {}", paint(style::ADVISORY, a))?;
    }
    Ok(())
}

/// Page links are navigation, often hundreds per page: how many, and the hosts most of them lead
/// to. The machine formats list every one.
fn page_links_line(links: &[jsintel_core::PageLink]) -> String {
    let mut by: BTreeMap<&str, usize> = BTreeMap::new();
    for l in links {
        let host = l.url.split_once("//").filter(|(s, _)| s.is_empty() || s.ends_with(':')).map_or("this site", |(_, r)| {
            r.split(['/', '?']).next().unwrap_or(r)
        });
        *by.entry(host).or_default() += 1;
    }
    let mut hosts: Vec<(&str, usize)> = by.into_iter().collect();
    hosts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let more = hosts.len().saturating_sub(5);
    let mut parts: Vec<String> = hosts.iter().take(5).map(|(h, n)| format!("{h} {n}")).collect();
    if more > 0 {
        parts.push(format!("{more} more host(s)"));
    }
    format!("{} ({}); listed in the JSON formats", links.len(), parts.join(", "))
}

/// A library known only by weak evidence, with no version and no advisory: a lead to verify.
/// Many of them say little one by one, so the text output names them on one line.
fn is_library_lead(l: &Library) -> bool {
    l.identity_confidence.as_deref() == Some("low")
        && !l.version_is_exact()
        && l.advisories.is_empty()
        && l.possible_advisories.is_empty()
        && l.includes.is_empty()
}

/// Packages a library includes (its bundled dependencies), indented under it.
fn write_included(w: &mut impl Write, l: &Library, depth: usize) -> io::Result<()> {
    for i in &l.includes {
        write!(w, "{}", "  ".repeat(depth))?;
        write!(w, "  {} {} {}", paint(style::DIM, "[includes]"), paint(style::BOLD, &i.name), i.version)?;
        if !i.advisories.is_empty() {
            write!(w, " — {}", paint(style::ADVISORY, format!("{} advisor{}", i.advisories.len(), if i.advisories.len() == 1 { "y" } else { "ies" })))?;
        }
        writeln!(w)?;
        for a in &i.advisories {
            writeln!(w, "{}      {}", "  ".repeat(depth), paint(style::ADVISORY, a))?;
        }
        write_included(w, i, depth + 1)?;
    }
    Ok(())
}

fn print_text(r: &Report, w: &mut impl Write) -> io::Result<()> {
    write!(
        w,
        "{} {}  {}",
        paint(style::HEADER, "=="),
        paint(style::HEADER, &r.file),
        paint(style::DIM, format!("({} bytes, {} parse errors)", r.bytes, r.parse_errors))
    )?;
    if let Some(from) = &r.discovered_from {
        write!(w, "  {}", paint(style::DIM, format!("<- {from}")))?;
    }
    writeln!(w)?;
    if let Some(why) = &r.skipped {
        writeln!(w, "  {} {why}", paint(style::SKIPPED, "[skipped]"))?;
    }
    if let Some(i) = &r.input {
        let label = match i.status {
            AnalysisStatus::Failed => "[failed]",
            AnalysisStatus::Partial => "[partial]",
            _ => "[input]",
        };
        for d in i.diagnostics.iter().filter(|d| d.code != "size-limit" && d.code != "nesting-limit") {
            writeln!(w, "  {} {}", paint(style::SKIPPED, label), d.message)?;
        }
    }
    for e in &r.endpoints {
        write_endpoint(w, e, &format!(" @{}:{}", e.location.line, e.location.column))?;
    }
    for s in &r.secrets {
        let class = match s.class {
            jsintel_core::SecretClass::Sensitive => "sensitive",
            jsintel_core::SecretClass::Public => "public",
            jsintel_core::SecretClass::Unknown => "unknown",
            jsintel_core::SecretClass::Example => "example",
        };
        let st = style::secret(s.class);
        write!(
            w,
            "  {} {} {} {} {}",
            paint(st, "[secret]"),
            s.kind,
            paint(style::BOLD, &s.value),
            // a low-confidence unknown finding is a lead: shown, and said to be one
            paint(st, if s.class == jsintel_core::SecretClass::Unknown && s.confidence == jsintel_core::Confidence::Low {
                format!("[{class}, low confidence: verify]")
            } else {
                format!("[{class}, {:?}]", s.confidence)
            }),
            paint(style::DIM, format!("@{}:{}", s.location.line, s.location.column))
        )?;
        match &s.note {
            Some(n) => writeln!(w, "  {}", paint(style::DIM, format!("({n})")))?,
            None => writeln!(w)?,
        }
    }
    for route in &r.routes {
        writeln!(w, "  {} {route}", paint(style::ROUTE, "[route]"))?;
    }
    for g in &r.graphql {
        write_graphql(w, g)?;
    }
    for f in &r.dom_flows {
        write_flow(w, f, &format!(" @{}:{}", f.location.line, f.location.column))?;
    }
    for l in r.libraries.iter().filter(|l| !is_library_lead(l)) {
        write_library(w, l)?;
        write_included(w, l, 1)?;
    }
    let leads: Vec<&str> = r.libraries.iter().filter(|l| is_library_lead(l)).map(|l| l.name.as_str()).collect();
    if !leads.is_empty() {
        writeln!(w, "  {} {}", paint(style::LIBRARY, "[libraries, low confidence: verify]"), leads.join(", "))?;
    }
    if !r.scripts.is_empty() {
        let mut by: BTreeMap<String, usize> = BTreeMap::new();
        for s in &r.scripts {
            *by.entry(format!("{:?}", s.source)).or_default() += 1;
        }
        let parts: Vec<String> = by.into_iter().map(|(k, n)| format!("{n} {k}")).collect();
        writeln!(w, "  {} {}", paint(style::DIM, "[scripts]"), parts.join(", "))?;
    }
    if !r.links.is_empty() {
        writeln!(w, "  {} {}", paint(style::DIM, "[page links]"), page_links_line(&r.links))?;
    }
    if let Some(pp) = &r.public_path {
        writeln!(w, "  {} {pp}", paint(style::DIM, "[public-path]"))?;
    }
    for m in &r.sourcemaps {
        writeln!(w, "  {} {m}", paint(style::DIM, "[sourcemap]"))?;
    }
    if !r.hosts.is_empty() {
        writeln!(w, "  {} {}", paint(style::DIM, "[hosts]"), r.hosts.join(", "))?;
    }
    Ok(())
}

fn emit(r: &mut Report, cli: &Cli, min: Confidence, w: &mut impl Write, crawling: bool, doc: &mut Vec<Report>) -> io::Result<()> {
    r.endpoints.retain(|e| e.confidence >= min);
    r.secrets.retain(|s| s.confidence >= min);
    match cli.format {
        Format::Jsonl => serde_json::to_writer(&mut *w, &output::report_record(r)).map_err(io::Error::other).and_then(|_| writeln!(w)),
        Format::Json | Format::Sarif => {
            doc.push(r.clone());
            Ok(())
        }
        // While crawling, files with nothing in them are just noise.
        Format::Text if crawling && !has_findings(r) => Ok(()),
        Format::Text => print_text(r, w),
    }
}

/// Everything found across a crawl, merged.
#[derive(Default)]
struct Summary {
    endpoints: BTreeMap<(Option<String>, String), (Endpoint, usize)>,
    routes: BTreeSet<String>,
    hosts: BTreeSet<String>,
    graphql: BTreeMap<(String, Option<String>, Option<String>), GraphqlOp>,
    dom_flows: Vec<(String, DomFlow)>,
    libraries: BTreeMap<(String, String), Library>,
    secrets: usize,
    files: usize,
}

impl Summary {
    fn add(&mut self, r: &Report) {
        self.files += 1;
        self.secrets += r.secrets.len();
        self.routes.extend(r.routes.iter().cloned());
        self.hosts.extend(r.hosts.iter().cloned());
        for g in &r.graphql {
            self.graphql.entry((g.operation.clone(), g.name.clone(), g.hash.clone())).or_insert_with(|| g.clone());
        }
        for f in &r.dom_flows {
            self.dom_flows.push((r.file.clone(), f.clone()));
        }
        for l in &r.libraries {
            self.libraries.entry((l.name.clone(), l.version.clone())).or_insert_with(|| l.clone());
        }
        for e in &r.endpoints {
            let k = (e.method.clone(), e.url.clone());
            let entry = self.endpoints.entry(k).or_insert_with(|| (e.clone(), 0));
            entry.1 += 1;
            if e.confidence > entry.0.confidence {
                entry.0 = e.clone();
            }
        }
    }

    fn print(&self, w: &mut impl Write) -> io::Result<()> {
        let line = format!(
            "== crawl summary: {} unique endpoints, {} routes, {} GraphQL operations, {} DOM XSS hints, {} libraries, {} secrets, {} files",
            self.endpoints.len(), self.routes.len(), self.graphql.len(), self.dom_flows.len(),
            self.libraries.len(), self.secrets, self.files
        );
        writeln!(w, "\n{}", paint(style::HEADER, line))?;
        let mut eps: Vec<_> = self.endpoints.values().collect();
        eps.sort_by(|a, b| b.0.confidence.cmp(&a.0.confidence).then(a.0.url.cmp(&b.0.url)));
        for (e, n) in eps {
            write_endpoint(w, e, &format!(", {n} file{}", if *n == 1 { "" } else { "s" }))?;
        }
        for r in &self.routes {
            writeln!(w, "  {} {r}", paint(style::ROUTE, "[route]"))?;
        }
        for g in self.graphql.values() {
            write_graphql(w, g)?;
        }
        for (file, f) in &self.dom_flows {
            write_flow(w, f, &format!(" in {file} @{}:{}", f.location.line, f.location.column))?;
        }
        for l in self.libraries.values() {
            write_library(w, l)?;
        }
        if !self.hosts.is_empty() {
            writeln!(w, "  {} {}", paint(style::DIM, "[hosts]"), self.hosts.iter().cloned().collect::<Vec<_>>().join(", "))?;
        }
        Ok(())
    }
}

/// Counts over the local files printed in this run.
#[derive(Default)]
struct Totals {
    files: usize,
    endpoints: usize,
    secrets: usize,
    routes: usize,
    graphql: usize,
    dom_flows: usize,
    libraries: usize,
    /// inputs not analysed completely: partial, skipped, failed
    partial: usize,
    skipped: usize,
    failed: usize,
}

impl Totals {
    fn add(&mut self, r: &Report) {
        self.files += 1;
        match r.status() {
            AnalysisStatus::Partial => self.partial += 1,
            AnalysisStatus::Skipped => self.skipped += 1,
            AnalysisStatus::Failed => self.failed += 1,
            AnalysisStatus::Complete => {}
        }
        self.endpoints += r.endpoints.len();
        self.secrets += r.secrets.len();
        self.routes += r.routes.len();
        self.graphql += r.graphql.len();
        self.dom_flows += r.dom_flows.len();
        self.libraries += r.libraries.len();
    }

    fn print(&self, w: &mut impl Write) -> io::Result<()> {
        let n = |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
        let line = format!(
            "== {}: {}, {}, {}, {}, {}, {}",
            n(self.files, "file", "files"),
            n(self.endpoints, "endpoint", "endpoints"),
            n(self.secrets, "secret", "secrets"),
            n(self.routes, "route", "routes"),
            n(self.graphql, "GraphQL operation", "GraphQL operations"),
            n(self.dom_flows, "DOM XSS hint", "DOM XSS hints"),
            n(self.libraries, "library", "libraries"),
        );
        let incomplete: Vec<String> = [(self.partial, "partial"), (self.skipped, "skipped"), (self.failed, "failed")]
            .iter()
            .filter(|(n, _)| *n > 0)
            .map(|(n, what)| format!("{n} {what}"))
            .collect();
        let line = if incomplete.is_empty() { line } else { format!("{line} ({} — see their reports)", incomplete.join(", ")) };
        writeln!(w, "\n{}", paint(style::HEADER, line))
    }
}

fn print_stats(s: &CrawlStats) {
    eprintln!(
        "jsintel: {} requests, {} pages, {} scripts ({} linked across chunks), {} source maps ({} original sources), {} duplicates, {} misses, {} out of scope{}",
        s.requests, s.pages, s.scripts, s.linked, s.sourcemaps, s.original_sources, s.duplicates, s.misses, s.out_of_scope,
        if s.budget_exhausted { ", REQUEST BUDGET EXHAUSTED (raise --max-requests)" } else { "" }
    );
    for e in &s.errors {
        eprintln!("jsintel: {e}");
    }
}

fn main() {
    let cli = Cli::parse();
    // The parser and visitors recurse once per nesting level. Hostile bundles can nest
    // 100k+ deep, which overflows the default stack and aborts the whole process.
    // Every thread that may analyse gets a large stack (Linux reserves it lazily:
    // address space, not RAM).
    rayon::ThreadPoolBuilder::new().stack_size(RECOMMENDED_STACK).build_global().expect("thread pool");
    let worker = std::thread::Builder::new()
        .name("jsintel".into())
        .stack_size(RECOMMENDED_STACK)
        .spawn(move || run(cli))
        .expect("spawn worker");
    match worker.join() {
        Ok(code) => std::process::exit(code),
        Err(_) => std::process::exit(1),
    }
}

fn run(cli: Cli) -> i32 {
    let lib_db_path = cli.lib_db.clone().or_else(|| std::env::var_os("JSINTEL_LIB_DB").filter(|v| !v.is_empty()).map(PathBuf::from));
    let (mut lib_db, mut version_db) = (None, None);
    if let Some(p) = &lib_db_path {
        let mut head = [0u8; 8];
        let is_vdb = std::fs::File::open(p).and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head)).is_ok() && jsintel_analyze::vdb::is_version_db(&head);
        let loaded = if is_vdb {
            jsintel_analyze::vdb::VersionDb::open(p).map(|d| version_db = Some(std::sync::Arc::new(d)))
        } else {
            jsintel_analyze::libdb::LibDb::load(p).map(|d| lib_db = Some(std::sync::Arc::new(d)))
        };
        if let Err(e) = loaded {
            eprintln!("jsintel: {e}");
            return 2;
        }
    }
    let lib_policy = match (cli.lib_version_policy, &cli.lib_weights) {
        (LibPolicyArg::Conservative, None) => jsintel_analyze::fusion::Policy::Conservative,
        (LibPolicyArg::Majority, None) => jsintel_analyze::fusion::Policy::Majority,
        (LibPolicyArg::Weighted, Some(p)) => {
            match std::fs::read_to_string(p).map_err(|e| e.to_string()).and_then(|t| jsintel_analyze::fusion::Weights::from_json(&t)) {
                Ok(w) => jsintel_analyze::fusion::Policy::Weighted(std::sync::Arc::new(w)),
                Err(e) => {
                    eprintln!("jsintel: --lib-weights {}: {e}", p.display());
                    return 2;
                }
            }
        }
        (LibPolicyArg::Weighted, None) => {
            eprintln!("jsintel: --lib-version-policy weighted needs --lib-weights FILE (no calibrated weights ship with jsintel)");
            return 2;
        }
        (_, Some(_)) => {
            eprintln!("jsintel: --lib-weights applies only to --lib-version-policy weighted");
            return 2;
        }
    };
    let opts = Options {
        show_secrets: cli.show_secrets,
        lib_db,
        version_db,
        lib_policy,
        max_bytes: usize::try_from(cli.max_file_size).unwrap_or(usize::MAX),
        max_nesting: cli.max_nesting_depth as usize,
        encoding: match cli.encoding {
            EncodingArg::Auto => EncodingChoice::Auto,
            EncodingArg::Utf8 => EncodingChoice::Utf8,
            EncodingArg::Utf16le => EncodingChoice::Utf16Le,
            EncodingArg::Utf16be => EncodingChoice::Utf16Be,
        },
        language: match cli.language {
            LanguageArg::Auto => LanguageChoice::Auto,
            LanguageArg::Javascript => LanguageChoice::Javascript,
            LanguageArg::Typescript => LanguageChoice::Typescript,
            LanguageArg::Jsx => LanguageChoice::Jsx,
            LanguageArg::Tsx => LanguageChoice::Tsx,
        },
    };
    let min = match cli.min_confidence {
        MinConf::Low => Confidence::Low,
        MinConf::Medium => Confidence::Medium,
        MinConf::High => Confidence::High,
    };
    let (urls, paths): (Vec<&String>, Vec<&String>) =
        cli.inputs.iter().partition(|i| i.starts_with("http://") || i.starts_with("https://"));
    // AI review: local inputs only (D-011); settled before any work.
    let ai_setup = match &cli.ai_scan {
        Some(_) if !urls.is_empty() => {
            eprintln!("jsintel: --ai-scan reviews local files only; crawl with --save DIR first, then run --ai-scan on DIR");
            return 2;
        }
        Some(_) if cli.diff.is_some() => {
            eprintln!("jsintel: --ai-scan cannot be combined with --diff");
            return 2;
        }
        Some(spec) => match ai::setup(spec, cli.ai_dry_run) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("jsintel: {e}");
                return 2;
            }
        },
        None => None,
    };

    let choice = cli.color.choice();
    if !cli.no_banner && io::stderr().is_terminal() {
        let _ = style::banner(&mut anstream::AutoStream::new(io::stderr().lock(), choice));
    }
    // Styles are stripped here when colour is off (pipe, file, NO_COLOR, --color never).
    let tty = io::stdout().is_terminal();
    let mut w = io::BufWriter::new(anstream::AutoStream::new(io::stdout().lock(), choice));
    let mut code = 0;
    let mut totals = Totals::default();
    // machine-readable run summary (jsonl, json) and the buffered reports of json/sarif
    let mut run = output::Summary::default();
    let mut doc: Vec<Report> = Vec::new();
    if cli.diff.is_some() && matches!(cli.format, Format::Sarif) {
        eprintln!("jsintel: --diff prints changes as text, jsonl or json, not sarif");
        return 2;
    }

    // --diff: collect this run's surface instead of printing it.
    let old = match &cli.diff {
        Some(p) => match load_jsonl(p) {
            Ok(reports) => {
                let mut s = diff::Surface::default();
                for mut r in reports {
                    r.endpoints.retain(|e| e.confidence >= min);
                    r.secrets.retain(|s| s.confidence >= min);
                    s.add(&r);
                }
                Some(s)
            }
            Err(e) => {
                eprintln!("jsintel: {e}");
                return 2;
            }
        },
        None => None,
    };
    let mut surface = old.as_ref().map(|_| diff::Surface::default());

    // Earlier runs' output, read back.
    let (saved, paths): (Vec<&String>, Vec<&String>) = paths.into_iter().partition(|p| is_jsonl(p));
    let mut loaded = Vec::new();
    for p in saved {
        match load_jsonl(Path::new(p)) {
            Ok(r) => loaded.extend(r),
            Err(e) => {
                eprintln!("jsintel: {e}");
                return 2;
            }
        }
    }

    // Local files, largest first (long files start early, so the run does not end on one
    // straggler). Analysis memory grows with file size (the syntax tree), so the bytes
    // being analysed at once are capped at the largest file plus MIN_BUDGET.
    let exts = ext_list(&cli.ext);
    if exts.is_empty() {
        eprintln!("jsintel: --ext needs at least one extension");
        return 2;
    }
    let collected = collect(&paths.iter().map(PathBuf::from).collect::<Vec<_>>(), &exts);
    run.skipped_by_extension = collected.skipped;
    if collected.skipped > 0 {
        eprintln!(
            "jsintel: {} file(s) in the given directories skipped: extension not in --ext ({}); name them or widen --ext",
            collected.skipped,
            exts.join(",")
        );
    }
    let mut files: Vec<(PathBuf, u64)> = collected
        .files
        .into_iter()
        .map(|p| {
            let n = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            (p, n)
        })
        .collect();
    files.sort_by(|a, b| b.1.cmp(&a.1));
    // Concurrent analyses share one byte budget: a file over the default size (allowed by
    // --max-file-size) runs with fewer others, not alongside them.
    let budget = ByteBudget::new(files.first().map_or(0, |f| f.1.min(opts.max_bytes as u64)) + MIN_BUDGET);
    let none = ModuleTable::default();
    let analysed: Vec<_> = files
        .par_iter()
        // One file per task: with the list sorted by size, rayon's default halving would
        // hand whole runs of big files to one thread.
        .with_max_len(1)
        .map(|(p, size)| {
            let name = p.display().to_string();
            match read_bounded(p, opts.max_bytes as u64) {
                Ok(Input::Bytes(bytes)) if !cli.no_sourcemaps && is_map_file(p) => {
                    // A source map given by name: the packages it names and its original sources.
                    let (mut a, _) = jsintel_analyze::analyze_bytes(&name, b"", &opts, &none);
                    a.report.sha256 = jsintel_analyze::sha256_hex(&bytes);
                    a.report.bytes = bytes.len();
                    let json = String::from_utf8_lossy(&bytes).into_owned();
                    let extra = read_map(&name, &json, &mut a.report, &opts, cli.include_vendor);
                    Ok((a, None, extra))
                }
                Ok(Input::Bytes(bytes)) => {
                    let _held = budget.acquire(*size);
                    let (mut a, text) = jsintel_analyze::analyze_bytes(&name, &bytes, &opts, &none);
                    let extra = if cli.no_sourcemaps { vec![] } else { local_maps(p, &mut a.report, &text, &opts, cli.include_vendor) };
                    let keep = !a.needs.is_empty();
                    Ok((a, keep.then_some(text), extra))
                }
                Ok(Input::Oversized(n, sha)) => Err(Box::new(jsintel_analyze::oversized(&name, n, sha, &opts))),
                Err(e) => {
                    eprintln!("jsintel: {name}: {e}");
                    Err(Box::new(failed(&name, &e.to_string(), &opts)))
                }
            }
        })
        .collect();
    // Link webpack chunks: files that use modules defined in other files are analysed
    // again with those files' exports.
    let mut table = ModuleTable::default();
    let mut pending = Vec::new();
    let mut unread = Vec::new();
    let mut from_maps = Vec::new();
    for x in analysed {
        match x {
            Ok((a, src, extra)) => {
                table.extend(a.exports);
                pending.push((a.report, a.needs, a.prior, src));
                from_maps.extend(extra);
            }
            Err(report) => unread.push(*report),
        }
    }
    let mut reports: Vec<Report> = pending
        .into_par_iter()
        .map(|(report, needs, prior, src)| match src {
            Some(src) if table.provides(&needs) => jsintel_analyze::relink(report, prior, &src, &opts, &table),
            _ => report,
        })
        .collect();
    // Client routes are matched against string hits within each file only (in the analyser):
    // a run-wide match made one file's findings depend on which other files were given.
    reports.extend(from_maps);
    reports.extend(unread);
    let (total, failed_n) = (reports.len(), reports.iter().filter(|r| r.status() == AnalysisStatus::Failed).count());
    // Original sources rebuilt from source maps are derived inputs: often Flow or TypeScript in a
    // `.js` name, so they may parse only partly. Their own reports say so; the run's exit code is
    // decided by the inputs the caller gave (and fully analysed bundles stay a clean run).
    let incomplete = reports.iter().filter(|r| r.status() != AnalysisStatus::Complete && !is_map_source(r)).count();
    let map_partial = reports.iter().filter(|r| r.status() != AnalysisStatus::Complete && is_map_source(r)).count();
    run.map_sources_partial = map_partial;
    if map_partial > 0 {
        eprintln!("jsintel: {map_partial} original source(s) from source maps analysed partly (see their reports); not counted in the exit code");
    }
    if total > 0 && failed_n == total && loaded.is_empty() {
        code = worse(code, 1);
    } else if incomplete > 0 {
        code = worse(code, 4);
    }
    reports.extend(loaded);
    reports.sort_by(|a, b| a.file.cmp(&b.file));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(RECOMMENDED_STACK)
        .build()
        .expect("tokio runtime");
    if cli.osv {
        let libs = osv::unique(reports.iter().flat_map(|r| &r.libraries));
        if !libs.is_empty() {
            let ua = CrawlConfig::default().user_agent;
            let found = rt.block_on(async {
                osv::Osv::new(osv::OSV_API, &ua, Duration::from_secs(cli.timeout))?.lookup(&libs).await
            });
            match found {
                Ok(adv) => reports.iter_mut().for_each(|r| osv::apply(&mut r.libraries, &adv)),
                Err(e) => {
                    eprintln!("jsintel: OSV lookup failed, built-in advisories kept: {e}");
                    run.notes.push(format!("OSV lookup failed, built-in advisories kept: {e}"));
                }
            }
        }
    }
    if let Some(path) = &cli.osv_db {
        let libs = osv::unique(reports.iter().flat_map(|r| &r.libraries));
        let wanted: std::collections::HashSet<String> =
            libs.iter().map(|(n, _)| jsintel_analyze::npm_name(n).to_string()).collect();
        match jsintel_fetch::osvdb::OsvDb::load(path, Some(&wanted)) {
            Ok(db) => {
                let adv = db.lookup(&libs);
                reports.iter_mut().for_each(|r| osv::apply_from(&mut r.libraries, &adv, "osv export"));
            }
            Err(e) => {
                eprintln!("jsintel: --osv-db: {e}; built-in advisories kept");
                run.notes.push(format!("--osv-db: {e}; built-in advisories kept"));
            }
        }
    }
    let mut ai_related = ai::Related::new();
    let mut ai_unusable = std::collections::HashSet::new();
    if ai_setup.is_some() {
        for r in &reports {
            ai::related_of(r, &mut ai_related);
            if matches!(r.status(), AnalysisStatus::Failed | AnalysisStatus::Skipped) {
                ai_unusable.insert(r.file.clone());
            }
        }
    }
    for mut r in reports {
        if let Some(s) = &mut surface {
            r.endpoints.retain(|e| e.confidence >= min);
            r.secrets.retain(|s| s.confidence >= min);
            s.add(&r);
        } else if emit(&mut r, &cli, min, &mut w, false, &mut doc).is_err() {
            return 0; // broken pipe
        } else {
            totals.add(&r);
            run.add(&r);
        }
    }
    // The AI review runs after the deterministic results are written and never changes them.
    if let Some(setup) = &ai_setup {
        let sources = ai::sources(&files, &ai_unusable, opts.max_bytes as u64, opts.encoding);
        let flags = ai::Flags { dry_run: cli.ai_dry_run, yes: cli.ai_yes, max_tokens: cli.ai_max_tokens, timeout: Duration::from_secs(cli.timeout.max(ai::MIN_TIMEOUT_SECS)) };
        let out = ai::run(&rt, setup, sources, &ai_related, &flags);
        if out.partial {
            code = worse(code, 4);
        }
        let written = match cli.format {
            Format::Jsonl => out.observations.iter().try_for_each(|o| {
                serde_json::to_writer(&mut w, &output::ai_record(o)).map_err(io::Error::other)?;
                writeln!(w)
            }),
            Format::Text => ai::print_text(&mut w, &out.summary, &out.observations),
            Format::Json | Format::Sarif => Ok(()),
        };
        if written.is_err() {
            return 0; // broken pipe
        }
        run.ai_review = Some(out.summary);
        run.ai_observations = out.observations;
    }
    // A one-line total after local files, for people reading in a terminal (never in
    // piped or JSON output, which stay exactly as before).
    if tty && matches!(cli.format, Format::Text) && surface.is_none() && urls.is_empty() && totals.files > 1 {
        let _ = totals.print(&mut w);
    }

    // URLs.
    if !urls.is_empty() {
        let mut seeds = Vec::new();
        for u in &urls {
            match Url::parse(u) {
                Ok(u) => seeds.push(u),
                Err(e) => {
                    eprintln!("jsintel: {u}: {e}");
                    code = worse(code, 2);
                }
            }
        }
        let scope_rules = match &cli.scope_file {
            Some(p) => match std::fs::read_to_string(p).map_err(|e| e.to_string()).and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string())) {
                Ok(r) => Some(r),
                Err(e) => {
                    eprintln!("jsintel: {}: {e}", p.display());
                    return 2;
                }
            },
            None => None,
        };
        let mut headers = Vec::new();
        for h in &cli.headers {
            match h.split_once(':') {
                Some((k, v)) => headers.push((k.to_string(), v.to_string())),
                None => {
                    eprintln!("jsintel: header must look like 'Name: value': {h}");
                    return 2;
                }
            }
        }
        let cfg = CrawlConfig {
            max_requests: cli.max_requests,
            concurrency: cli.concurrency,
            timeout: Duration::from_secs(cli.timeout),
            delay: Duration::from_millis(cli.delay_ms),
            extra_scope: cli.scope.clone(),
            follow_any_host: cli.any_host,
            exact_hosts: cli.exact_hosts,
            save_dir: cli.save.clone(),
            scope_rules,
            guess_maps: !cli.no_guess_maps,
            include_vendor: cli.include_vendor,
            headers,
            analyze: opts.clone(),
            max_bytes: opts.max_bytes,
            osv: cli.osv.then(|| osv::OSV_API.to_string()),
            ..Default::default()
        };
        let mut summary = Summary::default();
        let mut broken = false;
        let mut crawl_incomplete = 0usize;
        let result = rt.block_on(crawl(seeds, cfg, |mut r| {
            if r.status() != AnalysisStatus::Complete && !is_map_source(&r) {
                crawl_incomplete += 1;
            }
            if broken {
                return;
            }
            r.endpoints.retain(|e| e.confidence >= min);
            r.secrets.retain(|s| s.confidence >= min);
            if let Some(s) = &mut surface {
                s.add(&r);
                return;
            }
            summary.add(&r);
            run.add(&r);
            broken = emit(&mut r, &cli, min, &mut w, true, &mut doc).is_err() || w.flush().is_err();
        }));
        match result {
            Ok(stats) => {
                if matches!(cli.format, Format::Text) && !broken && surface.is_none() {
                    let _ = summary.print(&mut w);
                }
                let _ = w.flush();
                print_stats(&stats);
                run.notes.extend(stats.errors.iter().cloned());
                if stats.pages + stats.scripts == 0 {
                    code = worse(code, 1);
                } else if crawl_incomplete > 0 {
                    code = worse(code, 4);
                }
            }
            Err(e) => {
                eprintln!("jsintel: {e}");
                code = worse(code, 2);
            }
        }
    }
    if let (Some(old), Some(new)) = (&old, &surface) {
        let items = diff::diff(old, new);
        let written = match cli.format {
            Format::Text => diff::print_text(&items, &mut w),
            Format::Jsonl => items.iter().try_for_each(|i| {
                serde_json::to_writer(&mut w, i).map_err(io::Error::other)?;
                writeln!(w)
            }),
            Format::Json => serde_json::to_writer_pretty(&mut w, &serde_json::json!({ "schema": output::SCHEMA, "type": "diff", "changes": items }))
                .map_err(io::Error::other)
                .and_then(|_| writeln!(w)),
            Format::Sarif => Ok(()),
        };
        // Changes are reported, but an incomplete or failed run takes precedence (4, 1, 2).
        if written.is_ok() && !items.is_empty() && code == 0 {
            code = 3;
        }
    }
    if surface.is_none() {
        let written = match cli.format {
            Format::Jsonl => serde_json::to_writer(&mut w, &output::summary_record(&run)).map_err(io::Error::other).and_then(|_| writeln!(w)),
            Format::Json => serde_json::to_writer_pretty(&mut w, &output::json_document(&doc, &run)).map_err(io::Error::other).and_then(|_| writeln!(w)),
            Format::Sarif => {
                let mut log = output::sarif(&doc);
                if run.ai_review.is_some() {
                    if let Some(runs) = log["runs"].as_array_mut() {
                        runs.push(output::sarif_ai_run(&run.ai_observations));
                    }
                }
                serde_json::to_writer_pretty(&mut w, &log).map_err(io::Error::other).and_then(|_| writeln!(w))
            }
            Format::Text => Ok(()),
        };
        if written.is_err() {
            return 0; // broken pipe
        }
    }
    let _ = w.flush();
    code
}

/// A source rebuilt from a source map (`<map>!<original path>`), not an input the caller gave.
fn is_map_source(r: &Report) -> bool {
    r.discovered_from.is_some() && r.file.contains('!') && !r.file.ends_with("!inline-map")
}

/// Exit codes by precedence: 2 invalid invocation > 1 failure > 4 partial > 3 changes > 0.
fn worse(a: i32, b: i32) -> i32 {
    let rank = |c: i32| match c {
        0 => 0,
        3 => 1,
        4 => 2,
        1 => 3,
        _ => 4,
    };
    if rank(b) > rank(a) { b } else { a }
}

/// A report for an input that could not be read.
fn failed(file: &str, why: &str, opts: &Options) -> Report {
    Report {
        file: file.to_string(),
        input: Some(InputInfo {
            status: AnalysisStatus::Failed,
            max_bytes: opts.max_bytes as u64,
            max_nesting: opts.max_nesting as u64,
            diagnostics: vec![Diagnostic { code: "read-error".into(), message: format!("could not read: {why}") }],
            ..Default::default()
        }),
        ..Default::default()
    }
}
