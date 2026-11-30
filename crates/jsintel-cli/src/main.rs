mod diff;
mod style;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, ValueEnum};
use jsintel_analyze::{ModuleTable, Options, RECOMMENDED_STACK, analyze_linked};
use jsintel_core::{Confidence, DomFlow, Endpoint, GraphqlOp, Library, Report};
use jsintel_fetch::{CrawlConfig, CrawlStats, crawl, osv};
use rayon::prelude::*;
use style::paint;
use url::Url;
use walkdir::WalkDir;

#[derive(Copy, Clone, ValueEnum)]
enum Format {
    /// One JSON report per file, one per line.
    Jsonl,
    /// Human-readable summary.
    Text,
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
#[command(name = "jsintel", version, before_help = style::LOGO_PLAIN)]
struct Cli {
    /// Files, directories, "-" for stdin, or http(s):// URLs to crawl.
    #[arg(required = true)]
    inputs: Vec<String>,
    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Drop endpoints below this confidence.
    #[arg(short = 'c', long, value_enum, default_value_t = MinConf::Low)]
    min_confidence: MinConf,
    /// Print secret values in full (redacted by default).
    #[arg(long)]
    show_secrets: bool,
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
    /// Read library versions from an offline release database (built by
    /// tools/libfp/releases.py): the release whose strings fit the file best.
    #[arg(long, value_name = "PATH")]
    lib_db: Option<PathBuf>,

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
    /// Crawl: also analyse node_modules sources recovered from source maps.
    #[arg(long)]
    include_vendor: bool,
}

const EXTS: &[&str] = &["js", "mjs", "cjs", "jsx"];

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

fn collect(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            out.extend(
                WalkDir::new(p)
                    .into_iter()
                    .filter_map(Result::ok)
                    .filter(|e| e.file_type().is_file())
                    .map(|e| e.into_path())
                    .filter(|p| p.extension().and_then(|e| e.to_str()).is_some_and(|e| EXTS.contains(&e))),
            );
        } else {
            out.push(p.clone());
        }
    }
    out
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
    write!(w, "  {} {} {} {}", paint(style::LIBRARY, "[library]"), paint(style::BOLD, &l.name), l.version, paint(style::DIM, format!("({})", l.evidence)))?;
    if l.advisories.is_empty() {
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
    for e in &r.endpoints {
        write_endpoint(w, e, &format!(" @{}:{}", e.location.line, e.location.column))?;
    }
    for s in &r.secrets {
        let class = match s.class {
            jsintel_core::SecretClass::Sensitive => "sensitive",
            jsintel_core::SecretClass::Public => "public",
            jsintel_core::SecretClass::Unknown => "unknown",
        };
        let st = style::secret(s.class);
        write!(
            w,
            "  {} {} {} {} {}",
            paint(st, "[secret]"),
            s.kind,
            paint(style::BOLD, &s.value),
            paint(st, format!("[{class}, {:?}]", s.confidence)),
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
    for l in &r.libraries {
        write_library(w, l)?;
    }
    if !r.scripts.is_empty() {
        let mut by: BTreeMap<String, usize> = BTreeMap::new();
        for s in &r.scripts {
            *by.entry(format!("{:?}", s.source)).or_default() += 1;
        }
        let parts: Vec<String> = by.into_iter().map(|(k, n)| format!("{n} {k}")).collect();
        writeln!(w, "  {} {}", paint(style::DIM, "[scripts]"), parts.join(", "))?;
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

fn emit(r: &mut Report, cli: &Cli, min: Confidence, w: &mut impl Write, crawling: bool) -> io::Result<()> {
    r.endpoints.retain(|e| e.confidence >= min);
    match cli.format {
        Format::Jsonl => serde_json::to_writer(&mut *w, r).map_err(io::Error::other).and_then(|_| writeln!(w)),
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
}

impl Totals {
    fn add(&mut self, r: &Report) {
        self.files += 1;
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
    let lib_db = match &cli.lib_db {
        Some(p) => match jsintel_analyze::libdb::LibDb::load(p) {
            Ok(d) => Some(std::sync::Arc::new(d)),
            Err(e) => {
                eprintln!("jsintel: {e}");
                return 2;
            }
        },
        None => None,
    };
    let opts = Options { show_secrets: cli.show_secrets, lib_db, ..Default::default() };
    let min = match cli.min_confidence {
        MinConf::Low => Confidence::Low,
        MinConf::Medium => Confidence::Medium,
        MinConf::High => Confidence::High,
    };
    let (urls, paths): (Vec<&String>, Vec<&String>) =
        cli.inputs.iter().partition(|i| i.starts_with("http://") || i.starts_with("https://"));

    let choice = cli.color.choice();
    if !cli.no_banner && io::stderr().is_terminal() {
        let _ = style::banner(&mut anstream::AutoStream::new(io::stderr().lock(), choice));
    }
    // Styles are stripped here when colour is off (pipe, file, NO_COLOR, --color never).
    let tty = io::stdout().is_terminal();
    let mut w = io::BufWriter::new(anstream::AutoStream::new(io::stdout().lock(), choice));
    let mut code = 0;
    let mut totals = Totals::default();

    // --diff: collect this run's surface instead of printing it.
    let old = match &cli.diff {
        Some(p) => match load_jsonl(p) {
            Ok(reports) => {
                let mut s = diff::Surface::default();
                for mut r in reports {
                    r.endpoints.retain(|e| e.confidence >= min);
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
    let mut files: Vec<(PathBuf, u64)> = collect(&paths.iter().map(PathBuf::from).collect::<Vec<_>>())
        .into_iter()
        .map(|p| {
            let n = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            (p, n)
        })
        .collect();
    files.sort_by(|a, b| b.1.cmp(&a.1));
    let budget = ByteBudget::new(files.first().map_or(0, |f| f.1) + MIN_BUDGET);
    let none = ModuleTable::default();
    let analysed: Vec<_> = files
        .par_iter()
        // One file per task: with the list sorted by size, rayon's default halving would
        // hand whole runs of big files to one thread.
        .with_max_len(1)
        .filter_map(|(p, size)| match read(p) {
            Ok(src) => {
                let _held = budget.acquire(*size);
                let a = analyze_linked(&p.display().to_string(), &src, &opts, &none);
                let keep = !a.needs.is_empty();
                Some((a, keep.then_some(src)))
            }
            Err(e) => {
                eprintln!("jsintel: {}: {e}", p.display());
                None
            }
        })
        .collect();
    // Link webpack chunks: files that use modules defined in other files are analysed
    // again with those files' exports.
    let mut table = ModuleTable::default();
    let mut pending = Vec::new();
    for (a, src) in analysed {
        table.extend(a.exports);
        pending.push((a.report, a.needs, a.prior, src));
    }
    let mut reports: Vec<Report> = pending
        .into_par_iter()
        .map(|(report, needs, prior, src)| match src {
            Some(src) if table.provides(&needs) => jsintel_analyze::relink(report, prior, &src, &opts, &table),
            _ => report,
        })
        .collect();
    // Client routes found in any file (the router config is usually in one chunk,
    // page links in all of them).
    let routes: BTreeSet<String> = reports.iter().flat_map(|r| r.routes.iter().cloned()).collect();
    for r in &mut reports {
        jsintel_analyze::drop_client_routes(&mut r.endpoints, &routes);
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
                Err(e) => eprintln!("jsintel: OSV lookup failed, built-in advisories kept: {e}"),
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
            Err(e) => eprintln!("jsintel: --osv-db: {e}; built-in advisories kept"),
        }
    }
    for mut r in reports {
        if let Some(s) = &mut surface {
            r.endpoints.retain(|e| e.confidence >= min);
            s.add(&r);
        } else if emit(&mut r, &cli, min, &mut w, false).is_err() {
            return 0; // broken pipe
        } else {
            totals.add(&r);
        }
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
                    code = 2;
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
            osv: cli.osv.then(|| osv::OSV_API.to_string()),
            ..Default::default()
        };
        let mut summary = Summary::default();
        let mut broken = false;
        let result = rt.block_on(crawl(seeds, cfg, |mut r| {
            if broken {
                return;
            }
            r.endpoints.retain(|e| e.confidence >= min);
            if let Some(s) = &mut surface {
                s.add(&r);
                return;
            }
            summary.add(&r);
            broken = emit(&mut r, &cli, min, &mut w, true).is_err() || w.flush().is_err();
        }));
        match result {
            Ok(stats) => {
                if matches!(cli.format, Format::Text) && !broken && surface.is_none() {
                    let _ = summary.print(&mut w);
                }
                let _ = w.flush();
                print_stats(&stats);
                if stats.pages + stats.scripts == 0 {
                    code = 1;
                }
            }
            Err(e) => {
                eprintln!("jsintel: {e}");
                code = 2;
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
        };
        if written.is_ok() && !items.is_empty() && code == 0 {
            code = 3;
        }
    }
    let _ = w.flush();
    code
}
