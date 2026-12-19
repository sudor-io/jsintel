//! `--ai-scan`: the CLI side of the opt-in AI review (S7-DESIGN §3–4). Runs after the
//! deterministic results are written; it never changes them.

use std::collections::HashMap;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use jsintel_core::Report;
use jsintel_review::{Config, Plan, Source, Spec, Summary};
use serde_json::Value;

pub const DEFAULT_MAX_TOKENS: usize = 200_000;
/// Per-request timeout floor: free hosted tiers queue requests and reasoning models think
/// before answering (S7-DESIGN A3: 90 s measured for one small chunk).
pub const MIN_TIMEOUT_SECS: u64 = 300;

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok()
}

/// Everything settled before any analysis: a bad spec or a missing key is an invocation error.
pub struct Setup {
    pub spec: Spec,
    pub base_url: String,
    pub key: Option<String>,
}

pub fn setup(raw: &str, dry_run: bool) -> Result<Setup, String> {
    let spec = jsintel_review::parse_spec(raw)?;
    let base_url = spec.base_url(&env)?;
    let key = if dry_run { None } else { spec.resolve_key(&env)? };
    if spec.literal_key() {
        eprintln!(
            "jsintel: warning: the API key was given on the command line; it stays in your shell history and is visible to other local users in the process list while this runs. Prefer {}:MODEL with {} set, or {}:MODEL:env:NAME (or start the command with a space where HISTCONTROL=ignorespace)",
            spec.provider.name,
            spec.provider.key_env.unwrap_or("JSINTEL_AI_API_KEY"),
            spec.provider.name
        );
    }
    Ok(Setup { spec, base_url, key })
}

/// Lines of deterministic findings per file, for `related_deterministic`.
pub type Related = HashMap<String, Vec<(u32, String)>>;

pub fn related_of(r: &Report, into: &mut Related) {
    let v = into.entry(r.file.clone()).or_default();
    v.extend(r.endpoints.iter().map(|e| (e.location.line, format!("endpoint:{}", e.url))));
    v.extend(r.dom_flows.iter().map(|f| (f.location.line, format!("dom_flow:{}", f.sink))));
    v.extend(r.secrets.iter().map(|s| (s.location.line, format!("secret:{}", s.kind))));
    v.extend(r.graphql.iter().map(|g| (g.location.line, format!("graphql:{}", g.name.as_deref().unwrap_or(&g.operation)))));
}

pub struct Outcome {
    pub summary: Value,
    pub observations: Vec<Value>,
    /// The run is partial because of the review (incomplete, or skipped without a dry run).
    pub partial: bool,
}

fn consent(plan: &Plan, setup: &Setup, yes: bool) -> Result<(), String> {
    let host = jsintel_review::spec::host_of(&setup.base_url);
    eprintln!(
        "jsintel: AI review: {} chunk(s) from {} file(s), {} bytes, about {} input tokens, to {host} (model {}); {} value(s) redacted",
        plan.chunks.len(),
        plan.reviewed_files(),
        plan.bytes(),
        plan.tokens(),
        setup.spec.model,
        plan.placeholders
    );
    if !setup.spec.provider.local {
        eprintln!("jsintel: the provider receives this code under its own terms (some free tiers may use it to improve their models); send only code you are authorised to share");
    }
    if yes {
        return Ok(());
    }
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err("no consent: not a terminal; add --ai-yes to send code non-interactively".into());
    }
    eprint!("Send {} chunk(s) to {host}? [y/N] ", plan.chunks.len());
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    if matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") { Ok(()) } else { Err("declined at the consent prompt".into()) }
}

/// Run options from the command line.
#[derive(Clone, Copy)]
pub struct Flags {
    pub dry_run: bool,
    pub yes: bool,
    pub max_tokens: usize,
    pub timeout: Duration,
}

/// Plan, ask, review. `sources` are the local inputs that were analysed.
pub fn run(rt: &tokio::runtime::Runtime, setup: &Setup, sources: Vec<Source>, related: &Related, flags: &Flags) -> Outcome {
    let Flags { dry_run, yes, max_tokens, timeout } = *flags;
    let plan = jsintel_review::plan(sources, setup.spec.provider.chunk_tokens, max_tokens);
    let host = jsintel_review::spec::host_of(&setup.base_url);
    let base = Summary::new(setup.spec.provider.name, &host, &setup.spec.model, &plan);
    let done = |s: Summary, obs: Vec<Value>, partial: bool| Outcome { summary: serde_json::to_value(&s).unwrap_or(Value::Null), observations: obs, partial };
    if dry_run {
        let url = format!("{}/chat/completions", setup.base_url);
        let mut err = io::stderr().lock();
        for (c, body) in plan.chunks.iter().zip(jsintel_review::payloads(&plan, &setup.spec.model)) {
            let _ = writeln!(err, "--- jsintel AI dry run: POST {url} — {} chunk {}/{} (about {} tokens)", plan.files[c.file].name, c.index, c.of, c.tokens);
            let _ = writeln!(err, "{}", serde_json::to_string_pretty(&body).unwrap_or_default());
        }
        let _ = writeln!(err, "--- jsintel AI dry run: {} chunk(s), about {} input tokens; nothing sent", plan.chunks.len(), plan.tokens());
        return done(base.skipped("dry run: nothing sent"), vec![], false);
    }
    if plan.chunks.is_empty() {
        let mut s = base;
        s.status = "complete".into();
        s.reason = Some("no first-party code to review".into());
        return done(s, vec![], false);
    }
    if let Err(why) = consent(&plan, setup, yes) {
        eprintln!("jsintel: AI review skipped: {why}");
        return done(base.skipped(&why), vec![], true);
    }
    let cfg = Config {
        provider: setup.spec.provider.name.to_string(),
        base_url: setup.base_url.clone(),
        model: setup.spec.model.clone(),
        key: setup.key.clone(),
        rpm: setup.spec.provider.rpm,
        timeout,
        cache_dir: jsintel_review::cache_dir(&env),
        backoff: Duration::from_secs(2),
    };
    let (tx, rx) = tokio::sync::watch::channel(false);
    let review = rt.block_on(async {
        let watcher = tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = tx.send(true);
            }
        });
        let r = jsintel_review::review(&plan, &cfg, rx).await;
        watcher.abort();
        r
    });
    let mut obs = review.observations;
    for o in &mut obs {
        if let Some(lines) = related.get(&o.file) {
            let mut rel: Vec<String> = lines.iter().filter(|(l, _)| *l >= o.location.line && *l <= o.location.end_line).map(|(_, k)| k.clone()).collect();
            rel.sort();
            rel.dedup();
            o.related_deterministic = rel;
        }
    }
    let s = &review.summary;
    eprintln!(
        "jsintel: AI review {}{}: {} observation(s) from {}/{} chunk(s), coverage {:.0}% of first-party bytes; {} dropped (quote not found), {} invalid",
        s.status,
        s.reason.as_deref().map(|r| format!(" ({r})")).unwrap_or_default(),
        s.observations,
        s.chunks_reviewed,
        s.chunks,
        s.coverage * 100.0,
        s.unverified_dropped,
        s.invalid_dropped
    );
    let partial = s.status != "complete";
    let values = obs.iter().map(|o| serde_json::to_value(o).unwrap_or(Value::Null)).collect();
    done(review.summary, values, partial)
}

/// Text appendix.
pub fn print_text(w: &mut impl Write, summary: &Value, observations: &[Value]) -> io::Result<()> {
    writeln!(w)?;
    writeln!(w, "AI review (model inference, not verified findings) — {} {}", summary["provider"].as_str().unwrap_or(""), summary["model"].as_str().unwrap_or(""))?;
    let status = summary["status"].as_str().unwrap_or("");
    match summary["reason"].as_str() {
        Some(r) => writeln!(w, "  status: {status} ({r})")?,
        None => writeln!(w, "  status: {status}")?,
    }
    for o in observations {
        let loc = &o["location"];
        writeln!(w, "  [{}] {} — {}:{}", o["review_relevance"].as_str().unwrap_or(""), o["title"].as_str().unwrap_or(""), o["file"].as_str().unwrap_or(""), loc["line"])?;
        writeln!(w, "      category: {}", o["category"].as_str().unwrap_or(""))?;
        if let Some(q) = o["evidence"][0]["quote"].as_str() {
            let q: String = q.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(160).collect();
            writeln!(w, "      code: {q}")?;
        }
        writeln!(w, "      observed: {}", o["observed"].as_str().unwrap_or(""))?;
        if let Some(i) = o["inferred"].as_str().filter(|s| !s.is_empty()) {
            writeln!(w, "      inferred (unverified): {i}")?;
        }
    }
    Ok(())
}

/// The local files to review: those given (or found in given directories), minus source maps
/// and inputs that failed or were skipped.
pub fn sources(files: &[(PathBuf, u64)], unusable: &std::collections::HashSet<String>, max: u64, encoding: jsintel_analyze::EncodingChoice) -> Vec<Source> {
    let mut out = Vec::new();
    for (p, size) in files {
        let name = p.display().to_string();
        if unusable.contains(&name) || *size > max || name.ends_with(".map") {
            continue;
        }
        if let Ok(bytes) = std::fs::read(p) {
            let d = jsintel_analyze::decode(&bytes, encoding);
            out.push(Source { file: name, text: d.text });
        }
    }
    out.sort_by(|a, b| a.file.cmp(&b.file));
    out
}
