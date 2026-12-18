//! Opt-in AI-assisted review of local client-side code (PLAN §5, S7-DESIGN). Read-only: the
//! model gets redacted first-party code and returns observations; it has no tools, and nothing
//! it says changes the deterministic results. Off unless `--ai-scan` is given.

pub mod client;
pub mod plan;
pub mod prompt;
pub mod redact;
pub mod spec;
pub mod validate;

use std::path::PathBuf;
use std::time::Duration;

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use jsintel_analyze::{LineIndex, Options};

pub use spec::{Provider, Spec, parse_spec};

pub const OBSERVATION_SCHEMA: &str = "jsintel-ai-observation/1";

/// A local input to review.
pub struct Source {
    pub file: String,
    pub text: String,
}

/// One piece of a file, redacted, ready to send.
pub struct Chunk {
    pub file: usize,
    pub index: usize,
    pub of: usize,
    /// Original byte range in the file.
    pub start: usize,
    pub end: usize,
    pub red: redact::Redacted,
    pub user: String,
    pub tokens: usize,
}

pub struct FileText {
    pub name: String,
    pub text: String,
    lines: LineIndex,
}

impl FileText {
    pub fn line_of(&self, offset: usize) -> u32 {
        self.lines.locate(offset as u32).line
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Skipped {
    pub file: String,
    pub reason: String,
}

/// What would be sent: chunks within the budget, and what was left out and why.
pub struct Plan {
    pub files: Vec<FileText>,
    pub chunks: Vec<Chunk>,
    pub skipped_files: Vec<Skipped>,
    /// Chunks left out because the run's token budget was reached.
    pub over_budget: Vec<Skipped>,
    pub first_party_bytes: usize,
    pub library_bytes_skipped: usize,
    pub placeholders: usize,
}

impl Plan {
    pub fn tokens(&self) -> usize {
        self.chunks.iter().map(|c| c.tokens).sum()
    }
    pub fn bytes(&self) -> usize {
        self.chunks.iter().map(|c| c.end - c.start).sum()
    }
    pub fn reviewed_files(&self) -> usize {
        let mut f: Vec<usize> = self.chunks.iter().map(|c| c.file).collect();
        f.dedup();
        f.len()
    }
}

fn nonce(text: &str, salt: &str) -> String {
    let h = Sha256::digest(format!("{salt}\0{text}").as_bytes());
    h.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

fn salt() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{t}-{}", std::process::id())
}

/// Select first-party code, chunk it and redact it. Secrets and library extents come from a
/// local analysis of the same text with secret values shown (never output).
pub fn plan(sources: Vec<Source>, chunk_tokens: usize, max_tokens: usize) -> Plan {
    let mut numbers = redact::Numbers::default();
    let salt = salt();
    let mut p = Plan { files: vec![], chunks: vec![], skipped_files: vec![], over_budget: vec![], first_party_bytes: 0, library_bytes_skipped: 0, placeholders: 0 };
    let max_bytes = ((chunk_tokens as f64) * plan::BYTES_PER_TOKEN) as usize;
    let mut budget_used = 0usize;
    let opts = Options { show_secrets: true, ..Options::default() };
    for s in sources {
        if let Some(why) = plan::vendor_name(&s.file) {
            p.skipped_files.push(Skipped { file: s.file, reason: why.into() });
            continue;
        }
        if s.text.trim().is_empty() {
            p.skipped_files.push(Skipped { file: s.file, reason: "empty".into() });
            continue;
        }
        let report = jsintel_analyze::analyze(&s.file, &s.text, &opts);
        let mut values: Vec<String> = report.secrets.iter().map(|x| x.value.clone()).collect();
        values.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        values.dedup();
        let libs: Vec<(usize, usize)> = report
            .libraries
            .iter()
            .flat_map(|l| l.with_included())
            .filter_map(|l| l.extent.0)
            .map(|(a, b)| (a as usize, (b as usize).min(s.text.len())))
            .filter(|(a, b)| a < b)
            .collect();
        let keep = plan::complement(s.text.len(), libs);
        let kept: usize = keep.iter().map(|(a, b)| b - a).sum();
        p.library_bytes_skipped += s.text.len() - kept;
        if kept * 10 < s.text.len() {
            p.skipped_files.push(Skipped { file: s.file, reason: "identified library code".into() });
            continue;
        }
        p.first_party_bytes += kept;
        let cuts = plan::cut_points(&s.file, &s.text);
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for (a, b) in keep {
            ranges.extend(plan::split(&s.text, a, b, max_bytes.max(256), &cuts));
        }
        ranges.retain(|(a, b)| s.text[*a..*b].trim().len() >= 16);
        let fidx = p.files.len();
        let ft = FileText { lines: LineIndex::new(&s.text), name: s.file, text: s.text };
        let of = ranges.len();
        for (i, (a, b)) in ranges.into_iter().enumerate() {
            let red = redact::redact(&ft.text[a..b], &values, &mut numbers);
            let line_of = |o: usize| ft.line_of(a + red.to_orig(o, false));
            let user = prompt::user_message(&ft.name, i + 1, of, &red.text, &nonce(&red.text, &salt), &line_of);
            let tokens = plan::tokens(prompt::SYSTEM.len() + user.len());
            if budget_used + tokens > max_tokens {
                p.over_budget.push(Skipped { file: ft.name.clone(), reason: format!("chunk {}/{of}: token budget ({max_tokens}) reached", i + 1) });
                continue;
            }
            budget_used += tokens;
            p.placeholders += red.placeholders();
            p.chunks.push(Chunk { file: fidx, index: i + 1, of, start: a, end: b, red, user, tokens });
        }
        p.files.push(ft);
    }
    p
}

/// The exact request bodies that would be sent (no key, no network).
pub fn payloads(plan: &Plan, model: &str) -> Vec<Value> {
    plan.chunks.iter().map(|c| client::Client::body(model, &messages(c), false)).collect()
}

fn messages(c: &Chunk) -> Vec<Value> {
    vec![json!({"role": "system", "content": prompt::SYSTEM}), json!({"role": "user", "content": c.user})]
}

#[derive(Debug, Clone, Serialize)]
pub struct ObsLocation {
    pub start_byte: usize,
    pub end_byte: usize,
    pub line: u32,
    pub column: u32,
    pub end_line: u32,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub quote: String,
    pub redacted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderInfo {
    pub host: String,
    pub model: String,
    pub prompt_version: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelConfidence {
    pub model_reported: String,
    pub basis: String,
}

/// One observation (`jsintel-ai-observation/1`): model inference tied to a verified quote.
#[derive(Debug, Clone, Serialize)]
pub struct Observation {
    pub id: String,
    pub origin: &'static str,
    pub title: String,
    pub category: String,
    pub file: String,
    pub location: ObsLocation,
    pub evidence: Vec<Evidence>,
    pub observed: String,
    pub inferred: String,
    pub review_relevance: String,
    pub confidence: ModelConfidence,
    pub limitations: Vec<String>,
    pub provider: ProviderInfo,
    pub related_deterministic: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FailedChunk {
    pub file: String,
    pub chunk: String,
    pub reason: String,
}

/// The run's AI review section.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    /// `complete`, `incomplete` or `skipped`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub provider: String,
    pub host: String,
    pub model: String,
    pub prompt_version: &'static str,
    pub files: usize,
    pub chunks: usize,
    pub chunks_reviewed: usize,
    pub chunks_failed: usize,
    pub chunks_skipped: usize,
    pub chunks_cached: usize,
    pub reviewed_bytes: usize,
    pub first_party_bytes: usize,
    pub library_bytes_skipped: usize,
    pub coverage: f64,
    pub observations: usize,
    pub unverified_dropped: usize,
    pub invalid_dropped: usize,
    pub redactions: usize,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub tokens_estimated: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_files: Vec<Skipped>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed_chunks: Vec<FailedChunk>,
    pub note: &'static str,
}

pub const NOTE: &str = "Model inference, not verified findings: each observation's quote was found in the code at its location; what the model says about it was not checked. Not a vulnerability scanner.";

pub struct Review {
    pub summary: Summary,
    pub observations: Vec<Observation>,
}

pub struct Config {
    pub provider: String,
    pub base_url: String,
    pub model: String,
    pub key: Option<String>,
    pub rpm: u32,
    pub timeout: Duration,
    pub cache_dir: Option<PathBuf>,
    /// Retry backoff base (tests shorten it).
    pub backoff: Duration,
}

impl Summary {
    pub fn new(cfg_provider: &str, host: &str, model: &str, plan: &Plan) -> Summary {
        Summary {
            status: "skipped".into(),
            reason: None,
            provider: cfg_provider.into(),
            host: host.into(),
            model: model.into(),
            prompt_version: prompt::PROMPT_VERSION,
            files: plan.reviewed_files(),
            chunks: plan.chunks.len() + plan.over_budget.len(),
            chunks_reviewed: 0,
            chunks_failed: 0,
            chunks_skipped: plan.over_budget.len(),
            chunks_cached: 0,
            reviewed_bytes: 0,
            first_party_bytes: plan.first_party_bytes,
            library_bytes_skipped: plan.library_bytes_skipped,
            coverage: 0.0,
            observations: 0,
            unverified_dropped: 0,
            invalid_dropped: 0,
            redactions: plan.placeholders,
            input_tokens: 0,
            output_tokens: 0,
            tokens_estimated: false,
            skipped_files: plan.skipped_files.clone(),
            failed_chunks: vec![],
            note: NOTE,
        }
    }

    /// A review that did not run (no consent, dry run): everything planned counts as skipped.
    pub fn skipped(mut self, reason: &str) -> Summary {
        self.status = "skipped".into();
        self.reason = Some(reason.into());
        self.chunks_skipped = self.chunks;
        self
    }
}

fn cache_key(cfg: &Config, c: &Chunk) -> String {
    let h = Sha256::digest(format!("{}\0{}\0{}\0{}\0{}", cfg.base_url, cfg.model, prompt::PROMPT_VERSION, prompt::SYSTEM, c.red.text).as_bytes());
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// Resolve when the receiver says so (a dropped sender never cancels).
async fn cancelled(mut rx: tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Run the review. Deterministic results are not touched; failures make the summary
/// `incomplete` with a reason.
pub async fn review(plan: &Plan, cfg: &Config, cancel: tokio::sync::watch::Receiver<bool>) -> Review {
    let host = spec::host_of(&cfg.base_url);
    let mut sum = Summary::new(&cfg.provider, &host, &cfg.model, plan);
    let mut obs: Vec<Observation> = Vec::new();
    let mut client = match client::Client::new(&cfg.base_url, cfg.key.clone(), cfg.rpm, cfg.timeout) {
        Ok(c) => c,
        Err(e) => {
            sum = sum.skipped(&format!("client setup failed: {e}"));
            sum.status = "incomplete".into();
            return Review { summary: sum, observations: obs };
        }
    };
    client.backoff = cfg.backoff;
    let mut fatal: Option<String> = None;
    let mut was_cancelled = false;
    for (n, c) in plan.chunks.iter().enumerate() {
        let file = &plan.files[c.file];
        let label = format!("{}/{}", c.index, c.of);
        if let Some(why) = &fatal {
            sum.chunks_skipped += 1;
            sum.failed_chunks.push(FailedChunk { file: file.name.clone(), chunk: label, reason: format!("not sent: {why}") });
            continue;
        }
        if *cancel.borrow() {
            was_cancelled = true;
            sum.chunks_skipped += plan.chunks.len() - n;
            break;
        }
        let key = cache_key(cfg, c);
        let cached = cfg.cache_dir.as_ref().and_then(|d| std::fs::read_to_string(d.join(&key)).ok());
        let mut msgs = messages(c);
        let mut parsed: Option<Value> = None;
        let mut last_err = String::new();
        if let Some(text) = &cached {
            if let Ok(v) = validate::extract_json(text) {
                parsed = Some(v);
                sum.chunks_cached += 1;
            }
        }
        let mut reply_text = String::new();
        let mut attempts = 0;
        while parsed.is_none() && attempts < 2 {
            attempts += 1;
            let call = tokio::select! {
                r = client.chat(&cfg.model, &msgs) => r,
                _ = cancelled(cancel.clone()) => { was_cancelled = true; break; }
            };
            match call {
                Ok(r) => {
                    match (r.input_tokens, r.output_tokens) {
                        (Some(i), Some(o)) => {
                            sum.input_tokens += i;
                            sum.output_tokens += o;
                        }
                        _ => {
                            sum.input_tokens += c.tokens as u64;
                            sum.output_tokens += plan::tokens(r.content.len()) as u64;
                            sum.tokens_estimated = true;
                        }
                    }
                    match validate::extract_json(&r.content).and_then(|v| validate::observations(&v).map(|_| v)) {
                        Ok(v) => {
                            reply_text = r.content;
                            parsed = Some(v);
                        }
                        Err(e) => {
                            last_err = format!("malformed reply: {e}");
                            msgs.push(json!({"role": "assistant", "content": r.content.chars().take(4000).collect::<String>()}));
                            msgs.push(json!({"role": "user", "content": prompt::REPAIR}));
                        }
                    }
                }
                Err(client::CallError::Fatal(e)) => {
                    fatal = Some(e.clone());
                    last_err = e;
                    break;
                }
                Err(client::CallError::Chunk(e)) => {
                    last_err = e;
                    break;
                }
            }
        }
        if was_cancelled {
            sum.chunks_skipped += plan.chunks.len() - n;
            break;
        }
        let Some(v) = parsed else {
            sum.chunks_failed += 1;
            sum.failed_chunks.push(FailedChunk { file: file.name.clone(), chunk: label, reason: last_err });
            continue;
        };
        if let (Some(d), false) = (&cfg.cache_dir, reply_text.is_empty()) {
            if std::fs::create_dir_all(d).is_ok() {
                let _ = std::fs::write(d.join(&key), &reply_text);
            }
        }
        sum.chunks_reviewed += 1;
        sum.reviewed_bytes += c.end - c.start;
        let (raws, bad) = validate::observations(&v).unwrap_or_default();
        sum.invalid_dropped += bad.len();
        for r in raws {
            let line_of = |o: usize| file.line_of(c.start + c.red.to_orig(o, false));
            let Some((ra, rb, many)) = validate::ground(&r.quote, &c.red.text, r.line, &line_of) else {
                sum.unverified_dropped += 1;
                continue;
            };
            let (oa, ob) = (c.start + c.red.to_orig(ra, false), c.start + c.red.to_orig(rb, true));
            let loc = file.lines.locate(oa as u32);
            let mut limitations = vec![format!("Chunk {label} of the file; no cross-file context"), "Server behaviour is not observable in client code".to_string()];
            if many {
                limitations.push("The quoted code occurs more than once in this chunk; the occurrence nearest the cited line was used".into());
            }
            let id_src = format!("{}\0{oa}\0{ob}\0{}\0{}", file.name, r.category, prompt::PROMPT_VERSION);
            let id: String = Sha256::digest(id_src.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect();
            obs.push(Observation {
                id: format!("ai-{id}"),
                origin: "ai",
                title: r.title,
                category: r.category,
                file: file.name.clone(),
                location: ObsLocation { start_byte: oa, end_byte: ob, line: loc.line, column: loc.column, end_line: file.line_of(ob.saturating_sub(1).max(oa)), verified: true },
                evidence: vec![Evidence { quote: c.red.text[ra..rb].to_string(), redacted: c.red.touches_placeholder(ra, rb) }],
                observed: r.observed,
                inferred: r.inferred,
                review_relevance: r.relevance,
                confidence: ModelConfidence { model_reported: r.confidence, basis: "model-reported, uncalibrated; single chunk".into() },
                limitations,
                provider: ProviderInfo { host: host.clone(), model: cfg.model.clone(), prompt_version: prompt::PROMPT_VERSION },
                related_deterministic: vec![],
            });
        }
    }
    obs.sort_by(|a, b| (&a.file, a.location.start_byte, &a.category, &a.id).cmp(&(&b.file, b.location.start_byte, &b.category, &b.id)));
    obs.dedup_by(|a, b| a.id == b.id);
    sum.observations = obs.len();
    sum.coverage = if sum.first_party_bytes == 0 { 0.0 } else { (sum.reviewed_bytes as f64 / sum.first_party_bytes as f64 * 1000.0).round() / 1000.0 };
    let reason = if was_cancelled {
        Some("cancelled".to_string())
    } else if let Some(f) = &fatal {
        Some(format!("provider refused: {f}"))
    } else if sum.chunks_failed > 0 {
        Some(format!("{} chunk(s) failed", sum.chunks_failed))
    } else if !plan.over_budget.is_empty() {
        Some(format!("token budget reached: {} chunk(s) not sent", plan.over_budget.len()))
    } else {
        None
    };
    sum.status = if reason.is_some() { "incomplete" } else { "complete" }.into();
    sum.reason = reason;
    Review { summary: sum, observations: obs }
}

/// The default cache directory: `$JSINTEL_AI_CACHE` (`off` disables), else
/// `$XDG_CACHE_HOME/jsintel/ai`, else `~/.cache/jsintel/ai`.
pub fn cache_dir(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    match env("JSINTEL_AI_CACHE").filter(|v| !v.is_empty()) {
        Some(v) if v.eq_ignore_ascii_case("off") => None,
        Some(v) => Some(PathBuf::from(v)),
        None => env("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| env("HOME").filter(|v| !v.is_empty()).map(|h| PathBuf::from(h).join(".cache")))
            .map(|d| d.join("jsintel").join("ai")),
    }
}
