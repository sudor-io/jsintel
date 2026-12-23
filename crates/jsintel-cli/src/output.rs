//! Machine-readable outputs (schema `jsintel-report/1`, `docs/schema/jsintel-report-1.schema.json`):
//!
//! - `jsonl`: one `type: "report"` record per input (the 0.1 report fields unchanged, plus `schema` and `type`), then
//!   one `type: "summary"` record with the run's counts;
//! - `json`: one document (`type: "run"`) with `inputs`, `findings` (each item carries its `file`) and `summary`;
//! - `sarif`: SARIF 2.1.0 results for problems only — sensitive secrets, confirmed advisories, DOM XSS hints;
//!   endpoints, routes and libraries are inventory and appear only in JSON/JSONL.
//!
//! Version rules: additive fields keep `jsintel-report/1` (documented in the CHANGELOG); a removed or changed
//! field moves to `jsintel-report/2`.

use jsintel_core::{AnalysisStatus, Report, SecretClass};
use serde_json::{Map, Value, json};

pub const SCHEMA: &str = "jsintel-report/1";
const TOOL: &str = "jsintel";
const INFO_URI: &str = "https://github.com/sudor-io/jsintel";

/// Run-level counts (what stderr says, as data).
#[derive(Default, Clone)]
pub struct Summary {
    pub inputs: usize,
    pub complete: usize,
    pub partial: usize,
    pub skipped: usize,
    pub failed: usize,
    /// Files in given directories left out because their extension is not in `--ext`.
    pub skipped_by_extension: usize,
    /// Original sources from source maps analysed partly (not counted in the exit code).
    pub map_sources_partial: usize,
    pub endpoints: usize,
    pub secrets: usize,
    pub routes: usize,
    pub libraries: usize,
    pub dom_flows: usize,
    /// Run-level problems (failed OSV lookups, crawl errors), as printed on stderr.
    pub notes: Vec<String>,
    /// The AI review section (only when `--ai-scan` was given).
    pub ai_review: Option<Value>,
    /// AI observations (json document, SARIF); jsonl writes them as their own records.
    pub ai_observations: Vec<Value>,
}

impl Summary {
    pub fn add(&mut self, r: &Report) {
        self.inputs += 1;
        match r.status() {
            AnalysisStatus::Complete => self.complete += 1,
            AnalysisStatus::Partial => self.partial += 1,
            AnalysisStatus::Skipped => self.skipped += 1,
            AnalysisStatus::Failed => self.failed += 1,
        }
        self.endpoints += r.endpoints.len();
        self.secrets += r.secrets.len();
        self.routes += r.routes.len();
        self.libraries += r.libraries.len();
        self.dom_flows += r.dom_flows.len();
    }

    pub fn to_value(&self) -> Value {
        let mut v = json!({
            "inputs": self.inputs, "complete": self.complete, "partial": self.partial, "skipped": self.skipped,
            "failed": self.failed, "skipped_by_extension": self.skipped_by_extension,
            "map_sources_partial": self.map_sources_partial,
            "findings": { "endpoints": self.endpoints, "secrets": self.secrets, "routes": self.routes,
                          "libraries": self.libraries, "dom_flows": self.dom_flows },
            "notes": self.notes,
        });
        if let Some(ai) = &self.ai_review {
            v["ai_review"] = ai.clone();
        }
        v
    }
}

fn object(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// One JSONL record per AI observation.
pub fn ai_record(o: &Value) -> Value {
    let mut m = object(o.clone());
    m.insert("schema".into(), SCHEMA.into());
    m.insert("type".into(), "ai_observation".into());
    Value::Object(m)
}

/// The second SARIF run: AI observations, all at level `note`, marked as model inference.
pub fn sarif_ai_run(observations: &[Value]) -> Value {
    let rule = json!({ "id": "jsintel-ai/observation", "name": "AiReviewObservation",
        "shortDescription": { "text": "Model inference about code a reviewer may want to look at (not a verified finding)" },
        "defaultConfiguration": { "level": "note" } });
    let results: Vec<Value> = observations
        .iter()
        .map(|o| {
            let file = o["file"].as_str().unwrap_or("");
            let loc = &o["location"];
            let mut region = json!({ "startLine": loc["line"].as_u64().unwrap_or(1).max(1), "endLine": loc["end_line"].as_u64().unwrap_or(1).max(1) });
            if let Some(c) = loc["column"].as_u64() {
                region["startColumn"] = json!(c + 1);
            }
            let text = format!("{} — observed: {} Inferred (not verified): {}", o["title"].as_str().unwrap_or(""), o["observed"].as_str().unwrap_or(""), o["inferred"].as_str().unwrap_or(""));
            json!({
                "ruleId": "jsintel-ai/observation", "level": "note",
                "message": { "text": text },
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": uri(file) }, "region": region } }],
                "partialFingerprints": { "jsintelAiId": o["id"] },
                "properties": { "origin": "ai", "category": o["category"], "review_relevance": o["review_relevance"],
                                "model": o["provider"]["model"], "prompt_version": o["provider"]["prompt_version"] },
            })
        })
        .collect();
    json!({
        "tool": { "driver": { "name": "jsintel-ai", "version": env!("CARGO_PKG_VERSION"), "informationUri": INFO_URI, "rules": [rule] } },
        "results": results,
        "columnKind": "unicodeCodePoints",
    })
}

/// One JSONL record: the report's own fields, plus `schema` and `type`.
pub fn report_record(r: &Report) -> Value {
    let mut m = object(serde_json::to_value(r).unwrap_or(Value::Null));
    m.insert("schema".into(), SCHEMA.into());
    m.insert("type".into(), "report".into());
    Value::Object(m)
}

pub fn summary_record(s: &Summary) -> Value {
    let mut m = object(s.to_value());
    m.insert("schema".into(), SCHEMA.into());
    m.insert("type".into(), "summary".into());
    Value::Object(m)
}

/// The `--format json` document.
pub fn json_document(reports: &[Report], s: &Summary) -> Value {
    let mut inputs = Vec::new();
    let keys = ["endpoints", "secrets", "routes", "libraries", "scripts", "links", "graphql", "dom_flows", "hosts", "sourcemaps"];
    let mut findings: Map<String, Value> = keys.iter().map(|k| (k.to_string(), Value::Array(vec![]))).collect();
    for r in reports {
        let m = object(serde_json::to_value(r).unwrap_or(Value::Null));
        let mut input = Map::new();
        for k in ["file", "discovered_from", "sha256", "bytes", "parse_errors", "skipped", "public_path", "input"] {
            if let Some(v) = m.get(k) {
                input.insert(k.into(), v.clone());
            }
        }
        input.insert("status".into(), serde_json::to_value(r.status()).unwrap_or(Value::Null));
        inputs.push(Value::Object(input));
        for k in keys {
            let Some(Value::Array(items)) = m.get(k) else { continue };
            let out = findings.get_mut(k).and_then(Value::as_array_mut).expect("listed above");
            for it in items {
                let mut o = match it {
                    Value::Object(o) => o.clone(),
                    // routes, hosts and source maps are plain strings
                    other => {
                        let field = match k {
                            "routes" => "route",
                            "hosts" => "host",
                            _ => "url",
                        };
                        let mut o = Map::new();
                        o.insert(field.into(), other.clone());
                        o
                    }
                };
                o.insert("file".into(), r.file.clone().into());
                out.push(Value::Object(o));
            }
        }
    }
    let mut doc = json!({
        "schema": SCHEMA, "type": "run",
        "tool": { "name": TOOL, "version": env!("CARGO_PKG_VERSION") },
        "inputs": inputs, "findings": findings, "summary": s.to_value(),
    });
    if let Some(ai) = &s.ai_review {
        let mut section = ai.clone();
        section["items"] = Value::Array(s.ai_observations.clone());
        doc["ai_review"] = section;
    }
    doc
}

/// A SARIF artifact URI: URLs and relative paths as written; absolute paths as `file://` URIs.
fn uri(file: &str) -> String {
    let file = file.split('!').next().unwrap_or(file);
    if file.contains("://") {
        return file.to_string();
    }
    let p = file.replace('\\', "/");
    let enc: String = p
        .chars()
        .map(|c| match c {
            ' ' => "%20".to_string(),
            '#' => "%23".to_string(),
            '?' => "%3F".to_string(),
            '%' => "%25".to_string(),
            c => c.to_string(),
        })
        .collect();
    if p.starts_with('/') { format!("file://{enc}") } else { enc }
}

fn level(c: jsintel_core::Confidence) -> &'static str {
    match c {
        jsintel_core::Confidence::High => "error",
        jsintel_core::Confidence::Medium => "warning",
        jsintel_core::Confidence::Low => "note",
    }
}

fn location(file: &str, line: Option<u32>, column: Option<u32>) -> Value {
    let mut phys = json!({ "artifactLocation": { "uri": uri(file) } });
    if let Some(l) = line.filter(|l| *l > 0) {
        let mut region = json!({ "startLine": l });
        if let Some(c) = column {
            region["startColumn"] = json!(c + 1);
        }
        phys["region"] = region;
    }
    json!({ "physicalLocation": phys })
}

/// SARIF 2.1.0 log with one run (`jsintel`). Secret values are as in the report (redacted unless
/// `--show-secrets`).
pub fn sarif(reports: &[Report]) -> Value {
    let rules = vec![
        json!({ "id": "jsintel/secret", "name": "HardcodedSecret",
                "shortDescription": { "text": "A credential or other sensitive secret in client-side code" },
                "help": { "text": "Rotate the credential and remove it from code shipped to browsers. Public-by-design keys are not reported here." },
                "defaultConfiguration": { "level": "warning" }, "properties": { "tags": ["security", "secret"] } }),
        json!({ "id": "jsintel/advisory", "name": "VulnerableLibrary",
                "shortDescription": { "text": "A library version with a known advisory" },
                "help": { "text": "Only exact versions of libraries identified with medium or high confidence are reported; candidates and weak identities are in the JSON output as possible advisories." },
                "defaultConfiguration": { "level": "warning" }, "properties": { "tags": ["security", "dependency"] } }),
        json!({ "id": "jsintel/dom-xss-hint", "name": "DomXssHint",
                "shortDescription": { "text": "A path from attacker-influenced input to a DOM sink (for review)" },
                "help": { "text": "A hint for manual review, not a confirmed vulnerability." },
                "defaultConfiguration": { "level": "note" }, "properties": { "tags": ["security", "review"] } }),
    ];
    let mut results = Vec::new();
    for r in reports {
        for s in r.secrets.iter().filter(|s| s.class == SecretClass::Sensitive) {
            let mut text = format!("{} ({}, {} confidence): {}", s.kind, "sensitive", conf(s.confidence), s.value);
            if let Some(n) = &s.note {
                text.push_str(&format!(" — {n}"));
            }
            results.push(json!({
                "ruleId": "jsintel/secret", "ruleIndex": 0, "level": level(s.confidence),
                "message": { "text": text },
                "locations": [location(&r.file, Some(s.location.line), Some(s.location.column))],
                "properties": { "kind": s.kind, "class": "sensitive", "confidence": conf(s.confidence) },
            }));
        }
        for l in r.libraries.iter().flat_map(|l| l.with_included()) {
            for a in &l.advisories {
                results.push(json!({
                    "ruleId": "jsintel/advisory", "ruleIndex": 1, "level": "warning",
                    "message": { "text": format!("{} {} ({}): {a}", l.name, l.version, l.advisories_from) },
                    "locations": [location(&r.file, None, None)],
                    "properties": { "library": l.name, "version": l.version,
                                    "identity_confidence": l.identity_confidence },
                }));
            }
        }
        for f in &r.dom_flows {
            let mut text = format!("{} -> {}", f.source, f.sink);
            if let Some(n) = &f.note {
                text.push_str(&format!(" ({n})"));
            }
            results.push(json!({
                "ruleId": "jsintel/dom-xss-hint", "ruleIndex": 2, "level": "note",
                "message": { "text": text },
                "locations": [location(&r.file, Some(f.location.line), Some(f.location.column))],
            }));
        }
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": TOOL, "version": env!("CARGO_PKG_VERSION"), "informationUri": INFO_URI, "rules": rules } },
            "results": results,
            "columnKind": "unicodeCodePoints",
        }],
    })
}

fn conf(c: jsintel_core::Confidence) -> &'static str {
    match c {
        jsintel_core::Confidence::High => "high",
        jsintel_core::Confidence::Medium => "medium",
        jsintel_core::Confidence::Low => "low",
    }
}
