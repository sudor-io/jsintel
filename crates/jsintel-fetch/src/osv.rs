//! Known vulnerabilities for detected library versions, from OSV (osv.dev).
//!
//! Opt-in: it sends each detected (npm package, version) pair to the OSV API, nothing
//! else. One batch query lists the vulnerability ids; each id is then looked up once
//! for its summary and CVE aliases.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use jsintel_analyze::{eol_note, npm_name};
use jsintel_core::Library;
use serde_json::{Value, json};
use tokio::task::JoinSet;

pub const OSV_API: &str = "https://api.osv.dev";

/// At most this many vulnerability detail lookups per run.
const MAX_DETAILS: usize = 200;

pub struct Osv {
    client: reqwest::Client,
    base: String,
}

/// (name, version) → advisory lines.
pub type Advisories = HashMap<(String, String), Vec<String>>;

impl Osv {
    pub fn new(base: &str, user_agent: &str, timeout: Duration) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .user_agent(user_agent)
            .timeout(timeout)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Osv { client, base: base.trim_end_matches('/').to_string() })
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value, String> {
        let resp = self
            .client
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .map_err(|e| e.to_string())?;
        read_json(resp).await
    }

    /// Look up every (name, version). Libraries OSV has no entries for map to an
    /// empty list, which means "no known vulnerabilities", not "unknown".
    pub async fn lookup(&self, libs: &[(String, String)]) -> Result<Advisories, String> {
        if libs.is_empty() {
            return Ok(Advisories::new());
        }
        let queries: Vec<Value> = libs
            .iter()
            .map(|(n, v)| json!({"version": v, "package": {"name": npm_name(n), "ecosystem": "npm"}}))
            .collect();
        let batch = self.post("/v1/querybatch", &json!({ "queries": queries })).await?;
        let results = batch["results"].as_array().ok_or("osv: unexpected querybatch response")?;
        if results.len() != libs.len() {
            return Err("osv: querybatch returned a different number of results".into());
        }
        let ids: Vec<Vec<String>> = results
            .iter()
            .map(|r| {
                r["vulns"]
                    .as_array()
                    .map(|vs| vs.iter().filter_map(|v| v["id"].as_str().map(str::to_string)).collect())
                    .unwrap_or_default()
            })
            .collect();

        let unique: BTreeSet<&String> = ids.iter().flatten().collect();
        let details = self.details(unique.into_iter().take(MAX_DETAILS).cloned().collect()).await;

        let mut out = Advisories::new();
        for ((name, version), ids) in libs.iter().zip(ids) {
            let mut lines: Vec<String> =
                ids.iter().map(|id| details.get(id).cloned().unwrap_or_else(|| id.clone())).collect();
            lines.sort();
            lines.extend(eol_note(name).map(str::to_string));
            out.insert((name.clone(), version.clone()), lines);
        }
        Ok(out)
    }

    /// id → "GHSA-… (CVE-…): summary". Failed lookups are left out (the id is used).
    async fn details(&self, ids: Vec<String>) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut tasks = JoinSet::new();
        let mut pending = ids.into_iter();
        loop {
            while tasks.len() < 8 {
                let Some(id) = pending.next() else { break };
                let (client, url) = (self.client.clone(), format!("{}/v1/vulns/{id}", self.base));
                tasks.spawn(async move {
                    let v = match client.get(url).send().await {
                        Ok(r) => read_json(r).await.ok(),
                        Err(_) => None,
                    };
                    (id, v)
                });
            }
            let Some(done) = tasks.join_next().await else { break };
            if let Ok((id, Some(v))) = done {
                out.insert(id.clone(), describe(&id, &v));
            }
        }
        out
    }
}

async fn read_json(resp: reqwest::Response) -> Result<Value, String> {
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("osv: HTTP {}", status.as_u16()));
    }
    let text = resp.text().await.map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| format!("osv: {e}"))
}

pub(crate) fn describe(id: &str, v: &Value) -> String {
    let cves: Vec<&str> = v["aliases"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).filter(|a| a.starts_with("CVE-")).collect())
        .unwrap_or_default();
    let summary = v["summary"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| v["details"].as_str().and_then(|d| d.lines().find(|l| !l.trim().is_empty())))
        .map(|s| {
            let s = s.trim();
            if s.chars().count() > 120 { format!("{}…", s.chars().take(120).collect::<String>()) } else { s.to_string() }
        });
    let mut out = id.to_string();
    if !cves.is_empty() {
        out.push_str(&format!(" ({})", cves.join(", ")));
    }
    if let Some(s) = summary {
        out.push_str(&format!(": {s}"));
    }
    out
}

/// Replace built-in advisories with OSV's for every library OSV answered for.
pub fn apply(libs: &mut [Library], adv: &Advisories) {
    apply_from(libs, adv, "osv.dev")
}

/// Same, naming the source (e.g. "osv export" for `--osv-db`).
pub fn apply_from(libs: &mut [Library], adv: &Advisories, source: &str) {
    for l in libs {
        if let Some(list) = adv.get(&(l.name.clone(), l.version.clone())) {
            l.advisories = list.clone();
            l.advisories_from = source.into();
        }
    }
}

/// Unique (name, version) pairs.
pub fn unique<'a>(libs: impl IntoIterator<Item = &'a Library>) -> Vec<(String, String)> {
    libs.into_iter()
        .map(|l| (l.name.clone(), l.version.clone()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
