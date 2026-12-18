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
///
/// Confirmed advisories need an exact version of an identity of at least medium confidence. A
/// weak identity's exact version, and the candidates of an undecided version, get OSV's answer as
/// possible advisories (replacing the built-in table's) — never as confirmed ones.
pub fn apply_from(libs: &mut [Library], adv: &Advisories, source: &str) {
    for l in libs.iter_mut() {
        // packages a library includes are findings too
        apply_from(&mut l.includes, adv, source);
        let weak = l.identity_confidence.as_deref() == Some("low");
        if l.version_is_exact() {
            // an unknown or undecided version has no advisory answer, and an empty OSV answer
            // for it must not read as "no known vulnerabilities"
            let Some(list) = adv.get(&(l.name.clone(), l.version.clone())) else { continue };
            if weak {
                l.possible_advisories = list.iter().map(|a| format!("if this is {} {} (weak identity): {a}", l.name, l.version)).collect();
            } else {
                l.advisories = list.clone();
            }
            l.advisories_from = source.into();
            continue;
        }
        let mut answered = false;
        let mut lines = Vec::new();
        for c in candidates(l) {
            if let Some(list) = adv.get(&(l.name.clone(), c.clone())) {
                answered = true;
                lines.extend(list.iter().map(|a| format!("if {c}: {a}")));
            }
        }
        if answered {
            lines.dedup();
            l.possible_advisories = lines;
            l.advisories_from = source.into();
        }
    }
}

/// At most this many candidate versions of one undecided finding are looked up.
const MAX_CANDIDATES: usize = 10;

/// The candidate versions of an undecided finding that name one release (`1.2.3`, not ranges).
fn candidates(l: &Library) -> Vec<String> {
    l.version_candidates
        .iter()
        .map(|c| c.version.clone())
        .filter(|v| v.split('.').count() >= 3 && v.bytes().next().is_some_and(|b| b.is_ascii_digit()) && !v.contains(char::is_whitespace))
        .take(MAX_CANDIDATES)
        .collect()
}

/// Unique (name, version) pairs to look up: exact versions of libraries (and the packages they
/// include), and the candidates of undecided ones.
pub fn unique<'a>(libs: impl IntoIterator<Item = &'a Library>) -> Vec<(String, String)> {
    libs.into_iter()
        .flat_map(Library::with_included)
        // a name only as a banner wrote it could be another npm package's: no lookups for it
        .filter(|l| l.name_source.as_deref() != Some("banner-unverified"))
        .flat_map(|l| {
            let versions = if l.version_is_exact() { vec![l.version.clone()] } else { candidates(l) };
            versions.into_iter().map(|v| (l.name.clone(), v))
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lib(version: &str, status: Option<&str>) -> Library {
        Library {
            name: "jquery".into(),
            version: version.into(),
            name_source: None,
            evidence: String::new(),
            advisories: vec!["built-in advisory".into()],
            advisories_from: "built-in".into(),
            version_status: status.map(str::to_string),
            version_policy: None,
            version_candidates: vec![],
            version_evidence: vec![],
            version_abstained: vec![],
            possible_advisories: vec![],
            includes: vec![],
            identity_basis: vec![],
            identity_confidence: None,
            extent: Default::default(),
        }
    }

    #[test]
    fn unverified_banner_names_are_not_looked_up() {
        let mut l = lib("1.2.3", Some("exact"));
        l.name_source = Some("banner-unverified".into());
        assert!(unique([&l]).is_empty());
        assert_eq!(unique([&lib("1.2.3", Some("exact"))]).len(), 1);
    }

    #[test]
    fn only_exact_versions_are_looked_up_or_updated() {
        let libs = vec![lib("3.4.1", Some("exact")), lib("unknown", Some("conflict")), lib("unknown", None), lib("3.5.0", None)];
        assert_eq!(unique(&libs), [("jquery".to_string(), "3.4.1".to_string()), ("jquery".to_string(), "3.5.0".to_string())]);
        // an (empty) answer for "unknown" must not turn into "no known vulnerabilities"
        let mut libs = libs;
        let mut adv = Advisories::new();
        adv.insert(("jquery".into(), "unknown".into()), vec![]);
        adv.insert(("jquery".into(), "3.4.1".into()), vec!["GHSA-x".into()]);
        apply(&mut libs, &adv);
        assert_eq!(libs[0].advisories, ["GHSA-x"]);
        assert_eq!(libs[1].advisories_from, "built-in");
    }

    #[test]
    fn weak_identities_and_candidates_get_possible_advisories_only() {
        let mut weak = lib("3.4.1", Some("exact"));
        weak.advisories = vec![];
        weak.identity_confidence = Some("low".into());
        let mut open = lib("unknown", Some("ambiguous"));
        open.advisories = vec![];
        open.version_candidates = ["3.4.0", "3.4.1"]
            .iter()
            .map(|v| jsintel_core::VersionCandidate { version: v.to_string(), groups: 1, support_permille: None })
            .collect();
        let mut libs = vec![weak, open];
        assert_eq!(unique(&libs), [("jquery".to_string(), "3.4.0".to_string()), ("jquery".to_string(), "3.4.1".to_string())]);
        let mut adv = Advisories::new();
        adv.insert(("jquery".into(), "3.4.1".into()), vec!["GHSA-x".into()]);
        adv.insert(("jquery".into(), "3.4.0".into()), vec![]);
        apply(&mut libs, &adv);
        assert!(libs[0].advisories.is_empty());
        assert_eq!(libs[0].possible_advisories, ["if this is jquery 3.4.1 (weak identity): GHSA-x"]);
        assert!(libs[1].advisories.is_empty());
        assert_eq!(libs[1].possible_advisories, ["if 3.4.1: GHSA-x"]);
    }
}
