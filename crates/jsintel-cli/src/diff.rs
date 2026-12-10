//! Attack-surface diff between two runs, for monitoring a target over time.
//!
//! Items are compared by what they are, not where they were found: bundle file names
//! change with every deploy (`main.9f8e.js` → `main.a41c.js`), so file names and
//! line numbers are ignored.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};

use jsintel_core::{Confidence, Report};
use serde::Serialize;

/// Everything comparable from one run.
#[derive(Default)]
pub struct Surface {
    /// "METHOD url" → (confidence, query, body, headers).
    endpoints: BTreeMap<String, (Confidence, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>)>,
    routes: BTreeSet<String>,
    graphql: BTreeSet<String>,
    dom_flows: BTreeSet<String>,
    /// name → versions (a page can load two versions of one library).
    libraries: BTreeMap<String, BTreeSet<String>>,
    advisories: BTreeMap<String, Vec<String>>,
    secrets: BTreeSet<String>,
    hosts: BTreeSet<String>,
}

/// Diff identity of an endpoint URL: what the call targets, not how the bundle spelled it.
/// The query string goes (its names are compared as `query_params`), every `{…}` hole
/// becomes `{}` (so `{id}` → `{itemId}` or `{a.q}` → `{b.q}` after a minifier run is no
/// change), and a trailing slash is dropped.
fn endpoint_key(url: &str) -> String {
    let base = url.split(['?', '#']).next().unwrap_or(url);
    let mut out = String::with_capacity(base.len());
    let mut depth = 0usize;
    for c in base.chars() {
        match c {
            '{' => {
                if depth == 0 {
                    out.push_str("{}");
                }
                depth += 1;
            }
            '}' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            _ => out.push(c),
        }
    }
    if out.len() > 1 && out.ends_with('/') && !out.ends_with("://") {
        out.pop();
    }
    out
}

impl Surface {
    pub fn add(&mut self, r: &Report) {
        for e in &r.endpoints {
            let key = format!("{} {}", e.method.as_deref().unwrap_or("?"), endpoint_key(&e.url));
            let entry = self.endpoints.entry(key).or_insert_with(|| (e.confidence, Default::default(), Default::default(), Default::default()));
            entry.0 = entry.0.max(e.confidence);
            entry.1.extend(e.query_params.iter().cloned());
            entry.2.extend(e.body_params.iter().cloned());
            entry.3.extend(e.headers.iter().cloned());
        }
        self.routes.extend(r.routes.iter().cloned());
        for g in &r.graphql {
            let id = match (&g.name, &g.hash) {
                (Some(n), _) => n.clone(),
                (None, Some(h)) => format!("sha256:{h}"),
                (None, None) => "(anonymous)".into(),
            };
            let vars = if g.variables.is_empty() { String::new() } else { format!(" vars={}", g.variables.join(",")) };
            self.graphql.insert(format!("{} {id}{vars}", g.operation));
        }
        for f in &r.dom_flows {
            let note = f.note.as_ref().map(|n| format!(" ({n})")).unwrap_or_default();
            self.dom_flows.insert(format!("{} -> {}{note}", f.source, f.sink));
        }
        for l in &r.libraries {
            self.libraries.entry(l.name.clone()).or_default().insert(l.version.clone());
            self.advisories.insert(format!("{} {}", l.name, l.version), l.advisories.clone());
        }
        for s in &r.secrets {
            self.secrets.insert(format!("{} {}", s.kind, s.value));
        }
        self.hosts.extend(r.hosts.iter().cloned());
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Added,
    Removed,
    Changed,
}

#[derive(Debug, Serialize)]
pub struct Item {
    pub change: Change,
    pub kind: &'static str,
    pub item: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

fn sets(out: &mut Vec<Item>, kind: &'static str, old: &BTreeSet<String>, new: &BTreeSet<String>) {
    for x in new.difference(old) {
        out.push(Item { change: Change::Added, kind, item: x.clone(), detail: None });
    }
    for x in old.difference(new) {
        out.push(Item { change: Change::Removed, kind, item: x.clone(), detail: None });
    }
}

fn joined(label: &str, s: &BTreeSet<String>) -> Option<String> {
    (!s.is_empty()).then(|| format!("{label}={}", s.iter().cloned().collect::<Vec<_>>().join(",")))
}

pub fn diff(old: &Surface, new: &Surface) -> Vec<Item> {
    let mut out = Vec::new();

    for (k, (conf, q, b, h)) in &new.endpoints {
        match old.endpoints.get(k) {
            None => {
                let detail: Vec<String> =
                    [joined("query", q), joined("body", b), joined("headers", h)].into_iter().flatten().collect();
                let detail = format!("{conf:?}{}", if detail.is_empty() { String::new() } else { format!(", {}", detail.join(" ")) });
                out.push(Item { change: Change::Added, kind: "endpoint", item: k.clone(), detail: Some(detail.to_lowercase()) });
            }
            Some((_, oq, ob, oh)) => {
                // Parameters added to or removed from a known endpoint (a rename shows as one
                // of each). Removals matter as much as additions: a dropped CSRF header or an
                // auth parameter that is no longer sent is a change to review.
                let mut signed = Vec::new();
                for (label, new_set, old_set) in [("query", q, oq), ("body", b, ob), ("headers", h, oh)] {
                    signed.extend(joined(&format!("-{label}"), &old_set.difference(new_set).cloned().collect()));
                    signed.extend(joined(&format!("+{label}"), &new_set.difference(old_set).cloned().collect()));
                }
                if !signed.is_empty() {
                    out.push(Item { change: Change::Changed, kind: "endpoint", item: k.clone(), detail: Some(signed.join(" ")) });
                }
            }
        }
    }
    for k in old.endpoints.keys().filter(|k| !new.endpoints.contains_key(*k)) {
        out.push(Item { change: Change::Removed, kind: "endpoint", item: k.clone(), detail: None });
    }

    sets(&mut out, "route", &old.routes, &new.routes);
    sets(&mut out, "graphql", &old.graphql, &new.graphql);
    sets(&mut out, "dom_flow", &old.dom_flows, &new.dom_flows);
    sets(&mut out, "secret", &old.secrets, &new.secrets);
    sets(&mut out, "host", &old.hosts, &new.hosts);

    let names: BTreeSet<&String> = old.libraries.keys().chain(new.libraries.keys()).collect();
    for name in names {
        let empty = BTreeSet::new();
        let (o, n) = (old.libraries.get(name).unwrap_or(&empty), new.libraries.get(name).unwrap_or(&empty));
        if o == n {
            continue;
        }
        let list = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>().join(", ");
        let advisories = |v: &String| new.advisories.get(&format!("{name} {v}")).map_or(0, Vec::len);
        let (change, item) = match (o.is_empty(), n.is_empty()) {
            (true, _) => (Change::Added, format!("{name} {}", list(n))),
            (_, true) => (Change::Removed, format!("{name} {}", list(o))),
            _ => (Change::Changed, format!("{name} {} -> {}", list(o), list(n))),
        };
        let adv: usize = n.iter().map(advisories).sum();
        let detail = (change != Change::Removed).then(|| format!("{adv} known advisor{}", if adv == 1 { "y" } else { "ies" }));
        out.push(Item { change, kind: "library", item, detail });
    }
    out
}

pub fn print_text(items: &[Item], w: &mut impl Write) -> io::Result<()> {
    if items.is_empty() {
        return writeln!(w, "{}", crate::style::paint(crate::style::HEADER, "== no attack-surface changes"));
    }
    let count = |c: Change| items.iter().filter(|i| i.change == c).count();
    let header = format!(
        "== attack-surface changes: {} added, {} removed, {} changed",
        count(Change::Added),
        count(Change::Removed),
        count(Change::Changed)
    );
    writeln!(w, "{}", crate::style::paint(crate::style::HEADER, header))?;
    for i in items {
        let (sign, st) = match i.change {
            Change::Added => ('+', crate::style::ADDED),
            Change::Removed => ('-', crate::style::REMOVED),
            Change::Changed => ('~', crate::style::CHANGED),
        };
        write!(w, "  {} {} {}", crate::style::paint(st, sign), crate::style::paint(crate::style::DIM, format!("[{}]", i.kind)), i.item)?;
        if let Some(d) = &i.detail {
            write!(w, "   {}", crate::style::paint(crate::style::DIM, format!("({d})")))?;
        }
        writeln!(w)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn surface(json: &str) -> Surface {
        let r: Report = serde_json::from_str(json).unwrap();
        let mut s = Surface::default();
        s.add(&r);
        s
    }

    const EP: &str = r#""kind":"http","source":"fetch","confidence":"high","location":{"line":1,"column":0}"#;

    #[test]
    fn file_names_and_locations_are_ignored() {
        let old = surface(&format!(
            r#"{{"file":"main.9f8e.js","sha256":"a","bytes":1,"parse_errors":0,"secrets":[],"sourcemaps":[],"hosts":[],
               "endpoints":[{{"method":"POST","url":"/api/a","query_params":[],"body_params":["x"],"headers":[],{EP}}}],
               "dom_flows":[{{"sink":"innerHTML","source":"location.hash","location":{{"line":3,"column":9}}}}],
               "libraries":[{{"name":"jquery","version":"3.4.1","evidence":"banner comment","advisories":["CVE-1"]}}]}}"#
        ));
        let new = surface(&format!(
            r#"{{"file":"main.a41c.js","sha256":"b","bytes":1,"parse_errors":0,"secrets":[],"sourcemaps":[],"hosts":[],
               "endpoints":[{{"method":"POST","url":"/api/a","query_params":[],"body_params":["x","isAdmin"],"headers":[],{EP}}},
                            {{"method":"GET","url":"/api/b","query_params":["q"],"body_params":[],"headers":[],{EP}}}],
               "dom_flows":[{{"sink":"innerHTML","source":"location.hash","location":{{"line":90,"column":1}}}}],
               "libraries":[{{"name":"jquery","version":"3.7.1","evidence":"banner comment","advisories":[]}}]}}"#
        ));
        let items = diff(&old, &new);
        let lines: Vec<String> = items.iter().map(|i| format!("{:?} {} {} {:?}", i.change, i.kind, i.item, i.detail)).collect();
        assert_eq!(
            lines,
            [
                r#"Added endpoint GET /api/b Some("high, query=q")"#,
                r#"Changed endpoint POST /api/a Some("+body=isAdmin")"#,
                r#"Changed library jquery 3.4.1 -> 3.7.1 Some("0 known advisories")"#,
            ]
        );
        assert!(diff(&new, &new).is_empty());
    }

    #[test]
    fn spelling_of_holes_query_and_trailing_slash_is_no_change() {
        let one = |url: &str, q: &str| {
            surface(&format!(
                r#"{{"file":"m.js","sha256":"a","bytes":1,"parse_errors":0,"secrets":[],"sourcemaps":[],"hosts":[],"dom_flows":[],"libraries":[],
                   "endpoints":[{{"method":"GET","url":"{url}","query_params":[{q}],"body_params":[],"headers":[],{EP}}}]}}"#
            ))
        };
        let old = one("/api/items/{id}?page={a.page}", r#""page""#);
        assert!(diff(&old, &one("/api/items/{itemId}/?page={zz.page}", r#""page""#)).is_empty());
        let added = diff(&old, &one("/api/items/{id}?page={a.page}&expand={a.expand}", r#""page","expand""#));
        let lines: Vec<String> = added.iter().map(|i| format!("{:?} {} {:?}", i.change, i.item, i.detail)).collect();
        assert_eq!(lines, [r#"Changed GET /api/items/{} Some("+query=expand")"#]);
        assert_eq!(endpoint_key("https://h.test/"), "https://h.test");
        assert_eq!(endpoint_key("/"), "/");
    }

    #[test]
    fn removed_and_renamed_parameters_are_changes() {
        let one = |q: &str, b: &str, h: &str| {
            surface(&format!(
                r#"{{"file":"m.js","sha256":"a","bytes":1,"parse_errors":0,"secrets":[],"sourcemaps":[],"hosts":[],"dom_flows":[],"libraries":[],
                   "endpoints":[{{"method":"POST","url":"/api/items","query_params":[{q}],"body_params":[{b}],"headers":[{h}],{EP}}}]}}"#
            ))
        };
        let old = one(r#""page","sort""#, r#""name""#, r#""X-CSRF-Token""#);
        // a query parameter removed, a body parameter renamed, a header dropped
        let new = one(r#""page""#, r#""title""#, "");
        let lines: Vec<String> = diff(&old, &new).iter().map(|i| format!("{:?} {} {:?}", i.change, i.item, i.detail)).collect();
        assert_eq!(lines, [r#"Changed POST /api/items Some("-query=sort -body=name +body=title -headers=X-CSRF-Token")"#]);
        assert!(diff(&new, &new).is_empty());
    }
}
