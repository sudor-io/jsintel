//! Offline advisories from OSV records on disk (no network).
//!
//! Input: a directory of OSV JSON records (for example osv.dev's npm export, unzipped), or one
//! JSON file holding a record or an array of records. Records follow the public OSV schema:
//! `affected[]` with `package {ecosystem, name}`, explicit `versions`, and `ranges` of
//! `SEMVER`/`ECOSYSTEM` type made of `introduced` / `fixed` / `last_affected` events. Records
//! with a `withdrawn` time are skipped.
//! JSIntel ships no advisory data; the user supplies the export.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use jsintel_analyze::{eol_note, npm_name};
use serde_json::Value;

use crate::osv::Advisories;

struct Entry {
    line: String,
    versions: Vec<String>,
    /// Each range: events in order, (kind, version).
    ranges: Vec<Vec<(String, String)>>,
}

pub struct OsvDb {
    by_package: HashMap<String, Vec<Entry>>,
    pub records: usize,
    needles: Option<Vec<String>>,
}

impl OsvDb {
    /// Loads the records that mention one of `packages` (npm names); `None` loads everything.
    /// The full npm export has hundreds of thousands of records, so each file is checked for
    /// a quoted package name before it is parsed.
    pub fn load(path: &Path, packages: Option<&HashSet<String>>) -> Result<Self, String> {
        let needles: Option<Vec<String>> = packages.map(|p| p.iter().map(|n| format!("\"{n}\"")).collect());
        let mut db = OsvDb { by_package: HashMap::new(), records: 0, needles };
        if path.is_dir() {
            let mut stack = vec![path.to_path_buf()];
            while let Some(dir) = stack.pop() {
                for e in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
                    let p = e.map_err(|e| e.to_string())?.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.extension().is_some_and(|x| x == "json") {
                        db.add_file(&p)?;
                    }
                }
            }
        } else {
            db.add_file(path)?;
        }
        Ok(db)
    }

    fn add_file(&mut self, p: &Path) -> Result<(), String> {
        let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if let Some(n) = &self.needles {
            if !n.iter().any(|needle| text.contains(needle.as_str())) {
                return Ok(());
            }
        }
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
        match v {
            Value::Array(items) => items.iter().for_each(|r| self.add(r)),
            r => self.add(&r),
        }
        Ok(())
    }

    fn add(&mut self, r: &Value) {
        let Some(id) = r["id"].as_str() else { return };
        // A withdrawn advisory was retracted by its publisher (OSV schema `withdrawn`); the OSV
        // service no longer lists it, and neither do we.
        if !r["withdrawn"].is_null() {
            return;
        }
        self.records += 1;
        let line = crate::osv::describe(id, r);
        for a in r["affected"].as_array().into_iter().flatten() {
            if a["package"]["ecosystem"].as_str() != Some("npm") {
                continue;
            }
            let Some(name) = a["package"]["name"].as_str() else { continue };
            let versions = a["versions"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect();
            let ranges = a["ranges"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|rg| matches!(rg["type"].as_str(), Some("SEMVER" | "ECOSYSTEM")))
                .map(|rg| {
                    rg["events"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|e| {
                            let o = e.as_object()?;
                            let (k, v) = o.iter().next()?;
                            Some((k.clone(), v.as_str()?.to_string()))
                        })
                        .collect()
                })
                .collect();
            self.by_package.entry(name.to_string()).or_default().push(Entry { line: line.clone(), versions, ranges });
        }
    }

    /// Advisories for each (name, version); libraries without records get an empty list.
    pub fn lookup(&self, libs: &[(String, String)]) -> Advisories {
        let mut out = Advisories::new();
        for (name, version) in libs {
            let mut lines: Vec<String> = self
                .by_package
                .get(npm_name(name))
                .into_iter()
                .flatten()
                .filter(|e| affected(e, version))
                .map(|e| e.line.clone())
                .collect();
            lines.sort();
            lines.dedup();
            lines.extend(eol_note(name).map(str::to_string));
            out.insert((name.clone(), version.clone()), lines);
        }
        out
    }
}

fn affected(e: &Entry, version: &str) -> bool {
    if e.versions.iter().any(|v| v == version) {
        return true;
    }
    let Some(ver) = Semver::parse(version) else { return false };
    e.ranges.iter().any(|events| in_range(events, &ver))
}

/// OSV range semantics: walking the events in version order, `introduced` opens an affected
/// interval, `fixed` closes it (exclusive), `last_affected` closes it (inclusive).
fn in_range(events: &[(String, String)], v: &Semver) -> bool {
    let mut ev: Vec<(Semver, &str)> = events
        .iter()
        .filter_map(|(k, x)| {
            let s = if x == "0" { Some(Semver::zero()) } else { Semver::parse(x) }?;
            Some((s, k.as_str()))
        })
        .collect();
    ev.sort_by(|a, b| a.0.cmp(&b.0));
    let mut affected = false;
    for (at, kind) in ev {
        match kind {
            "introduced" if *v >= at => affected = true,
            "fixed" if *v >= at => affected = false,
            "last_affected" if *v > at => affected = false,
            _ => {}
        }
    }
    affected
}

#[derive(Debug, PartialEq, Eq)]
struct Semver {
    core: [u64; 3],
    /// Pre-release identifiers; empty = a release (which sorts after its pre-releases).
    pre: Vec<String>,
}

impl Semver {
    fn zero() -> Self {
        Semver { core: [0, 0, 0], pre: vec![] }
    }

    fn parse(s: &str) -> Option<Self> {
        let s = s.trim().trim_start_matches('v');
        let s = s.split('+').next()?;
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, p.split('.').map(String::from).collect()),
            None => (s, vec![]),
        };
        let mut it = core.split('.');
        let mut n = [0u64; 3];
        for slot in n.iter_mut() {
            if let Some(p) = it.next() {
                *slot = p.parse().ok()?;
            }
        }
        Some(Semver { core: n, pre })
    }
}

impl Ord for Semver {
    fn cmp(&self, o: &Self) -> Ordering {
        self.core.cmp(&o.core).then_with(|| match (self.pre.is_empty(), o.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => {
                for (a, b) in self.pre.iter().zip(&o.pre) {
                    let c = match (a.parse::<u64>(), b.parse::<u64>()) {
                        (Ok(x), Ok(y)) => x.cmp(&y),
                        (Ok(_), Err(_)) => Ordering::Less,
                        (Err(_), Ok(_)) => Ordering::Greater,
                        _ => a.cmp(b),
                    };
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                self.pre.len().cmp(&o.pre.len())
            }
        })
    }
}

impl PartialOrd for Semver {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn ranges() {
        let r = ev(&[("introduced", "0"), ("fixed", "3.5.0")]);
        assert!(in_range(&r, &Semver::parse("3.4.1").unwrap()));
        assert!(!in_range(&r, &Semver::parse("3.5.0").unwrap()));
        assert!(in_range(&r, &Semver::parse("3.5.0-beta.1").unwrap()));
        let r = ev(&[("introduced", "1.2.0"), ("last_affected", "1.4.0")]);
        assert!(in_range(&r, &Semver::parse("1.4.0").unwrap()));
        assert!(!in_range(&r, &Semver::parse("1.4.1").unwrap()));
        assert!(!in_range(&r, &Semver::parse("1.1.9").unwrap()));
        let r = ev(&[("introduced", "1.0.0"), ("fixed", "1.0.5"), ("introduced", "2.0.0"), ("fixed", "2.0.3")]);
        assert!(in_range(&r, &Semver::parse("2.0.1").unwrap()));
        assert!(!in_range(&r, &Semver::parse("1.5.0").unwrap()));
    }

    #[test]
    fn lookup_from_records() {
        let dir = std::env::temp_dir().join(format!("jsintel-osvdb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("GHSA-test-0001.json"),
            r#"{"id":"GHSA-test-0001","aliases":["CVE-2020-0001"],"summary":"XSS in thing",
               "affected":[{"package":{"ecosystem":"npm","name":"jquery"},
                            "ranges":[{"type":"SEMVER","events":[{"introduced":"1.2.0"},{"fixed":"3.5.0"}]}]}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("GHSA-test-0002.json"),
            r#"{"id":"GHSA-test-0002","summary":"retracted","withdrawn":"2024-05-15T20:10:38Z",
               "affected":[{"package":{"ecosystem":"npm","name":"jquery"},
                            "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"9.0.0"}]}]}]}"#,
        )
        .unwrap();
        let db = OsvDb::load(&dir, None).unwrap();
        assert_eq!(db.records, 1, "the withdrawn record is not loaded");
        let only_react: HashSet<String> = ["react".to_string()].into();
        assert_eq!(OsvDb::load(&dir, Some(&only_react)).unwrap().records, 0);
        let adv = db.lookup(&[("jquery".into(), "3.4.1".into()), ("jquery".into(), "3.7.1".into()), ("angular".into(), "1.8.2".into())]);
        assert_eq!(adv[&("jquery".to_string(), "3.4.1".to_string())], ["GHSA-test-0001 (CVE-2020-0001): XSS in thing"]);
        assert!(adv[&("jquery".to_string(), "3.7.1".to_string())].is_empty());
        assert!(adv[&("angular".to_string(), "1.8.2".to_string())][0].contains("end-of-life"));
        std::fs::remove_dir_all(dir).ok();
    }
}
