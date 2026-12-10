//! Offline release database (`--lib-db`).
//!
//! Built by `tools/libfp/releases.py` from every stable npm release of the listed libraries:
//! per library, the string literals of each release's browser build (literals shared with
//! another library are left out). A file's version is the release whose literal set fits the
//! literals found in the file best: fewest literals the release does not have, then fewest
//! of its literals missing from the file. Production builds rarely state their own version;
//! their strings still differ from release to release.
//!
//! Releases whose stored features are identical always tie. For them the database may also hold
//! version features (`tools/libfp/versions.py`): hashes of comments, short string
//! literals and short code segments that differ within the tie group. They rank tied releases the
//! same way and are never used for identity.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;

use serde::Deserialize;

#[derive(Deserialize)]
struct RawLib {
    releases: Vec<String>,
    sizes: Vec<u32>,
    literals: HashMap<String, String>,
    #[serde(default)]
    vfeatures: HashMap<String, String>,
    #[serde(default)]
    vsizes: Vec<u32>,
}

#[derive(Deserialize)]
struct RawDb {
    built: String,
    libraries: HashMap<String, RawLib>,
}

struct Lib {
    releases: Vec<String>,
    sizes: Vec<u32>,
    vsizes: Vec<u32>,
}

pub struct LibDb {
    pub built: String,
    libs: Vec<(String, Lib)>,
    /// literal → id
    index: HashMap<String, usize>,
    /// code-segment hash (first 6 bytes of SHA-256) → id
    segments: HashMap<u64, usize>,
    /// id → (library index, release ranges as stored, parsed when the literal is found: a file
    /// matches a few hundred of the database's literals, the load would otherwise parse all)
    owner: Vec<(usize, Box<str>)>,
    /// version-feature hash → (library index, release ranges)
    vfeatures: HashMap<u64, (usize, Vec<(u32, u32)>)>,
}

impl fmt::Debug for LibDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LibDb({} libraries, {} literals, built {})", self.libs.len(), self.owner.len(), self.built)
    }
}

/// The release-database verdict for one library in one file.
#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    /// Releases that fit equally well (ascending).
    pub releases: Vec<String>,
    /// Distinct database literals of this library found in the file.
    pub found: usize,
    /// Share of the best release's literals found in the file.
    pub coverage: f64,
    /// Found literals the best release does not contain.
    pub foreign: usize,
    /// Version features that told tied releases apart (0: none used).
    pub version_features: usize,
}

fn parse_ranges(s: &str) -> Vec<(u32, u32)> {
    s.split(',')
        .filter_map(|p| {
            let (a, b) = p.split_once('-').unwrap_or((p, p));
            Some((a.parse().ok()?, b.parse().ok()?))
        })
        .collect()
}

impl LibDb {
    pub fn load(path: &Path) -> Result<LibDb, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn from_json(text: &str) -> Result<LibDb, String> {
        let raw: RawDb = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let mut libs = Vec::new();
        let mut index = HashMap::new();
        let mut segments = HashMap::new();
        let mut owner = Vec::new();
        let mut vfeatures = HashMap::new();
        let mut names: Vec<_> = raw.libraries.into_iter().collect();
        names.sort_by(|a, b| a.0.cmp(&b.0));
        for (i, (name, l)) in names.into_iter().enumerate() {
            for (lit, r) in l.literals {
                match lit.strip_prefix('#').and_then(|h| u64::from_str_radix(h, 16).ok()) {
                    Some(h) => segments.insert(h, owner.len()),
                    None => index.insert(lit, owner.len()),
                };
                owner.push((i, r.into_boxed_str()));
            }
            for (h, r) in l.vfeatures {
                if let Ok(h) = u64::from_str_radix(&h, 16) {
                    vfeatures.insert(h, (i, parse_ranges(&r)));
                }
            }
            let mut vsizes = l.vsizes;
            vsizes.resize(l.releases.len(), 0);
            libs.push((name, Lib { releases: l.releases, sizes: l.sizes, vsizes }));
        }
        Ok(LibDb { built: raw.built, libs, index, segments, owner, vfeatures })
    }

    /// Every library of the database with literals among the file's string literals (their raw
    /// source text, as the database was built), and its best-fitting releases.
    /// `version_features`: the file's version-feature hashes (`libs.rs` `version_features`).
    pub fn scan<'a>(
        &self,
        literals: impl IntoIterator<Item = &'a str>,
        segments: impl IntoIterator<Item = u64>,
        version_features: impl IntoIterator<Item = u64>,
    ) -> HashMap<String, Match> {
        let mut found: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut seen = std::collections::HashSet::new();
        let ids = literals.into_iter().filter_map(|l| self.index.get(l)).chain(segments.into_iter().filter_map(|h| self.segments.get(&h)));
        for &id in ids {
            if seen.insert(id) {
                found.entry(self.owner[id].0).or_default().push(id);
            }
        }
        let mut vfound: HashMap<usize, Vec<&Vec<(u32, u32)>>> = HashMap::new();
        for h in version_features {
            if let Some((li, r)) = self.vfeatures.get(&h) {
                vfound.entry(*li).or_default().push(r);
            }
        }
        let mut out = HashMap::new();
        for (li, ids) in found {
            let (name, lib) = &self.libs[li];
            let mut hits = vec![0u32; lib.releases.len()];
            for &id in &ids {
                for (a, b) in parse_ranges(&self.owner[id].1) {
                    for h in hits.iter_mut().take(b as usize + 1).skip(a as usize) {
                        *h += 1;
                    }
                }
            }
            let n = ids.len() as u32;
            // fewest found literals the release lacks, then fewest of its literals not found
            let key = |r: usize| (n - hits[r], lib.sizes[r].saturating_sub(hits[r]));
            let Some(best) = (0..lib.releases.len()).min_by_key(|&r| key(r)) else { continue };
            let k = key(best);
            let mut tied: Vec<usize> = (0..lib.releases.len()).filter(|&r| key(r) == k).collect();
            // Tied releases: rank them by the version features that differ among them, in the
            // same way (fewest found features a release lacks, then fewest of its own missing).
            let mut used = 0;
            if tied.len() > 1 {
                let has = |rs: &Vec<(u32, u32)>, r: usize| rs.iter().any(|&(a, b)| a as usize <= r && r <= b as usize);
                let relevant: Vec<&Vec<(u32, u32)>> = vfound
                    .get(&li)
                    .map(|v| v.iter().copied().filter(|rs| tied.iter().any(|&r| has(rs, r))).collect())
                    .unwrap_or_default();
                if !relevant.is_empty() {
                    let vkey = |r: usize| {
                        let hits = relevant.iter().filter(|rs| has(rs, r)).count() as u32;
                        (relevant.len() as u32 - hits, lib.vsizes[r].saturating_sub(hits))
                    };
                    let best_v = tied.iter().map(|&r| vkey(r)).min().unwrap();
                    let narrowed: Vec<usize> = tied.iter().copied().filter(|&r| vkey(r) == best_v).collect();
                    if narrowed.len() < tied.len() {
                        used = relevant.len();
                        tied = narrowed;
                    }
                }
            }
            let releases: Vec<String> = tied.iter().map(|&r| lib.releases[r].clone()).collect();
            let coverage = if lib.sizes[best] == 0 { 0.0 } else { hits[best] as f64 / lib.sizes[best] as f64 };
            out.insert(name.clone(), Match { releases, found: ids.len(), coverage, foreign: k.0 as usize, version_features: used });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> LibDb {
        let json = r##"{"built": "t", "libraries": {"widget": {
            "releases": ["1.0.0", "1.1.0", "1.1.1", "2.0.0"], "sizes": [3, 4, 4, 3],
            "literals": {"Widget failed to mount": "0-3", "widget: legacy mode on": "0-2",
                         "widget: hydrate started": "1-3", "widget: patched render": "2",
                         "widget: old render path": "0-1", "widget v2 renderer": "3", "#00000000abcd": "1"}},
            "gadget": {"releases": ["1.0.0", "1.0.1", "1.0.2"], "sizes": [1, 1, 1],
                       "literals": {"gadget mounted twice": "0-2"},
                       "vfeatures": {"000000000001": "0", "000000000002": "1-2", "000000000003": "2"},
                       "vsizes": [1, 1, 2]}}}"##;
        LibDb::from_json(json).unwrap()
    }

    #[test]
    fn exact_release() {
        let m = db().scan(["Widget failed to mount", "widget: legacy mode on", "widget: hydrate started", "widget: patched render"], [], []);
        assert_eq!(m["widget"].releases, ["1.1.1"]);
        assert_eq!(m["widget"].foreign, 0);
    }

    #[test]
    fn releases_with_the_same_strings_tie() {
        let m = db().scan(["Widget failed to mount", "widget: legacy mode on"], [], []);
        assert_eq!(m["widget"].releases, ["1.0.0"]); // fewest missing literals
        let m = db().scan(["widget v2 renderer", "Widget failed to mount", "widget: hydrate started"], [], []);
        assert_eq!(m["widget"].releases, ["2.0.0"]);
        // a code-segment hash tells 1.1.0 from 1.1.1
        let m = db().scan(["Widget failed to mount", "widget: legacy mode on", "widget: hydrate started"], [0xabcd], []);
        assert_eq!(m["widget"].releases, ["1.1.0"]);
    }

    #[test]
    fn version_features_split_ties() {
        let d = db();
        let m = d.scan(["gadget mounted twice"], [], []);
        assert_eq!(m["gadget"].releases, ["1.0.0", "1.0.1", "1.0.2"]);
        assert_eq!(m["gadget"].version_features, 0);
        let m = d.scan(["gadget mounted twice"], [], [2]);
        assert_eq!(m["gadget"].releases, ["1.0.1"]); // 1.0.2 has feature 3 too, not found
        let m = d.scan(["gadget mounted twice"], [], [2, 3]);
        assert_eq!(m["gadget"].releases, ["1.0.2"]);
        // a feature of no tied release is ignored; identity never comes from version features
        let m = d.scan(["Widget failed to mount", "widget: legacy mode on"], [], [1, 2, 3]);
        assert!(!m.contains_key("gadget"));
    }
}
