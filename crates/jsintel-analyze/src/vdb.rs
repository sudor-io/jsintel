//! Release-level version database (`--lib-db` with a `JSVDB` file; built by
//! `tools/libfp/versions_db.py`).
//!
//! For every package, the features of every selected release — function-level fingerprints and
//! string literals (`fnfp`) — as ranges over the package's releases in version order. Features in
//! every release are left out (they say nothing about the version), and so are features found in
//! many packages (shared helpers). A file's version is the set of releases that lack the fewest
//! of the file's matching features; releases that tie are all reported. Nothing is forced: too
//! few matching features give no answer, and a tie stays a tie.
//!
//! Container: `JSVDB` + format byte + u32 index length + index (varint count, then per package
//! name, offset, length; then a JSON metadata string) + shards. Only the index is read when the
//! database is opened; a package's shard is read and decoded the first time that package is
//! identified, so start-up and memory do not grow with the database. Shards are independent:
//! updating one package re-encodes its shard and re-packs the container.

use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use sha2::{Digest, Sha256};

/// Low 48 bits of the engine's 64-bit feature hashes, as stored.
pub const MASK48: u64 = (1 << 48) - 1;
/// Fewest release-specific features a file must share with a package for an answer.
pub const MIN_MATCHED: usize = 8;

pub struct VersionDb {
    path: PathBuf,
    index: HashMap<String, (u64, u64)>,
    data_start: u64,
    pub meta: String,
    cache: Mutex<HashMap<String, Option<Arc<Shard>>>>,
    hashes: OnceLock<Option<BuildHashes>>,
}

/// Reserved index name of the whole-file build hashes (never a package name).
pub const HASHES_ENTRY: &str = "\0hashes";

/// Whole-file build hashes (`tools/libfp/build_hashes.py`): the first 8 bytes of the SHA-256 of
/// every recorded release build (as served, and normalised) → (package, version).
#[derive(Debug)]
struct BuildHashes {
    packages: Vec<String>,
    versions: Vec<String>,
    keys: Vec<u64>,
    refs: Vec<(u32, u32)>,
}

impl BuildHashes {
    fn decode(b: &[u8]) -> Option<BuildHashes> {
        if !b.starts_with(b"JSVH") || *b.get(4)? != 1 {
            return None;
        }
        let mut at = 5;
        let table = |at: &mut usize| -> Option<Vec<String>> {
            let n = varint(b, at)? as usize;
            (0..n).map(|_| string(b, at)).collect()
        };
        let packages = table(&mut at)?;
        let versions = table(&mut at)?;
        let n = varint(b, &mut at)? as usize;
        let raw = b.get(at..at.checked_add(n.checked_mul(8)?)?)?;
        let keys: Vec<u64> = raw.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
        at += n * 8;
        let mut refs = Vec::with_capacity(n);
        for _ in 0..n {
            let (p, v) = (varint(b, &mut at)? as u32, varint(b, &mut at)? as u32);
            if p as usize >= packages.len() || v as usize >= versions.len() {
                return None;
            }
            refs.push((p, v));
        }
        Some(BuildHashes { packages, versions, keys, refs })
    }

    fn lookup(&self, key: u64, out: &mut Vec<(String, String)>) {
        let i = self.keys.partition_point(|&k| k < key);
        for j in i..self.keys.len() {
            if self.keys[j] != key {
                break;
            }
            let (p, v) = self.refs[j];
            let hit = (self.packages[p as usize].clone(), self.versions[v as usize].clone());
            if !out.contains(&hit) {
                out.push(hit);
            }
        }
    }
}

fn hash_key(text: &str) -> u64 {
    let d = Sha256::digest(text.as_bytes());
    u64::from_be_bytes(d[..8].try_into().unwrap())
}

/// The normalised text the build hashes were also recorded for (same rule as
/// `build_hashes.py normalise`): BOM and CR before LF removed, jsDelivr's header comment removed,
/// source-map comment lines removed, outer space/tab/CR/LF trimmed.
pub fn normalise_build(text: &str) -> String {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text).replace("\r\n", "\n");
    let mut t = text.as_str();
    if t.starts_with("/**") {
        if let Some(end) = t.find("*/").filter(|&e| e > 0) {
            if t[..end].contains("jsDelivr") || t[..end].contains("Original file: /npm/") {
                t = t[end + 2..].trim_start_matches('\n');
            }
        }
    }
    let ws: &[char] = &[' ', '\t', '\r', '\n'];
    let map = |l: &str| {
        let s = l.trim_matches(ws);
        s.starts_with("//# sourceMappingURL=")
            || s.starts_with("//@ sourceMappingURL=")
            || ((s.starts_with("/*# sourceMappingURL=") || s.starts_with("/*@ sourceMappingURL=")) && s.ends_with("*/"))
    };
    t.split('\n').filter(|l| !map(l)).collect::<Vec<_>>().join("\n").trim_matches(ws).to_string()
}

impl fmt::Debug for VersionDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VersionDb({} packages, {})", self.index.len(), self.path.display())
    }
}

/// One package's releases and features.
#[derive(Debug)]
pub struct Shard {
    pub releases: Vec<String>,
    /// kept features per release
    pub counts: Vec<u32>,
    hashes: Vec<u64>,
    /// feature i's ranges: `ranges[starts[i]..starts[i + 1]]`, each (first release, count)
    starts: Vec<u32>,
    ranges: Vec<(u32, u32)>,
    /// every stable release of the package, indexed or not (empty: unknown)
    pub all: Vec<String>,
}

fn semver(v: &str) -> (u64, u64, u64) {
    let mut it = v.split(['.', '-', '+']).map(|p| p.parse::<u64>().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0), it.next().unwrap_or(0))
}

/// The releases that fit a file best.
#[derive(Debug, Clone, PartialEq)]
pub struct Fit {
    /// Versions that tie for the fewest missing features (ascending).
    pub candidates: Vec<String>,
    /// The file's features found in the package's table.
    pub matched: usize,
    /// Of those, how many the best releases lack.
    pub foreign: usize,
    /// The fewest missing features among releases outside the candidates (None: all tie).
    pub runner_up: Option<usize>,
}

fn varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut v: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = *b.get(*at)?;
        *at += 1;
        v |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

fn string(b: &[u8], at: &mut usize) -> Option<String> {
    let n = varint(b, at)? as usize;
    let s = b.get(*at..*at + n)?;
    *at += n;
    Some(String::from_utf8_lossy(s).into_owned())
}

/// The container magic, for callers that pick a database format.
pub fn is_version_db(head: &[u8]) -> bool {
    head.starts_with(b"JSVDB")
}

impl VersionDb {
    pub fn open(path: &Path) -> Result<VersionDb, String> {
        let err = |e: std::io::Error| format!("{}: {e}", path.display());
        let mut f = File::open(path).map_err(err)?;
        let mut head = [0u8; 10];
        f.read_exact(&mut head).map_err(err)?;
        if !is_version_db(&head) || head[5] != 1 {
            return Err(format!("{}: not a JSIntel version database (format 1)", path.display()));
        }
        let n = u32::from_le_bytes([head[6], head[7], head[8], head[9]]) as usize;
        let mut idx = vec![0u8; n];
        f.read_exact(&mut idx).map_err(err)?;
        let bad = || format!("{}: damaged index", path.display());
        let mut at = 0;
        let count = varint(&idx, &mut at).ok_or_else(bad)?;
        let mut index = HashMap::with_capacity(count as usize);
        for _ in 0..count {
            let name = string(&idx, &mut at).ok_or_else(bad)?;
            let off = varint(&idx, &mut at).ok_or_else(bad)?;
            let len = varint(&idx, &mut at).ok_or_else(bad)?;
            index.insert(name, (off, len));
        }
        let meta = string(&idx, &mut at).unwrap_or_default();
        Ok(VersionDb { path: path.to_path_buf(), index, data_start: 10 + n as u64, meta, cache: Mutex::new(HashMap::new()), hashes: OnceLock::new() })
    }

    pub fn packages(&self) -> usize {
        self.index.len() - usize::from(self.index.contains_key(HASHES_ENTRY))
    }

    fn read_entry(&self, name: &str) -> Option<Vec<u8>> {
        let &(off, len) = self.index.get(name)?;
        let mut f = File::open(&self.path).ok()?;
        f.seek(SeekFrom::Start(self.data_start + off)).ok()?;
        let mut b = vec![0u8; len as usize];
        f.read_exact(&mut b).ok()?;
        Some(b)
    }

    /// Whether the database carries whole-file build hashes.
    pub fn has_build_hashes(&self) -> bool {
        self.index.contains_key(HASHES_ENTRY)
    }

    /// The recorded release builds whose whole text this file is (as served or normalised):
    /// (package, version) pairs, empty when none (or the database has no build hashes).
    pub fn build_matches(&self, text: &str) -> Vec<(String, String)> {
        let Some(h) = self.hashes.get_or_init(|| self.read_entry(HASHES_ENTRY).and_then(|b| BuildHashes::decode(&b))) else {
            return vec![];
        };
        let mut out = Vec::new();
        h.lookup(hash_key(text), &mut out);
        let norm = normalise_build(text);
        if norm != text {
            h.lookup(hash_key(&norm), &mut out);
        }
        out
    }

    pub fn has(&self, name: &str) -> bool {
        self.index.contains_key(name)
    }

    /// A package's shard, read and decoded on first use (None when absent or damaged).
    pub fn shard(&self, name: &str) -> Option<Arc<Shard>> {
        if let Some(s) = self.cache.lock().ok()?.get(name) {
            return s.clone();
        }
        let s = (name != HASHES_ENTRY).then(|| self.read_entry(name)).flatten().and_then(|b| Shard::decode(&b).map(Arc::new));
        self.cache.lock().ok()?.insert(name.to_string(), s.clone());
        s
    }
}

impl Shard {
    pub fn decode(b: &[u8]) -> Option<Shard> {
        if !b.starts_with(b"JSVD") || *b.get(4)? != 1 {
            return None;
        }
        let mut at = 5;
        let n = varint(b, &mut at)? as usize;
        let mut releases = Vec::with_capacity(n);
        let mut counts = Vec::with_capacity(n);
        for _ in 0..n {
            releases.push(string(b, &mut at)?);
            counts.push(varint(b, &mut at)? as u32);
        }
        let nf = varint(b, &mut at)? as usize;
        let mut hashes = Vec::with_capacity(nf);
        let mut starts = Vec::with_capacity(nf + 1);
        let mut ranges = Vec::with_capacity(nf + nf / 4);
        let mut prev = 0u64;
        for _ in 0..nf {
            prev = prev.checked_add(varint(b, &mut at)?)?;
            hashes.push(prev);
            starts.push(ranges.len() as u32);
            let nr = varint(b, &mut at)? as usize;
            let mut end = 0u32;
            for _ in 0..nr {
                let s = end.checked_add(varint(b, &mut at)? as u32)?;
                let len = varint(b, &mut at)? as u32 + 1;
                if s as usize + len as usize > n {
                    return None;
                }
                ranges.push((s, len));
                end = s + len;
            }
        }
        starts.push(ranges.len() as u32);
        let mut all = Vec::new();
        if at < b.len() {
            let n_all = varint(b, &mut at)? as usize;
            for _ in 0..n_all {
                all.push(string(b, &mut at)?);
            }
        }
        Some(Shard { releases, counts, hashes, starts, ranges, all })
    }

    /// Indexed candidates widened by the releases the database has no features for: a release
    /// between two indexed releases may be either neighbour's code, so it joins when a neighbour
    /// is a candidate (the last patch release of an old minor line stands for the whole line).
    fn widen(&self, cands: &[usize]) -> Vec<String> {
        let mut out: Vec<String> = cands.iter().map(|&i| self.releases[i].clone()).collect();
        if self.all.is_empty() {
            return out;
        }
        let indexed: Vec<(u64, u64, u64)> = self.releases.iter().map(|v| semver(v)).collect();
        let chosen: std::collections::HashSet<usize> = cands.iter().copied().collect();
        let known: std::collections::HashSet<&str> = self.releases.iter().map(String::as_str).collect();
        for u in &self.all {
            if known.contains(u.as_str()) {
                continue;
            }
            let k = semver(u);
            let next = indexed.partition_point(|x| *x < k);
            let prev = next.checked_sub(1);
            if prev.is_some_and(|p| chosen.contains(&p)) || (next < indexed.len() && chosen.contains(&next)) {
                out.push(u.clone());
            }
        }
        out.sort_by_key(|v| semver(v));
        out.dedup();
        out
    }

    /// Whether a feature (any width; its low 48 bits) is one of the package's recorded
    /// release-specific features.
    pub fn has_feature(&self, h: u64) -> bool {
        self.hashes.binary_search(&(h & MASK48)).is_ok()
    }

    /// Per indexed release, how many of the query's matching features it lacks, and how many
    /// matched (None below [`MIN_MATCHED`]).
    pub fn foreign_counts(&self, query: &[u64]) -> Option<(Vec<usize>, usize)> {
        let n = self.releases.len();
        let mut diff = vec![0i64; n + 1];
        let mut matched = 0usize;
        let mut seen: Vec<u64> = query.iter().map(|h| h & MASK48).collect();
        seen.sort_unstable();
        seen.dedup();
        for h in seen {
            if let Ok(i) = self.hashes.binary_search(&h) {
                matched += 1;
                for &(s, len) in &self.ranges[self.starts[i] as usize..self.starts[i + 1] as usize] {
                    diff[s as usize] += 1;
                    diff[(s + len) as usize] -= 1;
                }
            }
        }
        if matched < MIN_MATCHED {
            return None;
        }
        let mut present = 0i64;
        Some(((0..n).map(|i| {
            present += diff[i];
            matched - present as usize
        }).collect(), matched))
    }

    /// Fit of a file's feature hashes (any width; compared on their low 48 bits). Releases that
    /// lack the fewest matching features are the candidates, together with releases within
    /// `tolerance` of them (build differences make a few features miss).
    pub fn attribute(&self, query: &[u64], tolerance: usize) -> Option<Fit> {
        let n = self.releases.len();
        let (foreign, matched) = self.foreign_counts(query)?;
        let best = *foreign.iter().min()?;
        let cut = best + tolerance;
        let chosen: Vec<usize> = (0..n).filter(|&i| foreign[i] <= cut).collect();
        let runner_up = (0..n).filter(|&i| foreign[i] > cut).map(|i| foreign[i]).min();
        Some(Fit { candidates: self.widen(&chosen), matched, foreign: best, runner_up })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn put(out: &mut Vec<u8>, mut n: u64) {
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }

    /// A shard in the builder's format: releases and, per feature hash, its release indexes.
    pub(crate) fn shard_bytes(releases: &[&str], table: &[(u64, &[u32])]) -> Vec<u8> {
        let mut b = b"JSVD".to_vec();
        b.push(1);
        put(&mut b, releases.len() as u64);
        for r in releases {
            put(&mut b, r.len() as u64);
            b.extend_from_slice(r.as_bytes());
            put(&mut b, 0);
        }
        let mut t: Vec<(u64, &[u32])> = table.to_vec();
        t.sort_by_key(|x| x.0);
        put(&mut b, t.len() as u64);
        let mut prev = 0;
        for (h, ix) in t {
            put(&mut b, h - prev);
            prev = h;
            // contiguous runs
            let mut runs: Vec<(u32, u32)> = Vec::new();
            for &i in ix {
                match runs.last_mut() {
                    Some((s, n)) if *s + *n == i => *n += 1,
                    _ => runs.push((i, 1)),
                }
            }
            put(&mut b, runs.len() as u64);
            let mut end = 0;
            for (s, n) in runs {
                put(&mut b, (s - end) as u64);
                put(&mut b, (n - 1) as u64);
                end = s + n;
            }
        }
        b
    }

    #[test]
    fn fewest_missing_features_win_and_ties_stay() {
        // features 1..=8 exist from release 1 on, 9..=12 only in 2 and 3, 13 only in 3
        let mut table: Vec<(u64, Vec<u32>)> = (1..=8).map(|h| (h, vec![1, 2, 3])).collect();
        table.extend((9..=12).map(|h| (h, vec![2, 3])));
        table.push((13, vec![3]));
        let refs: Vec<(u64, &[u32])> = table.iter().map(|(h, v)| (*h, v.as_slice())).collect();
        let s = Shard::decode(&shard_bytes(&["1.0.0", "1.1.0", "1.2.0", "1.3.0"], &refs)).unwrap();
        // a file with 1..=12: 1.2.0 and 1.3.0 both have all of them
        let q: Vec<u64> = (1..=12).collect();
        let fit = s.attribute(&q, 0).unwrap();
        assert_eq!(fit.candidates, ["1.2.0", "1.3.0"]);
        assert_eq!((fit.matched, fit.foreign, fit.runner_up), (12, 0, Some(4)));
        // with 13 as well only 1.3.0 fits
        let q: Vec<u64> = (1..=13).collect();
        assert_eq!(s.attribute(&q, 0).unwrap().candidates, ["1.3.0"]);
        // too few matching features: no answer
        assert_eq!(s.attribute(&[1, 2, 3], 0), None);
    }

    #[test]
    fn unindexed_releases_next_to_a_fit_stay_candidates() {
        // indexed: 1.0.9 (last of 1.0), 1.1.0, 1.1.1; also published: 1.0.0..1.0.8
        let table: Vec<(u64, Vec<u32>)> = (1..=10).map(|h| (h, vec![0])).collect();
        let refs: Vec<(u64, &[u32])> = table.iter().map(|(h, v)| (*h, v.as_slice())).collect();
        let mut b = shard_bytes(&["1.0.9", "1.1.0", "1.1.1"], &refs);
        let all = ["1.0.0", "1.0.5", "1.0.8", "1.0.9", "1.1.0", "1.1.1"];
        put(&mut b, all.len() as u64);
        for v in all {
            put(&mut b, v.len() as u64);
            b.extend_from_slice(v.as_bytes());
        }
        let s = Shard::decode(&b).unwrap();
        let fit = s.attribute(&(1..=10).collect::<Vec<u64>>(), 0).unwrap();
        assert_eq!(fit.candidates, ["1.0.0", "1.0.5", "1.0.8", "1.0.9"]);
    }

    fn blob(rows: &[(&str, &str, &str)]) -> Vec<u8> {
        fn vint(mut n: u64, b: &mut Vec<u8>) {
            loop {
                let x = (n & 0x7f) as u8;
                n >>= 7;
                b.push(x | if n > 0 { 0x80 } else { 0 });
                if n == 0 {
                    break;
                }
            }
        }
        let mut rows: Vec<(u64, &str, &str)> = rows.iter().map(|&(t, p, v)| (hash_key(t), p, v)).collect();
        rows.sort();
        let mut pk: Vec<&str> = rows.iter().map(|r| r.1).collect();
        pk.sort();
        pk.dedup();
        let mut vs: Vec<&str> = rows.iter().map(|r| r.2).collect();
        vs.sort();
        vs.dedup();
        let mut b = b"JSVH\x01".to_vec();
        for table in [&pk, &vs] {
            vint(table.len() as u64, &mut b);
            for s in table.iter() {
                vint(s.len() as u64, &mut b);
                b.extend_from_slice(s.as_bytes());
            }
        }
        vint(rows.len() as u64, &mut b);
        for r in &rows {
            b.extend_from_slice(&r.0.to_le_bytes());
        }
        for r in &rows {
            vint(pk.iter().position(|x| *x == r.1).unwrap() as u64, &mut b);
            vint(vs.iter().position(|x| *x == r.2).unwrap() as u64, &mut b);
        }
        b
    }

    #[test]
    fn build_hashes_decode_and_look_up_every_release_of_a_shared_build() {
        let b = blob(&[("build one", "alpha-lib", "1.0.0"), ("build one", "alpha-lib", "1.0.1"), ("build two", "beta-lib", "2.0.0")]);
        let h = BuildHashes::decode(&b).unwrap();
        let mut out = Vec::new();
        h.lookup(hash_key("build one"), &mut out);
        assert_eq!(out, [("alpha-lib".to_string(), "1.0.0".to_string()), ("alpha-lib".to_string(), "1.0.1".to_string())]);
        out.clear();
        h.lookup(hash_key("no such build"), &mut out);
        assert!(out.is_empty());
        assert!(BuildHashes::decode(&b[..b.len() - 1]).is_none(), "a truncated blob is rejected");
    }

    #[test]
    fn normalised_build_text_matches_the_builder_rule() {
        // same rule as tools/libfp/build_hashes.py `normalise`
        let served = "/**\n * Minified by jsDelivr using Terser v5.0.0.\n * Original file: /npm/x@1.0.0/x.js\n */\nvar a=1;\r\n//# sourceMappingURL=x.min.js.map\n";
        assert_eq!(normalise_build(served), "var a=1;");
        assert_eq!(normalise_build("\u{feff}  var a=1;\n/*# sourceMappingURL=a.map */\n\n"), "var a=1;");
        // a map comment inside code or not alone on its line is kept
        assert_eq!(normalise_build("var s=\"//# sourceMappingURL=a\";"), "var s=\"//# sourceMappingURL=a\";");
        // a leading comment that is not jsDelivr's stays
        assert_eq!(normalise_build("/** lib v1 */\nvar a;"), "/** lib v1 */\nvar a;");
    }
}
