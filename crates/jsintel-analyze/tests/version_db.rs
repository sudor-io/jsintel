//! Version database (`--lib-db` with a JSVDB container): attribution from function and string
//! features, ties kept, explicit evidence first. Containers are built here from the test
//! source's own features (`jsintel_analyze::fnfp`), in the format `tools/libfp/versions_db.py`
//! writes.

use std::sync::Arc;

use jsintel_analyze::vdb::VersionDb;
use jsintel_analyze::{Options, analyze, fnfp};
use jsintel_core::Library;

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

/// One package's shard: releases (ascending) and, per release, the feature hashes it has.
fn shard(releases: &[(&str, Vec<u64>)]) -> Vec<u8> {
    shard_with_all(releases, &[])
}

/// The same, with the list of every published release (indexed or not) appended.
fn shard_with_all(releases: &[(&str, Vec<u64>)], all: &[&str]) -> Vec<u8> {
    let mut table: std::collections::BTreeMap<u64, Vec<u32>> = Default::default();
    for (i, (_, fs)) in releases.iter().enumerate() {
        for &h in fs {
            table.entry(h & jsintel_analyze::vdb::MASK48).or_default().push(i as u32);
        }
    }
    let n = releases.len();
    table.retain(|_, ix| ix.len() < n);
    let mut counts = vec![0u64; n];
    for ix in table.values() {
        for &i in ix {
            counts[i as usize] += 1;
        }
    }
    let mut b = b"JSVD".to_vec();
    b.push(1);
    put(&mut b, n as u64);
    for (i, (v, _)) in releases.iter().enumerate() {
        put(&mut b, v.len() as u64);
        b.extend_from_slice(v.as_bytes());
        put(&mut b, counts[i]);
    }
    put(&mut b, table.len() as u64);
    let mut prev = 0;
    for (h, ix) in table {
        put(&mut b, h - prev);
        prev = h;
        let mut runs: Vec<(u32, u32)> = Vec::new();
        for i in ix {
            match runs.last_mut() {
                Some((s, c)) if *s + *c == i => *c += 1,
                _ => runs.push((i, 1)),
            }
        }
        put(&mut b, runs.len() as u64);
        let mut end = 0;
        for (s, c) in runs {
            put(&mut b, (s - end) as u64);
            put(&mut b, (c - 1) as u64);
            end = s + c;
        }
    }
    if !all.is_empty() {
        put(&mut b, all.len() as u64);
        for v in all {
            put(&mut b, v.len() as u64);
            b.extend_from_slice(v.as_bytes());
        }
    }
    b
}

/// A container with one package, written to a temporary file.
fn container(name: &str, shard: Vec<u8>, tag: &str) -> Arc<VersionDb> {
    let mut idx = Vec::new();
    put(&mut idx, 1);
    put(&mut idx, name.len() as u64);
    idx.extend_from_slice(name.as_bytes());
    put(&mut idx, 0);
    put(&mut idx, shard.len() as u64);
    put(&mut idx, 2);
    idx.extend_from_slice(b"{}");
    let mut f = b"JSVDB".to_vec();
    f.push(1);
    f.extend_from_slice(&(idx.len() as u32).to_le_bytes());
    f.extend_from_slice(&idx);
    f.extend_from_slice(&shard);
    let p = std::env::temp_dir().join(format!("jsintel-vdb-{tag}-{}.vdb", std::process::id()));
    std::fs::write(&p, f).unwrap();
    Arc::new(VersionDb::open(&p).unwrap())
}

/// Source with a version-less lodash licence banner and many distinct functions.
fn source(banner_version: Option<&str>) -> String {
    let mut s = match banner_version {
        Some(v) => format!("/**\n * @license\n * Lodash v{v} <https://lodash.com/>\n */\n"),
        None => "/** @license Lodash <https://lodash.com/> */\n".to_string(),
    };
    for i in 0..40 {
        s.push_str(&format!(
            "function f{i}(o){{o.a{i}.b();o.c{i}=o.d;o.e{i}.f();o.g{i}=o.h;o.k{i}.m();return o.n{i};}}\nvar s{i} = \"message number {i} here\";\n"
        ));
    }
    s
}

fn lodash(src: &str, db: Arc<VersionDb>) -> Library {
    let r = analyze("vendor.js", src, &Options { version_db: Some(db), ..Options::default() });
    r.libraries.into_iter().find(|l| l.name == "lodash").expect("lodash")
}

fn features(src: &str) -> Vec<u64> {
    let f = fnfp::of_source(src);
    f.functions.iter().chain(&f.strings).map(|x| x.0).collect()
}

#[test]
fn the_release_that_fits_is_reported() {
    let src = source(None);
    let all = features(&src);
    let (half, rest) = all.split_at(all.len() / 2);
    let db = container(
        "lodash",
        shard(&[("4.0.0", half.to_vec()), ("4.1.0", all.clone()), ("4.2.0", rest.to_vec())]),
        "fit",
    );
    let l = lodash(&src, db);
    assert_eq!((l.version.as_str(), l.version_status.as_deref()), ("4.1.0", Some("exact")), "{}", l.evidence);
    assert!(l.evidence.contains("version database: 4.1.0"), "{}", l.evidence);
}

#[test]
fn releases_with_the_same_features_stay_ambiguous() {
    let src = source(None);
    let all = features(&src);
    let db = container("lodash", shard(&[("4.0.0", all[..10].to_vec()), ("4.1.0", all.clone()), ("4.1.1", all.clone())]), "tie");
    let l = lodash(&src, db);
    assert_eq!((l.version.as_str(), l.version_status.as_deref()), ("unknown", Some("ambiguous")), "{}", l.evidence);
    let cands: Vec<&str> = l.version_candidates.iter().map(|c| c.version.as_str()).collect();
    assert_eq!(cands, ["4.1.0", "4.1.1"]);
}

#[test]
fn a_version_the_file_states_comes_first() {
    let src = source(Some("4.17.21"));
    let all = features(&src);
    let (half, _) = all.split_at(all.len() / 2);
    let db = container("lodash", shard(&[("4.0.0", half.to_vec()), ("4.1.0", all.clone())]), "explicit");
    let l = lodash(&src, db);
    assert_eq!(l.version, "4.17.21");
    // the database's view is kept as evidence
    assert!(l.version_evidence.iter().any(|e| e.provenance == "version_db"), "{:?}", l.version_evidence);
}

#[test]
fn too_little_evidence_gives_no_answer() {
    let src = "/** @license Lodash <https://lodash.com/> */\nfunction f(o){o.a.b();o.c=o.d;o.e.f();o.g=o.h;o.k.m();return o.n;}\n";
    let all = features(src);
    let db = container("lodash", shard(&[("4.0.0", vec![]), ("4.1.0", all.clone())]), "few");
    let l = lodash(src, db);
    assert_eq!(l.version, "unknown");
    assert!(!l.version_evidence.iter().any(|e| e.provenance == "version_db"));
}

#[test]
fn a_stated_version_the_code_contradicts_is_a_conflict() {
    // the banner says 4.1.0, but release 4.1.0 lacks half of the code's features and 4.2.0 has all
    let src = source(Some("4.1.0"));
    let all = features(&src);
    let (half, _) = all.split_at(all.len() / 2);
    let db = container("lodash", shard(&[("4.1.0", half.to_vec()), ("4.2.0", all.clone()), ("4.3.0", all[..20].to_vec())]), "contra");
    let l = lodash(&src, db);
    assert_eq!((l.version.as_str(), l.version_status.as_deref()), ("unknown", Some("conflict")), "{}", l.evidence);
    let cands: Vec<&str> = l.version_candidates.iter().map(|c| c.version.as_str()).collect();
    assert_eq!(cands, ["4.1.0", "4.2.0"]);
    assert!(l.evidence.contains("its code fits 4.2.0 better"), "{}", l.evidence);
}

#[test]
fn a_thinly_recorded_release_cannot_contradict() {
    // release 4.1.0 was recorded from an entry module only (few features): its absence of the
    // code's features says nothing, so the stated 4.1.0 stands
    let src = source(Some("4.1.0"));
    let all = features(&src);
    let db = container("lodash", shard(&[("4.1.0", all[..3].to_vec()), ("4.2.0", all.clone()), ("4.3.0", all[..20].to_vec())]), "thin");
    let l = lodash(&src, db);
    assert_eq!((l.version.as_str(), l.version_status.as_deref()), ("4.1.0", Some("exact")), "{}", l.evidence);
}

#[test]
fn a_stated_release_the_database_did_not_index_is_judged_by_its_neighbours() {
    // the banner says 3.9.0 (published, not indexed): its neighbour 4.0.0 lacks half of the
    // code's features, 4.1.0 has them all
    let src = source(Some("3.9.0"));
    let all = features(&src);
    let (half, _) = all.split_at(all.len() / 2);
    let db = container(
        "lodash",
        shard_with_all(&[("4.0.0", half.to_vec()), ("4.1.0", all.clone()), ("4.2.0", all[..20].to_vec())], &["3.9.0", "4.0.0", "4.0.5", "4.1.0", "4.2.0"]),
        "neighbours",
    );
    let l = lodash(&src, db.clone());
    assert_eq!(l.version_status.as_deref(), Some("conflict"), "{}", l.evidence);
    assert!(l.evidence.contains("not indexed"), "{}", l.evidence);
    // 4.0.5 sits between 4.0.0 and 4.1.0, which fits: no contradiction
    let l = lodash(&source(Some("4.0.5")), db);
    assert_eq!((l.version.as_str(), l.version_status.as_deref()), ("4.0.5", Some("exact")), "{}", l.evidence);
}

#[test]
fn a_version_constant_npm_never_published_is_set_aside() {
    // `lodash.VERSION = "4.99.0"` under a version-less banner: not a lodash release, so the
    // database's fit decides
    let mut src = source(None);
    src.push_str("lodash.VERSION = \"4.99.0\";\n");
    let all = features(&src);
    let (half, rest) = all.split_at(all.len() / 2);
    let db = container(
        "lodash",
        shard_with_all(&[("4.0.0", half.to_vec()), ("4.1.0", all.clone()), ("4.2.0", rest.to_vec())], &["4.0.0", "4.1.0", "4.2.0"]),
        "unpublished",
    );
    let l = lodash(&src, db);
    assert_eq!((l.version.as_str(), l.version_status.as_deref()), ("4.1.0", Some("exact")), "{}", l.evidence);
    assert!(l.evidence.contains("4.99.0") && l.evidence.contains("set aside"), "{}", l.evidence);
}

/// A banner naming a package whose code the file does not have (its anchors absent, none of its
/// release-specific features), directly before another library's code, is a foreign banner.
#[test]
fn a_foreign_banner_is_not_its_package() {
    let table: serde_json::Value = serde_json::from_str(include_str!("../data/libfp.json")).unwrap();
    let jq: Vec<String> = table["libraries"]["jquery"]["anchors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a.as_str())
        .filter(|a| !a.contains(['"', '\\', '\n', '\r']))
        .map(str::to_string)
        .collect();
    let body: String = jq.iter().enumerate().map(|(i, a)| format!("var s{i} = \"{a}\";\n")).collect();
    let src = format!("/**\n * @license\n * Lodash v4.17.21 <https://lodash.com/>\n */\n{body}");
    // lodash's releases are well recorded (up to 60 release-specific features), none in this file
    let feats: Vec<u64> = (1..=90u64).map(|i| i * 7919).collect();
    let db = container(
        "lodash",
        shard_with_all(&[("4.0.0", feats[..30].to_vec()), ("4.17.20", feats[20..60].to_vec()), ("4.17.21", feats[30..].to_vec())], &["4.0.0", "4.17.20", "4.17.21"]),
        "foreign",
    );
    let r = analyze("vendor.js", &src, &Options { version_db: Some(db), ..Options::default() });
    let names: Vec<&str> = r.libraries.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, ["jquery"], "{:?}", r.libraries.iter().map(|l| &l.evidence).collect::<Vec<_>>());
    assert!(r.libraries[0].evidence.contains("foreign banner"), "{}", r.libraries[0].evidence);
}

#[test]
fn code_that_states_and_fits_a_release_outvotes_an_edited_banner() {
    // jQuery's own constant and its code say 3.5.1; only the banner says 1.4.2
    let mut src = "/*! jQuery JavaScript Library v1.4.2 */\n".to_string();
    src.push_str(&source(None).replace("/** @license Lodash <https://lodash.com/> */\n", ""));
    src.push_str("var jQuery=function(){};jQuery.fn=jQuery.prototype={jquery:\"3.5.1\",constructor:jQuery,length:0};\n");
    let all = features(&src);
    let find = |db| {
        let r = analyze("vendor.js", &src, &Options { version_db: Some(db), ..Options::default() });
        r.libraries.into_iter().find(|l| l.name == "jquery").expect("jquery")
    };
    let half = all[..all.len() / 2].to_vec();
    let db = container("jquery", shard(&[("1.4.2", half.clone()), ("3.5.1", all.clone()), ("3.6.0", half.clone())]), "outvote");
    let l = find(db);
    assert_eq!((l.version.as_str(), l.version_status.as_deref()), ("3.5.1", Some("exact")), "{}", l.evidence);
    assert!(l.evidence.contains("disagrees with the code"), "{}", l.evidence);
    // when the code fits neither statement, nothing is decided
    let db = container("jquery", shard(&[("1.4.2", half.clone()), ("2.0.0", all.clone()), ("3.5.1", half)]), "neither");
    assert_eq!(find(db).version_status.as_deref(), Some("conflict"));
}
