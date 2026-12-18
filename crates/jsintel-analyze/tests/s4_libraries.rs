//! v0.2 S4: weak package identities keep their name but take no version from nearby code
//! (spec: reject weak identity before voting), a licence banner without code is `banner-only`,
//! and weak identities get possible advisories only. Synthetic inputs built from the embedded
//! fingerprint data, so the test follows the data instead of naming one package.

use jsintel_analyze::{Options, analyze};

/// The first popular library (by name) whose fingerprint is matched by a few string anchors and
/// whose version is taken from the nearest literal, with a snippet made of its anchors.
fn weak_snippet(version_literal: &str) -> (String, String) {
    let data: serde_json::Value = serde_json::from_str(include_str!("../data/libfp.json")).unwrap();
    let libs = data["libraries"].as_object().unwrap();
    let mut names: Vec<&String> = libs.keys().collect();
    names.sort();
    for n in names {
        let f = &libs[n];
        let min = f["min_hits"].as_u64().unwrap_or(0) as usize;
        let anchors = f["anchors"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        if f["source"] == "popular" && f["version_nearest"] == true && (1..=6).contains(&min) && anchors.len() > min {
            let quoted: Vec<String> = anchors[..=min].iter().map(|a| serde_json::to_string(a).unwrap()).collect();
            return (n.clone(), format!("var a=[{}];var v=\"{version_literal}\";\n", quoted.join(",")));
        }
    }
    panic!("no suitable library in libfp.json");
}

#[test]
fn a_weak_identity_takes_no_version_from_nearby_code() {
    let (name, src) = weak_snippet("7.7.7");
    let r = analyze("t.js", &src, &Options::default());
    let l = r.libraries.iter().find(|l| l.name == name).unwrap_or_else(|| panic!("{name} not found: {:?}", r.libraries));
    assert_eq!(l.identity_confidence.as_deref(), Some("low"));
    assert_eq!(l.version, "unknown", "{l:?}");
    assert!(l.evidence.contains("identity evidence is weak"), "{}", l.evidence);
    // the observation stays visible as evidence
    assert!(l.version_evidence.iter().any(|v| v.candidates == ["7.7.7"]), "{:?}", l.version_evidence);
    assert!(l.advisories.is_empty());
}

#[test]
fn a_licence_banner_without_code_is_banner_only() {
    let r = analyze("t.js", "/**!\n * Sortable\n * @license MIT\n */\nvar unrelated = 1;\n", &Options::default());
    let l = r.libraries.iter().find(|l| l.name == "sortablejs").unwrap_or_else(|| panic!("{:?}", r.libraries));
    assert!(l.identity_basis.iter().any(|b| b == "banner-only"), "{:?}", l.identity_basis);
    assert_eq!(l.identity_confidence.as_deref(), Some("low"));
    assert!(l.advisories.is_empty());
}

#[test]
fn library_output_is_identical_across_runs() {
    let (_, src) = weak_snippet("7.7.7");
    let src = format!("/*! jQuery v3.4.1 */\n{src}/**!\n * Sortable\n * @license MIT\n */\n");
    let a = serde_json::to_string(&analyze("t.js", &src, &Options::default()).libraries).unwrap();
    for _ in 0..3 {
        assert_eq!(a, serde_json::to_string(&analyze("t.js", &src, &Options::default()).libraries).unwrap());
    }
}
