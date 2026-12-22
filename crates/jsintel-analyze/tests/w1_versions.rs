//! Launch-fix step 1 (W1): versions that are not a library's release. An application's release
//! identifier (`SENTRY_RELEASE`, `release`, `buildId`, `appVersion`), a pre-release tag no library
//! release uses, or a commit hash in the pre-release part is never taken as a library version from
//! proximity or a learned name (regression S8-1). Synthetic inputs built from the embedded
//! fingerprint data, so the test follows the data instead of naming one package.

use jsintel_analyze::{Options, analyze};

/// A popular library with many string anchors whose version comes from the nearest literal:
/// (name, its anchors as a JS array statement).
fn strong_library() -> (String, String) {
    let data: serde_json::Value = serde_json::from_str(include_str!("../data/libfp.json")).unwrap();
    let libs = data["libraries"].as_object().unwrap();
    let mut names: Vec<&String> = libs.keys().collect();
    names.sort();
    for n in names {
        let f = &libs[n];
        let anchors = f["anchors"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let keys = f["version_keys"].as_array().map_or(0, Vec::len);
        let phrases = f["version_phrases"].as_array().map_or(0, Vec::len);
        if f["source"] == "popular" && f["version_nearest"] == true && anchors.len() >= 8 && keys == 0 && phrases == 0 {
            let quoted: Vec<String> = anchors.iter().map(|a| serde_json::to_string(a).unwrap()).collect();
            return (n.clone(), format!("var a=[{}];\n", quoted.join(",")));
        }
    }
    panic!("no suitable library in libfp.json");
}

fn version_of(src: &str, name: &str) -> jsintel_core::Library {
    let r = analyze("t.js", src, &Options::default());
    r.libraries.into_iter().find(|l| l.name == name).unwrap_or_else(|| panic!("{name} not found in {src}"))
}

#[test]
fn a_plain_nearby_version_is_still_read() {
    let (name, anchors) = strong_library();
    let l = version_of(&format!("{anchors}var v=\"2.4.1\";\n"), &name);
    assert_eq!(l.version, "2.4.1", "{l:?}");
    let l = version_of(&format!("{anchors}var v=\"2.4.1-beta.3\";\n"), &name);
    assert_eq!(l.version, "2.4.1-beta.3", "a usual pre-release stays: {l:?}");
}

#[test]
fn an_application_release_identifier_is_not_a_library_version() {
    let (name, anchors) = strong_library();
    for stmt in [
        "window.SENTRY_RELEASE={id:\"2.4.1\"};",
        "var cfg={release:\"2.4.1\"};",
        "var cfg={buildId:'2.4.1'};",
        "self.appVersion=\"v2.4.1\";",
    ] {
        let l = version_of(&format!("{anchors}{stmt}\n"), &name);
        assert_eq!(l.version, "unknown", "{stmt}: {l:?}");
        assert!(l.evidence.contains("release identifier"), "{stmt}: {}", l.evidence);
    }
}

#[test]
fn an_odd_or_hash_pre_release_is_set_aside() {
    let (name, anchors) = strong_library();
    for v in ["2.4.1-uos51.26", "2.4.1-9f3c2ab", "2.4.1-build.0a1b2c3d4e"] {
        let l = version_of(&format!("{anchors}var v=\"{v}\";\n"), &name);
        assert_eq!(l.version, "unknown", "{v}: {l:?}");
        assert!(l.evidence.contains("set aside"), "{v}: {}", l.evidence);
    }
}

#[test]
fn a_banner_may_still_state_an_unusual_pre_release() {
    let l = version_of("/*! jQuery v3.4.1-custom.2 | (c) OpenJS Foundation */\nvar x=1;\n", "jquery");
    assert_eq!(l.version, "3.4.1-custom.2", "{l:?}");
}

/// A library that has learned version patterns and enough string anchors for a firm identity:
/// (name, anchors statement, one learned context that fits in a block comment).
fn learned_library() -> (String, String, String) {
    let fp: serde_json::Value = serde_json::from_str(include_str!("../data/libfp.json")).unwrap();
    let lv: serde_json::Value = serde_json::from_str(include_str!("../data/libver.json")).unwrap();
    let mut names: Vec<&String> = lv["libraries"].as_object().unwrap().keys().collect();
    names.sort();
    for n in names {
        let Some(f) = fp["libraries"].get(n.as_str()) else { continue };
        let anchors = f["anchors"].as_array().map(Vec::as_slice).unwrap_or(&[]);
        let ctx = lv["libraries"][n.as_str()].as_array().unwrap().iter().filter_map(|c| c.as_str()).find(|c| !c.contains("*/") && !c.contains('\n'));
        if let (true, Some(ctx)) = (anchors.len() >= 8, ctx) {
            let quoted: Vec<String> = anchors.iter().map(|a| serde_json::to_string(a).unwrap()).collect();
            return (n.clone(), format!("var a=[{}];\n", quoted.join(",")), ctx.to_string());
        }
    }
    panic!("no suitable library in libver.json");
}

#[test]
fn a_learned_version_pattern_states_the_version() {
    let (name, anchors, ctx) = learned_library();
    let l = version_of(&format!("/* {ctx}9.8.7 */\n{anchors}"), &name);
    assert_eq!(l.version, "9.8.7", "{ctx:?}: {l:?}");
    assert!(l.version_evidence.iter().any(|v| v.detector == "learned_pattern"), "{:?}", l.version_evidence);
    // the same context followed by something that is not a whole version reads nothing
    let l = version_of(&format!("/* {ctx}9.8.7a */\n{anchors}"), &name);
    assert!(!l.version_evidence.iter().any(|v| v.detector == "learned_pattern"), "{:?}", l.version_evidence);
}

#[test]
fn a_file_name_naming_the_library_and_version_states_it() {
    let (name, anchors) = strong_library();
    let base = name.rsplit('/').next().unwrap();
    for (path, want) in [
        (format!("static/vendor/{base}-2.4.1.min.js"), Some("2.4.1")),
        (format!("cdn.jsdelivr.net/npm/{name}@2.4.1/dist/x.js"), Some("2.4.1")),
        (format!("vendor/{base}-2.4.1-min.js"), Some("2.4.1")),
        (format!("assets/{base}.js"), None),
        ("assets/app-2.4.1.js".to_string(), None),
    ] {
        let r = analyze(&path, &anchors, &Options::default());
        let l = r.libraries.iter().find(|l| l.name == name).unwrap_or_else(|| panic!("{name} not found"));
        let from_path = l.version_evidence.iter().find(|v| v.details.contains("file name")).map(|v| v.candidates[0].as_str());
        assert_eq!(from_path, want, "{path}: {l:?}");
    }
}
