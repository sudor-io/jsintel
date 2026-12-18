//! Library version evidence fusion (JSINTEL-LIB-001): regression and adversarial cases on
//! synthetic inputs and a small synthetic release database.

use std::sync::Arc;

use jsintel_analyze::fusion::{Policy, Weights};
use jsintel_analyze::libdb::LibDb;
use jsintel_analyze::{Options, analyze};
use jsintel_core::{Library, Report};

fn run_with(src: &str, opts: &Options) -> Report {
    analyze("t.js", src, opts)
}

fn run(src: &str) -> Report {
    run_with(src, &Options::default())
}

fn lib<'r>(r: &'r Report, name: &str) -> &'r Library {
    r.libraries
        .iter()
        .find(|l| l.name == name)
        .unwrap_or_else(|| panic!("no {name}: {:?}", r.libraries))
}

fn cands(l: &Library) -> Vec<&str> {
    l.version_candidates
        .iter()
        .map(|c| c.version.as_str())
        .collect()
}

/// A release database for jquery whose distinctive strings exist only in 3.6.1, and one for
/// `gadget` (not fingerprinted) with a tie between 2.0.0 and 2.0.1.
fn db() -> Arc<LibDb> {
    let jq: Vec<String> = (0..6)
        .map(|i| format!("\"jq-only-in-3.6.1 marker {i}\": \"0\""))
        .collect();
    let gadget: Vec<String> = (0..10)
        .map(|i| format!("\"gadget runtime message {i}\": \"0-1\""))
        .collect();
    let json = format!(
        r#"{{"built": "test", "libraries": {{
            "jquery": {{"releases": ["3.6.1", "3.7.1"], "sizes": [6, 1], "literals": {{{}, "jq common string": "0-1"}}}},
            "gadget": {{"releases": ["2.0.0", "2.0.1"], "sizes": [10, 10], "literals": {{{}}}}}}}}}"#,
        jq.join(", "),
        gadget.join(", ")
    );
    Arc::new(LibDb::from_json(&json).unwrap())
}

fn with_db() -> Options {
    Options {
        lib_db: Some(db()),
        ..Default::default()
    }
}

const JQ_MARKERS: &str = r#"var m=["jq-only-in-3.6.1 marker 0","jq-only-in-3.6.1 marker 1","jq-only-in-3.6.1 marker 2","jq-only-in-3.6.1 marker 3","jq-only-in-3.6.1 marker 4","jq-only-in-3.6.1 marker 5"];"#;

#[test]
fn correct_explicit_version_beats_a_wrong_database_candidate() {
    let src = format!(
        r#"/*! jQuery v3.7.1 | (c) OpenJS Foundation */ var f="3.7.1",S=function(){{}};S.fn=S.prototype={{jquery:f,constructor:S}};{JQ_MARKERS}"#
    );
    let r = run_with(&src, &with_db());
    let l = lib(&r, "jquery");
    assert_eq!(
        (l.version.as_str(), l.version_status.as_deref()),
        ("3.7.1", Some("exact"))
    );
    assert_eq!(
        cands(l),
        ["3.7.1", "3.6.1"],
        "the database's disagreeing fit is reported, not applied"
    );
    assert!(
        l.evidence.contains("release database: 3.6.1"),
        "{}",
        l.evidence
    );
    assert!(
        l.version_evidence
            .iter()
            .any(|e| e.detector == "release_db" && e.candidates == ["3.6.1"])
    );
    // and without the database the same file gives the same version
    assert_eq!(lib(&run(&src), "jquery").version, "3.7.1");
}

#[test]
fn database_tie_is_a_candidate_set_and_weak_identity_is_not_enough() {
    let tie: String = (0..10)
        .map(|i| format!("\"gadget runtime message {i}\","))
        .collect();
    let r = run_with(&format!("var a=[{tie}];"), &with_db());
    let l = lib(&r, "gadget");
    assert_eq!(
        (l.version.as_str(), l.version_status.as_deref()),
        ("unknown", Some("ambiguous"))
    );
    assert_eq!(cands(l), ["2.0.0", "2.0.1"]);
    assert!(l.advisories.is_empty());
    // database disabled: no observation, no abstention claimed for it
    let r = run(&format!("var a=[{tie}];"));
    assert!(r.libraries.iter().all(|l| l.name != "gadget"));
    // six database strings and no fingerprint or banner: below the identity threshold
    let r = run_with(JQ_MARKERS, &with_db());
    assert!(
        r.libraries.iter().all(|l| l.name != "jquery"),
        "weak database identity alone is not enough"
    );
}

#[test]
fn two_versions_of_one_package_are_a_conflict_with_possible_advisories() {
    let src = r#"/*! jQuery v3.7.1 | (c) OpenJS Foundation */
        var S=function(){};S.fn=S.prototype={jquery:"1.12.4",constructor:S};"#;
    for policy in [Policy::Conservative, Policy::Majority] {
        let r = run_with(
            src,
            &Options {
                lib_policy: policy,
                ..Default::default()
            },
        );
        let l = lib(&r, "jquery");
        assert_eq!(
            (l.version.as_str(), l.version_status.as_deref()),
            ("unknown", Some("conflict"))
        );
        assert_eq!(cands(l).len(), 2);
        assert!(
            l.advisories.is_empty(),
            "no confirmed advisory for an undecided version"
        );
        assert!(
            l.possible_advisories
                .iter()
                .any(|a| a.starts_with("if 1.12.4: CVE-2015-9251")),
            "{:?}",
            l.possible_advisories
        );
        assert!(
            !l.possible_advisories
                .iter()
                .any(|a| a.starts_with("if 3.7.1"))
        );
    }
}

#[test]
fn stale_banner_against_code_constant_is_reported_not_trusted() {
    let src = r#"/*! jQuery v3.4.1 */ var S=function(){};S.fn=S.prototype={jquery:"3.7.1",constructor:S};"#;
    let l = lib(&run(src), "jquery").clone();
    assert_eq!(l.version_status.as_deref(), Some("conflict"));
    assert!(
        l.evidence.contains("conflicting evidence"),
        "{}",
        l.evidence
    );
}

#[test]
fn the_same_literal_is_one_evidence_group() {
    // the AST constant resolves `f`; its provenance is the literal "1.12.4" itself
    let src = r#"var f="1.12.4",S=function(){};S.fn=S.prototype={jquery:f,constructor:S};"#;
    let l = lib(&run(src), "jquery").clone();
    let at = src.find("1.12.4").unwrap();
    assert_eq!(l.version_evidence[0].provenance, format!("@{at}"));
    assert_eq!(
        l.version_evidence[0].span,
        Some((at as u32, (at + 6) as u32))
    );
    assert_eq!(
        (l.version.as_str(), l.evidence.as_str()),
        ("1.12.4", "jQuery.fn.jquery"),
        "0.1 evidence text kept"
    );
}

#[test]
fn unrelated_library_constants_are_not_attributed() {
    let src = r#"/*! jQuery v3.7.1 */ var VERSION = "4.17.21"; var other = {version: "9.9.9"};"#;
    let r = run(src);
    assert_eq!(r.libraries.len(), 1, "{:?}", r.libraries);
    assert_eq!(lib(&r, "jquery").version, "3.7.1");
}

#[test]
fn prerelease_versions_are_kept_whole() {
    let l = lib(
        &run("/*! jQuery v4.0.0-beta.2 | (c) OpenJS Foundation */ x();"),
        "jquery",
    )
    .clone();
    assert_eq!(
        (l.version.as_str(), l.version_status.as_deref()),
        ("4.0.0-beta.2", Some("exact"))
    );
}

#[test]
fn advisories_only_for_exact_versions() {
    // A banner alone is a weak identity (v0.2 S4, E30): its advisory is possible, not confirmed.
    let affected = lib(&run("/*! jQuery v3.4.1 */"), "jquery").clone();
    assert_eq!(affected.identity_confidence.as_deref(), Some("low"));
    assert!(affected.advisories.is_empty());
    assert_eq!(affected.possible_advisories.len(), 1, "{:?}", affected.possible_advisories);
    assert!(affected.possible_advisories[0].starts_with("if this is jquery 3.4.1 (weak identity): "));
    let fixed = lib(&run("/*! jQuery v3.7.1 */"), "jquery").clone();
    assert!(fixed.advisories.is_empty() && fixed.possible_advisories.is_empty());
}

#[test]
fn experimental_policies_are_labelled_and_need_explicit_weights() {
    let w = Weights::from_json(include_str!("fixtures/lib-weights-illustrative.json")).unwrap();
    let opts = Options {
        lib_policy: Policy::Weighted(Arc::new(w)),
        ..Default::default()
    };
    let src = r#"/*! jQuery v3.7.1 */ var S=function(){};S.fn=S.prototype={jquery:"3.7.1",constructor:S};"#;
    let l = lib(&run_with(src, &opts), "jquery").clone();
    assert_eq!(l.version, "3.7.1");
    assert!(
        l.version_policy
            .as_deref()
            .unwrap()
            .contains("NOT calibrated"),
        "{:?}",
        l.version_policy
    );
    assert_eq!(
        lib(&run(src), "jquery").version_policy.as_deref(),
        Some("conservative")
    );
}

#[test]
fn abstentions_are_listed() {
    let l = lib(&run("/*! jQuery v3.7.1 */"), "jquery").clone();
    assert_eq!(l.version_abstained, ["ast_constant"]);
    let l = lib(&run_with("/*! jQuery v3.7.1 */", &with_db()), "jquery").clone();
    assert_eq!(l.version_abstained, ["ast_constant", "release_db"]);
}

#[test]
fn deterministic_and_round_trips_through_json() {
    let src = format!(
        r#"/*! jQuery v3.7.1 */ var S=function(){{}};S.fn=S.prototype={{jquery:"1.12.4"}};{JQ_MARKERS}"#
    );
    let a = run_with(&src, &with_db());
    let b = run_with(&src, &with_db());
    assert_eq!(a, b);
    let back: Report = serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
    assert_eq!(back, a);
}

#[test]
fn reports_saved_by_0_1_still_load() {
    let old =
        r#"{"name":"jquery","version":"3.4.1","evidence":"banner comment","advisories":["CVE-1"]}"#;
    let l: Library = serde_json::from_str(old).unwrap();
    assert!(l.version_is_exact());
    let l: Library = serde_json::from_str(&old.replace("3.4.1", "unknown")).unwrap();
    assert!(!l.version_is_exact());
}

/// Two copies of one library concatenated in one bundle, each with its own banner: two
/// instances, each with its own version (not one conflict).
#[test]
fn two_copies_with_their_own_banners_are_two_instances() {
    let copy = |v: &str| format!("/*! jQuery v{v} | (c) OpenJS Foundation */\nvar S=function(){{}};S.fn=S.prototype={{jquery:\"{v}\",constructor:S}};\n");
    let src = format!("{}{}", copy("1.12.4"), copy("3.7.1"));
    let r = run_with(&src, &Options::default());
    let mut got: Vec<(String, Option<String>)> =
        r.libraries.iter().filter(|l| l.name == "jquery").map(|l| (l.version.clone(), l.version_status.clone())).collect();
    got.sort();
    assert_eq!(got, [("1.12.4".to_string(), Some("exact".to_string())), ("3.7.1".to_string(), Some("exact".to_string()))]);
}

/// lodash's real banner states no version (`var VERSION` does): the banner still identifies it.
#[test]
fn a_versionless_licence_banner_identifies_the_library() {
    let src = "/**\n * @license\n * Lodash <https://lodash.com/>\n * Released under MIT license <https://lodash.com/license>\n */\n(function(){ var x = 1; })();";
    let r = run_with(src, &Options::default());
    let l = lib(&r, "lodash");
    assert_eq!((l.version.as_str(), l.version_status.as_deref()), ("unknown", Some("unknown")));
    // a comment that merely mentions a library is not a banner
    let r = run_with("// lodash is used for debounce below\nvar y = 2;", &Options::default());
    assert!(r.libraries.is_empty(), "{:?}", r.libraries);
}

#[test]
fn another_package_named_after_a_library_is_not_that_library() {
    for header in ["/*!\n  * vue-router v4.4.2\n  * @license MIT\n  */", "/*\n * jQuery Easing v1.4.1 - http://gsgd.co.uk/sandbox/jquery/easing/\n * Open source under the BSD License.\n */"] {
        let r = run_with(&format!("{header}\nvar z = 3;"), &Options::default());
        assert!(r.libraries.iter().all(|l| l.name != "vue" && l.name != "jquery"), "{header}: {:?}", r.libraries);
    }
}

/// Libraries outside the fingerprint table are still identified by a standard banner.
#[test]
fn any_librarys_banner_names_it_and_its_version() {
    let cases = [
        ("/*! Swiper 11.1.9 | https://swiperjs.com | MIT License */\nvar a=1;", "swiper", "11.1.9"),
        ("/*! numeral.js v2.0.6 | (c) 2012 Adam Draper | MIT */\nvar a=1;", "numeral", "2.0.6"),
        ("/**\n * @license sweetalert2 v11.4.8\n * Released under the MIT License.\n */\nvar a=1;", "sweetalert2", "11.4.8"),
        ("/*!\n * Pikaday v1.8.2 - lightweight date picker\n * Copyright 2014 David Bushell\n */\nvar a=1;", "pikaday", "1.8.2"),
    ];
    for (src, name, version) in cases {
        let r = run_with(src, &Options::default());
        let l = lib(&r, name);
        assert_eq!((l.version.as_str(), l.version_status.as_deref()), (version, Some("exact")), "{src}");
    }
    // a banner's spelling of a known package is that package (and verified): `Lo-Dash`,
    // `UAParser.js`
    for (src, name) in [
        ("/*! Lo-Dash v2.4.1 | lodash.com/license */\nvar a=1;", "lodash"),
        ("/*! UAParser.js v1.0.37 | MIT */\nvar a=1;", "ua-parser-js"),
    ] {
        let r = run_with(src, &Options::default());
        let l = lib(&r, name);
        assert_eq!(l.name_source, None, "{src}: {:?}", r.libraries);
    }
    // sentences and non-banner comments are not libraries
    for src in ["/*! To use 10px in 4.0.0 set the base font size */\nvar a=1;", "// see v2.0.0 for details\nvar b=2;", "/* Version 1.2.3 */ var c=3;"] {
        let r = run_with(src, &Options::default());
        assert!(r.libraries.is_empty(), "{src}: {:?}", r.libraries);
    }
}

/// A version set on an object named after the library attributes itself (`Sortable.version`,
/// `Sortable['version']`), also under a licence banner without a version.
#[test]
fn self_named_version_assignments() {
    for set in ["Sortable.version = '0.7.1';", "Sortable['version'] = '0.7.1';"] {
        let src = format!("/**!\n * Sortable\n * @license MIT\n */\n(function () {{ function Sortable() {{}} {set} }})();");
        let r = run_with(&src, &Options::default());
        let l = lib(&r, "sortablejs");
        assert_eq!((l.version.as_str(), l.version_status.as_deref()), ("0.7.1", Some("exact")), "{src}: {:?}", r.libraries);
    }
    // two different self-named versions: no single answer
    let src = "/**!\n * Sortable\n * @license MIT\n */\nSortable.version = '0.7.1'; Sortable.version = '1.2.0';";
    let r = run_with(src, &Options::default());
    assert_ne!(lib(&r, "sortablejs").version_status.as_deref(), Some("exact"));
}
