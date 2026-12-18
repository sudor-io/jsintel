use jsintel_analyze::{Options, analyze};
use jsintel_core::Report;

fn run(src: &str) -> Report {
    analyze("t.js", src, &Options::default())
}

/// (name, version, advisories that apply: confirmed, or possible for a weak identity).
fn libs(r: &Report) -> Vec<(String, String, usize)> {
    r.libraries.iter().map(|l| (l.name.clone(), l.version.clone(), l.advisories.len() + l.possible_advisories.len())).collect()
}

/// Snippets without the library's code (a banner, one code constant) are weak identities: since
/// v0.2 (S4, E30) their advisories are possible, never confirmed.
fn no_confirmed(r: &Report) {
    for l in &r.libraries {
        assert!(l.advisories.is_empty(), "{}: {:?}", l.name, l.advisories);
    }
}

#[test]
fn banners() {
    let r = run(r#"/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */
        !function(e,t){}();
        /** @license React v16.13.1
         * react-dom.production.min.js */
        /*!
          * Bootstrap v4.3.1 (https://getbootstrap.com/)
          */
        /*! DOMPurify 2.0.8 | (c) Cure53 and other contributors */"#);
    assert_eq!(libs(&r), [
        ("bootstrap".into(), "4.3.1".into(), 0),
        ("dompurify".into(), "2.0.8".into(), 1),
        ("jquery".into(), "3.4.1".into(), 1),
        ("react-dom".into(), "16.13.1".into(), 0),
    ]);
    no_confirmed(&r);
}

#[test]
fn version_constants_in_minified_code() {
    let r = run(r#"var f="1.12.4",S=function(e,t){};S.fn=S.prototype={jquery:f,constructor:S,length:0};
        var ng={full:"1.8.2",major:1,minor:8,dot:2,codeName:"meteoric-mining"};"#);
    assert_eq!(libs(&r), [("angular".into(), "1.8.2".into(), 1), ("jquery".into(), "1.12.4".into(), 3)]);
    no_confirmed(&r);
    assert_eq!(r.libraries[1].evidence, "jQuery.fn.jquery");
}

/// Only the library a banner starts with counts; a mention later in it does not.
#[test]
fn banners_name_their_own_library_only() {
    let r = run(r#"/**
 * @license
 * Lodash lodash.com/license | Underscore.js 1.8.3 underscorejs.org/LICENSE
 */
;(function(){var VERSION = '4.17.11';}());"#);
    assert!(r.libraries.iter().all(|l| l.name != "underscore"), "{:?}", r.libraries);
}

/// Line-comment banners count only inside a header block.
#[test]
fn line_comment_banners_need_a_header_block() {
    // Underscore and Backbone headers: `//` lines followed by copyright and licence lines.
    let r = run("//     Underscore.js 1.13.1\n//     https://underscorejs.org\n//     (c) 2009-2021 Jeremy Ashkenas, Julian Gonzaga, and DocumentCloud and Investigative Reporters & Editors\nvar x = 1;");
    assert_eq!(libs(&r), [("underscore".into(), "1.13.1".into(), 0)]);
    let r = run("(function(){\n//     Backbone.js 1.1.0\n\n//     (c) 2010-2011 Jeremy Ashkenas, DocumentCloud Inc.\n//     Backbone may be freely distributed under the MIT license.\nvar y = 2;})();");
    assert_eq!(libs(&r), [("backbone".into(), "1.1.0".into(), 0)]);
    // moment-timezone's code notes about moment releases are not moment banners.
    let r = run(r#"var momentProperties = moment.momentProperties;
	if (Object.prototype.toString.call(momentProperties) === '[object Array]') {
		// moment 2.8.1+
		momentProperties.push('_z');
	} else if (momentProperties) {
		// moment 2.7.0
		momentProperties._z = null;
	}"#);
    assert!(r.libraries.is_empty(), "{:?}", r.libraries);
    // A note followed by code, then an unrelated licence comment later, is still a note.
    let r = run("// moment 2.8.1+\nf();\n// licensed under MIT\n");
    assert!(r.libraries.is_empty(), "{:?}", r.libraries);
    // Block-comment banners are unchanged.
    let r = run("/* moment 2.29.4 */ var z;");
    assert_eq!(libs(&r).len(), 1);
}

#[test]
fn no_false_libraries_from_prose_or_strings() {
    let r = run(r#"var s = "jQuery v3.4.1 is old"; // we used to ship react 16 here
        var v = {jquery: "not a version"};"#);
    assert!(r.libraries.is_empty(), "{:?}", r.libraries);
}

/// A file that carries `lib`'s fingerprint: some of its anchors as string literals.
fn with_anchors(lib: &str, n: usize) -> String {
    let db: serde_json::Value = serde_json::from_str(include_str!("../data/libfp.json")).unwrap();
    let anchors = db["libraries"][lib]["anchors"].as_array().unwrap();
    anchors.iter().take(n).map(|a| format!("var _{}={};\n", rand_id(a.as_str().unwrap()), serde_json::to_string(a).unwrap())).collect()
}

fn rand_id(s: &str) -> usize {
    s.bytes().fold(7usize, |h, b| h.wrapping_mul(31).wrapping_add(b as usize)) % 1_000_000
}

fn version_of(r: &Report, lib: &str) -> String {
    r.libraries.iter().find(|l| l.name == lib).map(|l| l.version.clone()).unwrap_or_else(|| panic!("{lib} missing: {:?}", r.libraries))
}

#[test]
fn version_from_a_learned_phrase() {
    // "… in hls.js version 1.6.2" in a message of the library itself
    let src = with_anchors("hls.js", 12) + r#"console.log('Debug logs enabled for "'+e+'" in hls.js version 1.6.2');"#;
    assert_eq!(version_of(&run(&src), "hls.js"), "1.6.2");
    // "Version:" after decoration and a URL
    let src = "/*!\n * Chart.js\n * http://chartjs.org/\n * Version: 2.9.4\n */\n".to_string() + &with_anchors("chart.js", 40);
    assert_eq!(version_of(&run(&src), "chart.js"), "2.9.4");
}

#[test]
fn version_from_a_getter() {
    let src = with_anchors("hls.js", 12) + r#"var C=function(){function t(){}return o(t,null,[{key:"version",get:function(){return"1.4.12"}}]),t}();"#;
    assert_eq!(version_of(&run(&src), "hls.js"), "1.4.12");
}

#[test]
fn three_revision() {
    let src = with_anchors("three", 12) + r#"!function(t){"use strict";const e="158";t.REVISION=e}(this);"#;
    assert_eq!(version_of(&run(&src), "three"), "0.158.0");
}

#[test]
fn a_neighbours_version_is_not_taken() {
    // Two libraries in one chunk: moment's own `version` literal sits inside moment's anchors;
    // vue's sits inside vue's. Neither may take the other's.
    let moment = with_anchors("moment", 20);
    let vue = with_anchors("vue", 20);
    let src = format!("{{\n{moment}var a={{}};a.version=\"2.29.4\";\n{moment}}}\n{{\n{vue}var b={{}};b.version=\"3.4.21\";\n{vue}}}\n");
    let r = run(&src);
    assert_eq!(version_of(&r, "moment"), "2.29.4");
    assert_eq!(version_of(&r, "vue"), "3.4.21");
}

/// Anchors of a table entry that can be written as a plain double-quoted literal.
fn anchors_of(name: &str) -> Vec<String> {
    let table: serde_json::Value = serde_json::from_str(include_str!("../data/libfp.json")).unwrap();
    table["libraries"][name]["anchors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a.as_str())
        .filter(|a| !a.contains(['"', '\\', '\n', '\r']))
        .map(str::to_string)
        .collect()
}

fn literals(xs: &[String]) -> String {
    xs.iter().enumerate().map(|(i, a)| format!("var s{i} = \"{a}\";\n")).collect()
}

/// A library inside the code of a package that bundles it (marked inside a monaco-editor build)
/// is part of that package; on its own it is reported.
#[test]
fn bundled_libraries_belong_to_their_container() {
    let table: serde_json::Value = serde_json::from_str(include_str!("../data/libfp.json")).unwrap();
    // a curated library and a package recorded as bundling it, both with plain anchors
    let pair = table["libraries"].as_object().unwrap().iter().find_map(|(name, fp)| {
        if fp["source"] != "curated" || anchors_of(name).len() < 4 {
            return None;
        }
        // one-way bundling (in a pair recorded each way, a fork and its original, the more
        // popular holds the other)
        let mutual = |c: &str| {
            table["libraries"][c]["contained_in"].as_array().is_some_and(|a| a.iter().any(|x| x.as_str() == Some(name.as_str())))
        };
        let outer = fp["contained_in"].as_array()?.iter().filter_map(|c| c.as_str()).find(|c| anchors_of(c).len() >= 6 && !mutual(c))?;
        Some((name.clone(), outer.to_string()))
    });
    let (inner_name, outer_name) = pair.expect("a container pair in the table");
    let (inner, outer) = (anchors_of(&inner_name), anchors_of(&outer_name));
    let filler = "function f(a){return a+1}\n".repeat(400);
    let names = |r: &Report| r.libraries.iter().map(|l| l.name.clone()).collect::<Vec<_>>();
    let alone = names(&run(&literals(&inner)));
    assert!(alone.contains(&inner_name), "{inner_name} alone: {alone:?}");
    let (head, tail) = outer.split_at(outer.len() / 2);
    let bundle = format!("{}{filler}{}{filler}{}", literals(head), literals(&inner), literals(tail));
    let r = run(&bundle);
    let got = names(&r);
    assert!(got.contains(&outer_name) && !got.contains(&inner_name), "{inner_name} inside {outer_name}: {got:?}");
    // still reported, as part of the package that includes it
    let outer_lib = r.libraries.iter().find(|l| l.name == outer_name).unwrap();
    assert!(outer_lib.includes.iter().any(|l| l.name == inner_name), "{:?}", outer_lib.includes);
    // a separate copy far from the package's code is its own inclusion
    let far = format!("{}{filler}{}{}{}", literals(head), literals(tail), "\n".repeat(400_000), literals(&inner));
    let got = names(&run(&far));
    assert!(got.contains(&outer_name) && got.contains(&inner_name), "separate {inner_name} next to {outer_name}: {got:?}");
}

/// Packages released in lockstep with an umbrella (Vite keeps `@vue/*` licence banners in a
/// built app) are reported as the umbrella, with the version they agree on.
#[test]
fn lockstep_packages_are_their_umbrella() {
    let r = run("/**\n* @vue/shared v3.5.10\n* (c) 2018-present Yuxi (Evan) You and Vue contributors\n* @license MIT\n**/\nvar a=1;\n/**\n* @vue/runtime-dom v3.5.10\n* (c) 2018-present Yuxi (Evan) You and Vue contributors\n* @license MIT\n**/\nvar b=2;\n");
    let got: Vec<(String, String)> = r.libraries.iter().map(|l| (l.name.clone(), l.version.clone())).collect();
    assert_eq!(got, [("vue".to_string(), "3.5.10".to_string())], "{:?}", r.libraries.iter().map(|l| &l.evidence).collect::<Vec<_>>());
    assert!(r.libraries[0].evidence.contains("lockstep"), "{}", r.libraries[0].evidence);
}

/// A scoped package's banner (`@popperjs/core v2.0.0`) names it, "core" and all.
#[test]
fn scoped_banner_names() {
    let r = run("/**\n * @popperjs/core v2.0.0 - MIT License\n */\n(function(){})();\n");
    assert_eq!(libs(&r).iter().map(|l| (l.0.as_str(), l.1.as_str())).collect::<Vec<_>>(), [("@popperjs/core", "2.0.0")]);
}

/// Substring anchors inside literals written with escapes (`"\x66\x61…"`) are found through the
/// decoded values.
#[test]
fn escaped_literals_still_identify() {
    let esc = |s: &str| s.chars().map(|c| if c.is_ascii_alphabetic() { format!("\\x{:02x}", c as u32) } else { c.to_string() }).collect::<String>();
    let anchors: Vec<String> = anchors_of("jquery").into_iter().filter(|a| !a.contains('\'')).take(12).collect();
    let src: String = anchors.iter().enumerate().map(|(i, a)| format!("var a{i}=\"{}\";\n", esc(a))).collect();
    assert!(!src.contains(&anchors[0]), "the anchors must not appear in plain text");
    let names: Vec<String> = run(&src).libraries.into_iter().map(|l| l.name).collect();
    assert!(names.contains(&"jquery".to_string()), "{names:?}");
}

/// Each finding says what identified it and the measured confidence level for that kind of
/// evidence.
#[test]
fn identity_basis_and_confidence() {
    let anchors = anchors_of("jquery");
    let with_banner = format!("/*! jQuery v3.4.1 | (c) JS Foundation */\n{}", literals(&anchors));
    let r = run(&with_banner);
    let jq = r.libraries.iter().find(|l| l.name == "jquery").unwrap();
    assert!(jq.identity_basis.contains(&"banner".to_string()) && jq.identity_basis.contains(&"fingerprint".to_string()), "{:?}", jq.identity_basis);
    assert_eq!(jq.identity_confidence.as_deref(), Some("high"));
    // a banner alone (no code of the package found): measured 77 %, low
    let r = run("/*! jQuery v3.4.1 | (c) JS Foundation */\nvar x = 1;\n");
    assert_eq!(r.libraries[0].identity_confidence.as_deref(), Some("low"), "{:?}", r.libraries[0].identity_basis);
    let r = run("/*! somethingunheardof v1.2.3 | (c) Someone */\nvar x = 1;\n");
    assert_eq!(r.libraries[0].identity_basis, ["banner-unverified"]);
    assert_eq!(r.libraries[0].identity_confidence.as_deref(), Some("low"));
}
