use jsintel_analyze::{Options, analyze};
use jsintel_core::Report;

fn run(src: &str) -> Report {
    analyze("t.js", src, &Options::default())
}

fn libs(r: &Report) -> Vec<(String, String, usize)> {
    r.libraries.iter().map(|l| (l.name.clone(), l.version.clone(), l.advisories.len())).collect()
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
}

#[test]
fn version_constants_in_minified_code() {
    let r = run(r#"var f="1.12.4",S=function(e,t){};S.fn=S.prototype={jquery:f,constructor:S,length:0};
        var ng={full:"1.8.2",major:1,minor:8,dot:2,codeName:"meteoric-mining"};"#);
    assert_eq!(libs(&r), [("angular".into(), "1.8.2".into(), 1), ("jquery".into(), "1.12.4".into(), 3)]);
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
