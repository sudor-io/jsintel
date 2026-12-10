//! javascript-obfuscator string arrays: decoded, verified by the obfuscator's own checksum, and
//! analysed as plain code with locations in the original file. Fixtures are written by
//! `fixtures/gen_obfuscator_fixtures.py` in the obfuscator's layout (no tool output copied).

use jsintel_analyze::{Options, analyze};
use jsintel_core::{Report, SecretClass};

const MODERN: &str = include_str!("fixtures/obfuscator-string-array.js");
const LEGACY: &str = include_str!("fixtures/obfuscator-legacy.js");

fn run(src: &str) -> Report {
    analyze("t.js", src, &Options { show_secrets: true, ..Options::default() })
}

fn decoded(r: &Report) -> bool {
    r.input.as_ref().is_some_and(|i| i.diagnostics.iter().any(|d| d.code == "deobfuscated"))
}

#[test]
fn checksum_rotated_arrays_are_decoded() {
    let r = run(MODERN);
    assert!(decoded(&r));
    let e = r.endpoints.iter().find(|e| e.url == "https://api.example.test/v2/users").expect("endpoint");
    assert_eq!(e.method.as_deref(), Some("POST"));
    // `{[w('k', 0x191)]: …}`: a computed key through a wrapper function becomes a header name
    assert_eq!(e.headers, ["Authorization", "Content-Type"]);
    // locations are the original file's: the call on line 6
    assert_eq!(e.location.line, 6);
    let s = r.secrets.iter().find(|s| s.kind == "github_token").expect("token");
    assert_eq!(s.class, SecretClass::Sensitive);
    assert_eq!(s.location.line, 6);
    // the report describes the original bytes
    assert_eq!(r.bytes, MODERN.len());
}

#[test]
fn fixed_count_rotation_is_decoded() {
    let r = run(LEGACY);
    assert!(decoded(&r));
    assert!(r.endpoints.iter().any(|e| e.url == "https://cdn.example.test/api/v1/orders"), "{:?}", r.endpoints);
    assert!(r.secrets.iter().any(|s| s.kind == "google_api_key"));
}

#[test]
fn a_checksum_that_never_holds_decodes_nothing() {
    // the target no longer matches any rotation: no guess is made
    let tampered = MODERN.replace("(_0x4e1a,0x3a94d)", "(_0x4e1a,0x3a94e)");
    assert_ne!(tampered, MODERN, "fixture target changed: update the test");
    let r = run(&tampered);
    assert!(!decoded(&r));
    assert!(!r.endpoints.iter().any(|e| e.url.contains("api.example.test")));
}

#[test]
fn ordinary_rotation_code_is_left_alone() {
    let src = "var q = [1, 2, 3]; (function (a, n) { while (n--) a.push(a.shift()); })(q, 2);\nvar x = parseInt('42');\nfetch('/api/plain');";
    let r = run(src);
    assert!(!decoded(&r));
    assert!(r.endpoints.iter().any(|e| e.url == "/api/plain"));
}

#[test]
fn packed_code_is_unpacked() {
    // Dean Edwards' packer layout: words of the list referenced by base-62 numbers
    let src = r#"eval(function(p,a,c,k,e,d){e=function(c){return c.toString(36)};if(!''.replace(/^/,String)){while(c--){d[c.toString(a)]=k[c]||c.toString(a)}k=[function(e){return d[e]}];e=function(){return'\\w+'};c=1};while(c--){if(k[c]){p=p.replace(new RegExp('\\b'+e(c)+'\\b','g'),k[c])}}return p}('$.4(\'/2/3\',{5:"6"});',62,7,'||api|orders|post|token|Rk8Tm2Pq7Vx4Ln9Wb3Yc6Hd1Jf5Gs0Za'.split('|'),0,{}))
"#;
    let r = run(src);
    assert!(decoded(&r));
    assert!(r.endpoints.iter().any(|e| e.url == "/api/orders" && e.method.as_deref() == Some("POST")), "{:?}", r.endpoints);
    assert!(r.endpoints.iter().all(|e| e.location.line == 1));
}

#[test]
fn eval_of_decodable_strings_is_inlined() {
    // eval(atob("…")) of `fetch("/api/v3/admin", {headers: {Authorization: "Bearer " + "…"}})`
    let code = r#"fetch("/api/v3/admin",{headers:{"Authorization":"Bearer Rk9sZGVyX3NlY3JldF90b2tlbl9mb3JfdGVzdHM"}});"#;
    let b64 = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(code)
    };
    let src = format!("var x = 1;\neval(atob(\"{b64}\"));\n");
    let r = run(&src);
    assert!(decoded(&r));
    assert!(r.endpoints.iter().any(|e| e.url == "/api/v3/admin" && e.location.line == 2), "{:?}", r.endpoints);
    // Function constructor with an unescaped body
    let src = "new Function(unescape('%66%65%74%63%68%28%22%2f%61%70%69%2f%76%31%2f%70%69%6e%67%22%29%3b'))();";
    let r = run(src);
    assert!(r.endpoints.iter().any(|e| e.url == "/api/v1/ping"), "{:?}", r.endpoints);
    // a string that is not code is left alone
    assert!(!decoded(&run("eval('not really code here at all');")));
}
