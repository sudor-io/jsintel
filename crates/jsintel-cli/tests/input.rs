//! Input handling of the `jsintel` binary: limits, encodings, content types, parse modes, NUL
//! characters, statuses and exit codes. Synthetic inputs only, written to a temporary folder.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("jsintel-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
    fn file(&self, name: &str, bytes: impl AsRef<[u8]>) -> String {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        p.display().to_string()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Out {
    code: i32,
    reports: Vec<Value>,
    stdout: String,
    stderr: String,
}

fn jsintel(args: &[&str]) -> Out {
    let o = Command::new(env!("CARGO_BIN_EXE_jsintel"))
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let reports = if args.contains(&"jsonl") {
        stdout
            .lines()
            .filter(|l| l.starts_with('{') && !l.contains(r#""type":"summary""#))
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    } else {
        vec![]
    };
    Out {
        code: o.status.code().unwrap_or(-1),
        reports,
        stdout,
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn jsonl(extra: &[&str], files: &[&str]) -> Out {
    let mut a = vec!["-f", "jsonl", "--no-banner"];
    a.extend_from_slice(extra);
    a.extend_from_slice(files);
    jsintel(&a)
}

fn urls(r: &Value) -> Vec<(String, u64)> {
    r["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["url"].as_str().unwrap().to_string(),
                e["location"]["line"].as_u64().unwrap(),
            )
        })
        .collect()
}

fn status(r: &Value) -> &str {
    r["input"]["status"].as_str().unwrap()
}

fn codes(r: &Value) -> Vec<String> {
    r["input"]["diagnostics"]
        .as_array()
        .map(|d| {
            d.iter()
                .map(|x| x["code"].as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

const JS: &str = "// app\nfetch('/api/users/' + id);\nconst smile = '😀';\r\naxios.post('/api/orders', {sku: 1});\n";

fn utf16(s: &str, little: bool, bom: bool) -> Vec<u8> {
    let mut v = match (bom, little) {
        (false, _) => vec![],
        (true, true) => vec![0xFF, 0xFE],
        (true, false) => vec![0xFE, 0xFF],
    };
    for u in s.encode_utf16() {
        v.extend(if little {
            u.to_le_bytes()
        } else {
            u.to_be_bytes()
        });
    }
    v
}

#[test]
fn size_limit_boundaries() {
    let t = Tmp::new("size");
    let body = "fetch('/api/a');";
    let exact = t.file("exact.js", body);
    let over = t.file("over.js", format!("{body} "));
    let limit = body.len().to_string();
    let o = jsonl(&["--max-file-size", &limit], &[&exact, &over]);
    assert_eq!(o.code, 4, "{}", o.stderr);
    let by = |f: &str| {
        o.reports
            .iter()
            .find(|r| r["file"].as_str().unwrap().ends_with(f))
            .unwrap()
            .clone()
    };
    assert_eq!(status(&by("exact.js")), "complete");
    let skipped = by("over.js");
    assert_eq!(status(&skipped), "skipped");
    assert_eq!(codes(&skipped), ["size-limit"]);
    assert_eq!(skipped["bytes"], body.len() + 1);
    assert_eq!(
        skipped["sha256"].as_str().unwrap().len(),
        64,
        "identified by a streamed hash"
    );
    assert!(
        skipped["skipped"]
            .as_str()
            .unwrap()
            .contains("--max-file-size")
    );
    // default: 20 MiB, stated in bytes
    let o = jsonl(&[], &[&exact]);
    assert_eq!(o.reports[0]["input"]["max_bytes"], 20 * 1024 * 1024);
    // raised limit with units
    let o = jsonl(&["--max-file-size", "1KiB"], &[&over]);
    assert_eq!((o.code, status(&o.reports[0])), (0, "complete"));
}

#[test]
fn invalid_limits_are_rejected() {
    for bad in [
        "0",
        "-1MB",
        "10TB",
        "5.5MB",
        "99999999999999999999999",
        "200MiB",
        "abc",
    ] {
        let o = jsintel(&["--max-file-size", bad, "x.js"]);
        assert_eq!(o.code, 2, "{bad}: {}", o.stderr);
    }
    for bad in ["0", "-5", "100001", "1e5", "x"] {
        let o = jsintel(&["--max-nesting-depth", bad, "x.js"]);
        assert_eq!(o.code, 2, "{bad}: {}", o.stderr);
    }
    let o = jsintel(&["--max-nesting-depth", "150000", "x.js"]);
    assert!(o.stderr.contains("verified safe"), "{}", o.stderr);
}

#[test]
fn nesting_limit_boundaries() {
    let t = Tmp::new("nesting");
    let at = t.file(
        "at.js",
        format!("x = {}1{};", "[".repeat(50), "]".repeat(50)),
    );
    let over = t.file(
        "over.js",
        format!("x = {}1{};", "[".repeat(51), "]".repeat(51)),
    );
    // brackets in strings, comments and template text are not nesting
    let quoted = t.file(
        "quoted.js",
        format!(
            "x = '{}'; // {}\ny = `{}`; /* {} */",
            "[".repeat(80),
            "(".repeat(80),
            "{".repeat(80),
            "[".repeat(80)
        ),
    );
    let o = jsonl(&["--max-nesting-depth", "50"], &[&at, &over, &quoted]);
    let by = |f: &str| {
        o.reports
            .iter()
            .find(|r| r["file"].as_str().unwrap().ends_with(f))
            .unwrap()
            .clone()
    };
    assert_eq!(status(&by("at.js")), "complete");
    assert_eq!(by("at.js")["input"]["nesting"], 50);
    assert_eq!(status(&by("over.js")), "skipped");
    assert_eq!(codes(&by("over.js")), ["nesting-limit"]);
    assert_eq!(status(&by("quoted.js")), "complete");
    assert_eq!(o.code, 4);
}

#[test]
fn encodings_give_the_same_findings() {
    let t = Tmp::new("enc");
    let reference = jsonl(&[], &[&t.file("utf8.js", JS)]);
    let want = urls(&reference.reports[0]);
    assert_eq!(
        want,
        [
            ("/api/users/{id}".to_string(), 2),
            ("/api/orders".to_string(), 4)
        ]
    );
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend(JS.as_bytes());
    for (name, bytes, enc) in [
        ("bom.js", bom, "utf-8-bom"),
        ("le.js", utf16(JS, true, true), "utf-16le"),
        ("be.js", utf16(JS, false, true), "utf-16be"),
        ("le-nobom.js", utf16(JS, true, false), "utf-16le"),
    ] {
        let o = jsonl(&[], &[&t.file(name, bytes)]);
        let r = &o.reports[0];
        assert_eq!(r["input"]["encoding"], enc, "{name}");
        assert_eq!(urls(r), want, "{name}: same findings, same lines");
        assert_eq!(o.code, 0, "{name}");
    }
    // an explicit encoding needs no guessing
    let o = jsonl(
        &["--encoding", "utf-16be"],
        &[&t.file("be-nobom.js", utf16(JS, false, false))],
    );
    assert_eq!(urls(&o.reports[0]), want);
    assert!(codes(&o.reports[0]).is_empty());
}

#[test]
fn malformed_input_is_partial_not_silent() {
    let t = Tmp::new("malformed");
    let mut b = utf16("fetch('/api/a');\nvar s = '", true, true);
    b.extend([0x00, 0xD8]); // unpaired surrogate, inside a string
    b.extend(utf16("';\nfetch('/api/b');\n", true, false));
    let o = jsonl(&[], &[&t.file("bad16.js", b)]);
    let r = &o.reports[0];
    assert_eq!((status(r), o.code), ("partial", 4));
    assert!(codes(r).contains(&"lossy-decoding".to_string()));
    assert_eq!(urls(r).len(), 2);
    let o = jsonl(
        &[],
        &[&t.file("bad8.js", b"fetch('/api/x'); var s = '\xff\xfe';")],
    );
    assert_eq!(status(&o.reports[0]), "partial");
}

#[test]
fn html_documents_are_analysed_by_their_inline_scripts() {
    let t = Tmp::new("html");
    let page = "<!doctype html>\n<html><head>\n<script src=\"/static/app.js\"></script>\n<script type=\"application/json\">{\"api\": \"/api/not-code\"}</script>\n<script>\nfetch('/api/inline');\n</script>\n<script type=\"module\">fetch('/api/module')</script>\n</head></html>\n";
    for name in ["page.html", "masquerade.js"] {
        let o = jsonl(&[], &[&t.file(name, page)]);
        let r = &o.reports[0];
        assert_eq!(r["input"]["language"], "html", "{name}");
        assert_eq!(status(r), "complete", "{name}: {:?}", codes(r));
        assert_eq!(
            urls(r),
            [
                ("/api/inline".to_string(), 6),
                ("/api/module".to_string(), 8)
            ],
            "{name}"
        );
        assert_eq!(r["scripts"][0]["url"], "/static/app.js");
        assert_eq!(r["scripts"][0]["source"], "html_tag");
    }
    // JavaScript that contains markup in a string is JavaScript
    let o = jsonl(
        &[],
        &[&t.file(
            "tpl.js",
            "const t = '<html><body></body></html>';\nfetch('/api/js');",
        )],
    );
    assert_eq!(o.reports[0]["input"]["language"], "javascript");
    assert_eq!(urls(&o.reports[0]), [("/api/js".to_string(), 2)]);
}

#[test]
fn typescript_in_a_js_file_falls_back_once() {
    let t = Tmp::new("ts");
    let ts = "interface User { id: number }\nasync function load(id: number): Promise<User> {\n  return (await fetch(`/api/users/${id}`)).json();\n}\n";
    let o = jsonl(&[], &[&t.file("app.js", ts)]);
    let r = &o.reports[0];
    assert_eq!(r["input"]["language"], "typescript");
    assert!(codes(r).contains(&"language-fallback".to_string()));
    assert_eq!(
        (status(r), r["parse_errors"].as_u64().unwrap()),
        ("complete", 0)
    );
    assert_eq!(urls(r), [("/api/users/{id}".to_string(), 3)]);
    // a chosen language is used as is: no fallback, errors reported
    let o = jsonl(&["--language", "javascript"], &[&t.file("app2.js", ts)]);
    assert_eq!(o.reports[0]["input"]["language"], "javascript");
    assert_eq!((status(&o.reports[0]), o.code), ("partial", 4));
    // .tsx and JSX
    let tsx = "const A = (p: {id: string}) => <a href={'/x'}>{p.id}</a>;\nfetch('/api/tsx');\n";
    let o = jsonl(&[], &[&t.file("c.tsx", tsx)]);
    assert_eq!(
        (
            o.reports[0]["input"]["language"].as_str(),
            o.reports[0]["parse_errors"].as_u64()
        ),
        (Some("tsx"), Some(0))
    );
    let o = jsonl(
        &[],
        &[&t.file(
            "c.jsx",
            "const A = () => <div>hi</div>;\nfetch('/api/jsx');\n",
        )],
    );
    assert_eq!(
        (status(&o.reports[0]), urls(&o.reports[0]).len()),
        ("complete", 1)
    );
}

#[test]
fn invalid_syntax_is_partial_in_every_mode() {
    let t = Tmp::new("invalid");
    let f = t.file("broken.js", "fetch('/api/a'));; }}} function (");
    for lang in ["auto", "javascript", "typescript", "jsx", "tsx"] {
        let o = jsonl(&["--language", lang], &[&f]);
        assert_eq!((status(&o.reports[0]), o.code), ("partial", 4), "{lang}");
        assert!(
            codes(&o.reports[0]).contains(&"parse-errors".to_string()),
            "{lang}"
        );
    }
}

#[test]
fn nul_characters() {
    let t = Tmp::new("nul");
    // a real NUL between statements stops the parser; it is recovered and marked partial
    let o = jsonl(
        &[],
        &[&t.file("nul.js", "fetch('/api/before');\0\nfetch('/api/after');\n")],
    );
    let r = &o.reports[0];
    assert_eq!(
        urls(r),
        [
            ("/api/before".to_string(), 1),
            ("/api/after".to_string(), 2)
        ]
    );
    assert_eq!(status(r), "partial");
    assert!(codes(r).contains(&"nul-recovered".to_string()));
    // an escaped NUL is ordinary JavaScript
    let o = jsonl(
        &[],
        &[&t.file("escaped.js", "var s = '\\0\\u0000';\nfetch('/api/ok');\n")],
    );
    assert_eq!(
        (status(&o.reports[0]), urls(&o.reports[0]).len()),
        ("complete", 1)
    );
    // UTF-16's zero bytes are not NUL characters
    let o = jsonl(
        &[],
        &[&t.file("u16.js", utf16("fetch('/api/u16');\n", true, true))],
    );
    assert_eq!(
        (status(&o.reports[0]), urls(&o.reports[0]).len()),
        ("complete", 1)
    );
}

#[test]
fn exit_codes() {
    let t = Tmp::new("exit");
    let ok = t.file("ok.js", "fetch('/api/a');");
    let missing = t.0.join("missing.js").display().to_string();
    assert_eq!(jsintel(&["--no-banner", &ok]).code, 0);
    let o = jsonl(&[], &[&missing]);
    assert_eq!(o.code, 1, "missing sole input");
    assert_eq!(status(&o.reports[0]), "failed");
    assert!(o.stderr.contains("missing.js"));
    assert_eq!(
        jsintel(&["--no-banner", &ok, &missing]).code,
        4,
        "mixed batch"
    );
    assert_eq!(
        jsintel(&["--no-such-flag", &ok]).code,
        2,
        "invalid arguments"
    );
    // diff: changes = 3; partial input takes precedence (4)
    let old = jsonl(&[], &[&ok]).stdout;
    let saved = t.file("old.jsonl", old);
    let new = t.file("ok2.js", "fetch('/api/a'); fetch('/api/b');");
    let renamed = |src: &str| std::fs::copy(src, t.0.join("ok.js")).unwrap();
    assert_eq!(
        jsintel(&["--no-banner", "--diff", &saved, &ok]).code,
        0,
        "no change"
    );
    renamed(&new);
    assert_eq!(
        jsintel(&["--no-banner", "--diff", &saved, &ok]).code,
        3,
        "changes"
    );
    assert_eq!(
        jsintel(&["--no-banner", "--diff", &saved, &ok, &missing]).code,
        4,
        "partial over changes"
    );
}

#[test]
fn text_output_states_partial_analysis() {
    let t = Tmp::new("text");
    let f = t.file("broken.js", "fetch('/api/a'));");
    let o = jsintel(&["--no-banner", "--color", "never", &f]);
    assert!(o.stdout.contains("[partial]"), "{}", o.stdout);
    assert!(Path::new(&f).exists());
}

#[test]
fn library_version_policy_flags() {
    let t = Tmp::new("libpolicy");
    let f = t.file(
        "jq.js",
        "/*! jQuery v3.7.1 */ var S=function(){};S.fn=S.prototype={jquery:\"1.12.4\",constructor:S};",
    );
    let lib = |o: &Out| o.reports[0]["libraries"][0].clone();
    let o = jsonl(&[], &[&f]);
    assert_eq!(lib(&o)["version_status"], "conflict");
    assert_eq!(lib(&o)["version_policy"], "conservative");
    let o = jsonl(&["--lib-version-policy", "majority"], &[&f]);
    assert_eq!(lib(&o)["version_policy"], "majority (experimental)");
    // weighted needs explicit, versioned weights; weights need weighted
    assert_eq!(jsintel(&["--lib-version-policy", "weighted", &f]).code, 2);
    let w = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../jsintel-analyze/tests/fixtures/lib-weights-illustrative.json"
    );
    assert_eq!(jsintel(&["--lib-weights", w, &f]).code, 2);
    let o = jsonl(
        &["--lib-version-policy", "weighted", "--lib-weights", w],
        &[&f],
    );
    assert!(
        lib(&o)["version_policy"]
            .as_str()
            .unwrap()
            .contains("NOT calibrated")
    );
    let bad = t.file("bad.json", "{\"schema\": \"x\"}");
    assert_eq!(
        jsintel(&[
            "--lib-version-policy",
            "weighted",
            "--lib-weights",
            &bad,
            &f
        ])
        .code,
        2
    );
    // text output names the candidates of an undecided version
    let o = jsintel(&["--no-banner", "--color", "never", &f]);
    assert!(
        o.stdout.contains("conflict: 3.7.1, 1.12.4")
            || o.stdout.contains("conflict: 1.12.4, 3.7.1"),
        "{}",
        o.stdout
    );
    assert!(o.stdout.contains("possible: if 1.12.4"), "{}", o.stdout);
}

#[test]
fn directories_are_walked_for_every_parsed_language() {
    let t = Tmp::new("walk");
    t.file("a.js", "fetch('/api/js');");
    t.file("b.ts", "const n: number = 1; fetch('/api/ts');");
    t.file("c.tsx", "const C = (p: {id: string}) => <a onClick={() => fetch('/api/tsx')} />;");
    t.file("d.vue", "<template><a/></template><script>fetch('/api/vue')</script>");
    t.file("e.html", "<!doctype html><script>fetch('/api/html')</script>");
    t.file("types.d.ts", "declare const x: string;");
    t.file("notes.txt", "fetch('/api/txt')");
    let dir = t.0.display().to_string();
    let names = |o: &Out| {
        let mut v: Vec<String> = o.reports.iter().map(|r| r["file"].as_str().unwrap().rsplit('/').next().unwrap().to_string()).collect();
        v.sort();
        v
    };
    let o = jsonl(&[], &[&dir]);
    assert_eq!(names(&o), ["a.js", "b.ts", "c.tsx", "d.vue", "e.html"], "{}", o.stderr);
    let found: Vec<String> = o.reports.iter().flat_map(|r| urls(r)).map(|(u, _)| u).collect();
    for u in ["/api/js", "/api/ts", "/api/tsx", "/api/vue", "/api/html"] {
        assert!(found.iter().any(|f| f == u), "{u} not in {found:?}");
    }
    // --ext replaces the list (0.1 behaviour: JavaScript only)
    let o = jsonl(&["--ext", "js,.MJS"], &[&dir]);
    assert_eq!(names(&o), ["a.js"]);
    // explicitly named files are always analysed
    let o = jsonl(&["--ext", "js"], &[&t.file("x.ts", "fetch('/api/x');")]);
    assert_eq!(names(&o), ["x.ts"]);
    assert_eq!(jsonl(&["--ext", ","], &[&dir]).code, 2);
}

/// A local file's source map names the bundled packages (versions from a pnpm store path or a
/// bundled package.json) and recovers the application's original sources.
#[test]
fn local_source_maps() {
    let t = Tmp::new("maps");
    t.file("app.js", "!function(){fetch(\"/x\")}();\n//# sourceMappingURL=app.js.map\n");
    let map = serde_json::json!({
        "version": 3,
        "sources": [
            "webpack:///./src/api.js",
            "webpack:///./node_modules/.pnpm/react-dom@18.2.0_react@18.2.0/node_modules/react-dom/index.js",
            "webpack:///./node_modules/axios/lib/env/data.js",
            "webpack:///./node_modules/axios/package.json"
        ],
        "sourcesContent": [
            "export const getUser = id => fetch(`/api/v2/users/${id}`);",
            "module.exports = 1;",
            "export const VERSION = \"1.6.2\";",
            "{\"name\":\"axios\",\"version\":\"1.6.2\"}"
        ],
        "mappings": ""
    });
    t.file("app.js.map", map.to_string());
    let dir = t.0.display().to_string();
    let o = jsintel(&["-f", "jsonl", &dir]);
    let app = o.reports.iter().find(|r| r["file"].as_str().unwrap().ends_with("app.js")).expect("app.js report");
    let libs: Vec<(String, String)> = app["libraries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| (l["name"].as_str().unwrap().to_string(), l["version"].as_str().unwrap().to_string()))
        .collect();
    assert!(libs.contains(&("react-dom".into(), "18.2.0".into())), "{libs:?}");
    assert!(libs.contains(&("axios".into(), "1.6.2".into())), "{libs:?}");
    let orig = o.reports.iter().find(|r| r["file"].as_str().unwrap().ends_with("!webpack:///./src/api.js")).expect("original source");
    assert_eq!(orig["endpoints"][0]["url"], "/api/v2/users/{id}");
    // vendor sources are not analysed by default; --no-sourcemaps reads no map
    assert_eq!(o.reports.len(), 2);
    let off = jsintel(&["-f", "jsonl", "--no-sourcemaps", &dir]);
    assert_eq!(off.reports.len(), 1);
    assert!(off.reports[0]["libraries"].as_array().is_none_or(|a| a.is_empty()));
}
