//! v0.2 S2: HTML documents (raw-markup secrets, independent inline blocks, HTML-like comments,
//! scripts inside markup comments), one redaction pass over every output surface, `--save`
//! directory discovery, source-map sources and the exit code, and order-independent output.
//! Synthetic inputs only (fresh values; provider prefixes are split so no literal key is stored).

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("jsintel-s2-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
    fn file(&self, name: &str, text: &str) -> String {
        let p = self.0.join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, text).unwrap();
        p.display().to_string()
    }
    fn dir(&self) -> String {
        self.0.display().to_string()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
    reports: Vec<Value>,
}

fn run(args: &[&str]) -> Out {
    let o = Command::new(env!("CARGO_BIN_EXE_jsintel"))
        .args(args)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout).into_owned();
    let reports = stdout
        .lines()
        .filter(|l| l.starts_with('{') && !l.contains(r#""type":"summary""#))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    Out {
        code: o.status.code().unwrap_or(-1),
        stdout,
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        reports,
    }
}

fn jsonl(files: &[&str]) -> Out {
    let mut a = vec!["-f", "jsonl", "--no-banner"];
    a.extend_from_slice(files);
    run(&a)
}

fn urls(r: &Value) -> Vec<String> {
    let mut v: Vec<String> = r["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["url"].as_str().unwrap().to_string())
        .collect();
    v.sort();
    v
}

fn status(r: &Value) -> &str {
    r["input"]["status"].as_str().unwrap_or("")
}

fn diag_codes(r: &Value) -> Vec<String> {
    r["input"]["diagnostics"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|d| d["code"].as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

const KEY: &str = concat!("AI", "za", "Syj4A-8uGhg7N0Oe33rSqs4_y1gon7DBXnU");

#[test]
fn keys_in_html_attributes_are_found_and_never_printed_in_full() {
    let t = Tmp::new("attr");
    let page = format!(
        "<!doctype html><html><head>\n<script src=\"https://maps.example.test/api/js?key={KEY}&callback=init\"></script>\n</head><body>\n<script>fetch(\"/api/v2/stops\");</script>\n</body></html>\n"
    );
    let f = t.file("map.html", &page);
    let o = jsonl(&[&f]);
    let r = &o.reports[0];
    let kinds: Vec<&str> = r["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"google_api_key"), "{kinds:?}");
    assert_eq!(urls(r), vec!["/api/v2/stops"]);
    assert!(
        !o.stdout.contains(KEY),
        "key printed in jsonl: {}",
        o.stdout
    );
    let text = run(&["--no-banner", "--color", "never", &f]);
    assert!(!text.stdout.contains(KEY), "key printed in text output");
    let shown = run(&["-f", "jsonl", "--no-banner", "--show-secrets", &f]);
    assert!(
        shown.stdout.contains(KEY),
        "--show-secrets prints the value"
    );
}

#[test]
fn inline_blocks_are_independent() {
    let t = Tmp::new("blocks");
    // Block 2 cannot be parsed; block 3 ends in a `//` comment with block 4 on the same line.
    let page = "<html><body>\n<script>fetch(\"/api/one/first\");</script>\n<script>function (( {</script>\n\
                <script>fetch(\"/api/three/third\"); // note</script><script>fetch(\"/api/four/fourth\");</script>\n</body></html>\n";
    let f = t.file("p.html", page);
    let o = jsonl(&[&f]);
    let r = &o.reports[0];
    assert_eq!(
        urls(r),
        vec!["/api/four/fourth", "/api/one/first", "/api/three/third"]
    );
    assert_eq!(status(r), "partial");
    assert!(
        diag_codes(r).contains(&"inline-block-skipped".to_string()),
        "{:?}",
        diag_codes(r)
    );
    assert_eq!(o.code, 4);
}

#[test]
fn html_like_comments_and_commented_out_scripts() {
    let t = Tmp::new("comments");
    let page = "<html><body>\n<script>\n<!--\nfetch(\"/api/legacy/comment\");\n//-->\n</script>\n\
                <!-- <script>fetch(\"/api/commented/out\");</script> -->\n</body></html>\n";
    let f = t.file("c.html", page);
    let r = &jsonl(&[&f]).reports[0];
    assert_eq!(urls(r), vec!["/api/legacy/comment"]);
    assert_eq!(status(r), "complete");
    let js = t.file("old.js", "<!--\nfetch(\"/api/old/script\");\n-->\n");
    let r = &jsonl(&[&js]).reports[0];
    assert_eq!(urls(r), vec!["/api/old/script"]);
    assert_eq!(status(r), "complete");
}

#[test]
fn inline_block_names_from_a_page_are_javascript() {
    let t = Tmp::new("inline-name");
    let f = t.file("x.js", "fetch(\"/api/inline/block\");\n");
    // A caller naming a cut-out block `<page>.html#inline-N`: still parsed as JavaScript.
    let src = std::fs::read_to_string(&f).unwrap();
    let opts = jsintel_analyze::Options::default();
    let r = jsintel_analyze::analyze("https://site.test/page.html#inline-1", &src, &opts);
    assert_eq!(
        r.endpoints
            .iter()
            .map(|e| e.url.as_str())
            .collect::<Vec<_>>(),
        vec!["/api/inline/block"]
    );
}

#[test]
fn saved_directories_are_read_completely_and_skips_are_counted() {
    let t = Tmp::new("saved");
    t.file("h/old.js__v_1.2", "fetch(\"/api/old/name\");\n");
    t.file("h/new__v_1.js", "fetch(\"/api/new/name\");\n");
    t.file("h/data__x_1", "fetch(\"/api/indexed/script\");\n");
    t.file("h/readme.txt", "not code\n");
    t.file(
        "index.jsonl",
        "{\"path\":\"h/data__x_1\",\"url\":\"https://h.test/data?x=1\",\"kind\":\"script\"}\n",
    );
    let o = jsonl(&[&t.dir()]);
    let mut all: Vec<String> = o.reports.iter().flat_map(urls).collect();
    all.sort();
    assert_eq!(
        all,
        vec!["/api/indexed/script", "/api/new/name", "/api/old/name"]
    );
    assert!(
        o.stderr
            .contains("1 file(s) in the given directories skipped"),
        "{}",
        o.stderr
    );
}

#[test]
fn partial_source_map_sources_do_not_change_the_exit_code() {
    let t = Tmp::new("maps");
    // Flow exact-object syntax: neither JavaScript nor TypeScript.
    let map = serde_json::json!({"version": 3, "sources": ["src/a.js"], "names": [], "mappings": "",
        "sourcesContent": ["type T = {| a: number |};\nfetch(\"/api/from/source\");\n"]});
    t.file("app.js.map", &map.to_string());
    let b = t.file(
        "app.js",
        "fetch(\"/api/bundle/call\");\n//# sourceMappingURL=app.js.map\n",
    );
    let o = jsonl(&[&b]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(
        o.reports
            .iter()
            .any(|r| r["file"].as_str().unwrap().contains('!') && status(r) == "partial"),
        "{}",
        o.stdout
    );
    assert!(
        o.stderr.contains("not counted in the exit code"),
        "{}",
        o.stderr
    );
}

#[test]
fn output_does_not_depend_on_input_order() {
    let t = Tmp::new("order");
    let a = t.file("a.js", "const base = \"/api\"; fetch(base + \"/a/list\");\nconst r = {path: \"/home\", component: X};\n");
    let b = t.file("b.js", "fetch(\"/home\"); fetch(\"/api/b/items\");\n");
    let c = t.file(
        "c.html",
        &format!("<script src=\"/s.js?key={KEY}\"></script><script>fetch(\"/api/c/x\")</script>"),
    );
    let one = jsonl(&[&a, &b, &c]).stdout;
    let two = jsonl(&[&c, &b, &a]).stdout;
    assert_eq!(one, two);
    assert_eq!(one, jsonl(&[&a, &b, &c]).stdout);
}

#[test]
fn name_only_matches_in_markup_are_not_sensitive() {
    let t = Tmp::new("markup-token");
    // A server-rendered per-element HMAC in an attribute, and the same shape inside a script.
    let page = "<html><body>\n<div data-contextual-token=\"q8Zr3LwN5vT1xKe7Hp2Ys9Dm4Fb6Gc0Ja\"></div>\n\
                <script>const cfg = { apiSecret: \"m2Xc7Rv9Lq4Tz8Wn3Ks6Bh1Pd5Fy0Ge\" };</script>\n</body></html>\n";
    let f = t.file("drupal.html", page);
    let r = &jsonl(&[&f]).reports[0];
    let s = r["secrets"].as_array().unwrap();
    let markup: Vec<&Value> = s.iter().filter(|x| x["location"]["line"] == 2).collect();
    let script: Vec<&Value> = s.iter().filter(|x| x["location"]["line"] == 3).collect();
    assert!(!markup.is_empty() && markup.iter().all(|x| x["class"] == "unknown" && x["confidence"] == "low"), "{s:?}");
    assert!(script.iter().any(|x| x["class"] == "sensitive"), "{s:?}");
}
