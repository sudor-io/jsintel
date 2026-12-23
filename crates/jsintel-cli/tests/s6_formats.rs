//! v0.2 S6: every output format validates — JSONL records and the JSON document against
//! `docs/schema/jsintel-report-1.schema.json`, SARIF against the official SARIF 2.1.0 schema
//! (vendored, test-only) — and the 0.1 JSONL report fields are unchanged. Synthetic inputs and the
//! repository's samples only.

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn validator(path: PathBuf) -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    jsonschema::validator_for(&schema).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn ours() -> jsonschema::Validator {
    validator(root().join("docs/schema/jsintel-report-1.schema.json"))
}

fn assert_valid(v: &jsonschema::Validator, doc: &Value, what: &str) {
    let errors: Vec<String> = v.iter_errors(doc).map(|e| format!("{} at {}", e, e.instance_path())).take(5).collect();
    assert!(errors.is_empty(), "{what}: {errors:#?}");
}

fn run(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_jsintel")).current_dir(root()).args(args).output().unwrap();
    String::from_utf8(o.stdout).unwrap()
}

struct Tmp(PathBuf);
impl Tmp {
    fn new(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("jsintel-s6-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
    fn file(&self, name: &str, text: &str) -> String {
        let p = self.0.join(name);
        std::fs::write(&p, text).unwrap();
        p.display().to_string()
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Inputs that exercise every report field: the samples (bundles, maps, a site), a partial HTML
/// page, a credential, a broken file, a file skipped by extension.
fn inputs(t: &Tmp) -> Vec<String> {
    let key = concat!("sk_l", "ive_51Qm7Zt2Xv9Rk4Wp8Yn3Hc6Jd");
    vec![
        "samples".into(),
        t.file("page.html", "<script>fetch('/api/a')</script><script>var = ;</script><script>location.hash</script><a href=\"https://www.example.test/about\">About</a>"),
        t.file("cfg.js", &format!("const stripeSecret = \"{key}\"; const db_password = \"Hw4$Nf8pLq2!Xs\";")),
        t.file("broken.js", "function ( {"),
        t.file("notes.txt", "not analysed"),
        t.0.display().to_string(),
    ]
}

#[test]
fn jsonl_records_validate_and_keep_the_0_1_report_fields() {
    let t = Tmp::new("jsonl");
    let args: Vec<String> = ["-f", "jsonl"].iter().map(|s| s.to_string()).chain(inputs(&t)).collect();
    let out = run(&args.iter().map(String::as_str).collect::<Vec<_>>());
    let v = ours();
    let lines: Vec<Value> = out.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(lines.len() > 10, "{}", lines.len());
    for l in &lines {
        assert_valid(&v, l, &l["file"].to_string());
    }
    // reports first, then exactly one summary record at the end
    let (last, reports) = lines.split_last().unwrap();
    assert_eq!(last["type"], "summary");
    assert!(reports.iter().all(|r| r["type"] == "report" && r["schema"] == "jsintel-report/1"));
    assert!(last["skipped_by_extension"].as_u64().unwrap() >= 1, "{last}");
    assert_eq!(last["inputs"].as_u64().unwrap() as usize, reports.len());
    // golden: without `schema`/`type`, a record is exactly a 0.1-shaped report (the same fields,
    // the same values when read back and written again)
    for r in reports {
        let mut stripped = r.clone();
        {
            let m = stripped.as_object_mut().unwrap();
            m.remove("schema");
            m.remove("type");
        }
        let back: jsintel_core::Report = serde_json::from_value(stripped.clone()).unwrap();
        assert_eq!(serde_json::to_value(&back).unwrap(), stripped);
        for k in ["file", "sha256", "bytes", "endpoints", "secrets", "sourcemaps", "hosts", "parse_errors"] {
            assert!(stripped.get(k).is_some(), "{k} missing in {}", r["file"]);
        }
    }
}

#[test]
fn json_document_validates_and_matches_jsonl() {
    let t = Tmp::new("json");
    let mut args: Vec<String> = vec!["-f".into(), "json".into()];
    args.extend(inputs(&t));
    let doc: Value = serde_json::from_str(&run(&args.iter().map(String::as_str).collect::<Vec<_>>())).unwrap();
    assert_valid(&ours(), &doc, "json document");
    args[1] = "jsonl".into();
    let jsonl: Vec<Value> = run(&args.iter().map(String::as_str).collect::<Vec<_>>()).lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let count = |k: &str| jsonl.iter().filter(|r| r["type"] == "report").map(|r| r[k].as_array().map_or(0, Vec::len)).sum::<usize>();
    for k in ["endpoints", "secrets", "libraries", "dom_flows", "routes"] {
        assert_eq!(doc["findings"][k].as_array().unwrap().len(), count(k), "{k}");
    }
    assert_eq!(doc["inputs"].as_array().unwrap().len(), jsonl.len() - 1);
    assert!(doc["findings"]["endpoints"].as_array().unwrap().iter().all(|e| e["file"].is_string()));
}

#[test]
fn sarif_validates_against_the_official_schema_and_holds_problems_only() {
    let t = Tmp::new("sarif");
    let mut args: Vec<String> = vec!["-f".into(), "sarif".into()];
    args.extend(inputs(&t));
    let log: Value = serde_json::from_str(&run(&args.iter().map(String::as_str).collect::<Vec<_>>())).unwrap();
    let v = validator(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sarif/sarif-schema-2.1.0.json"));
    assert_valid(&v, &log, "sarif");
    let results = log["runs"][0]["results"].as_array().unwrap();
    let rules: std::collections::BTreeSet<&str> = results.iter().map(|r| r["ruleId"].as_str().unwrap()).collect();
    assert!(rules.contains("jsintel/secret") && rules.contains("jsintel/dom-xss-hint"), "{rules:?}");
    // inventory (endpoints, routes) is not a problem; public keys are not reported; values stay redacted
    let text = serde_json::to_string(&log).unwrap();
    assert!(!text.contains("/api/a"));
    assert!(!text.contains(concat!("sk_l", "ive_51Qm7Zt2Xv9Rk4Wp8Yn3Hc6Jd")));
    assert!(results.iter().all(|r| r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].is_string()));
}

#[test]
fn jsonl_with_summary_reads_back_and_diffs() {
    let t = Tmp::new("diff");
    let f = t.file("a.js", "fetch('/api/one');");
    let saved = t.0.join("old.jsonl");
    std::fs::write(&saved, run(&["-f", "jsonl", &f])).unwrap();
    // an earlier run (with its summary record) as input: re-emitted, not an error
    let again = run(&["-f", "jsonl", saved.to_str().unwrap()]);
    assert!(again.lines().any(|l| l.contains("/api/one")), "{again}");
    std::fs::write(&f, "fetch('/api/one'); fetch('/api/two');").unwrap();
    let d: Value = serde_json::from_str(&run(&["-f", "json", "--diff", saved.to_str().unwrap(), &f])).unwrap();
    assert_valid(&ours(), &d, "diff document");
    assert!(d["changes"].as_array().unwrap().iter().any(|c| c["item"].as_str().is_some_and(|i| i.contains("/api/two"))), "{d}");
}

#[test]
fn the_validators_reject_malformed_documents() {
    let t = Tmp::new("neg");
    let f = t.file("a.js", "fetch('/api/one'); el.innerHTML = location.hash;");
    let ok: Value = serde_json::from_str(run(&["-f", "jsonl", &f]).lines().next().unwrap()).unwrap();
    let v = ours();
    assert!(v.is_valid(&ok));
    for bad in [
        { let mut b = ok.clone(); b["unexpected"] = 1.into(); b },
        { let mut b = ok.clone(); b["type"] = "other".into(); b },
        { let mut b = ok.clone(); b["endpoints"][0]["confidence"] = "certain".into(); b },
        { let mut b = ok.clone(); b.as_object_mut().unwrap().remove("sha256"); b },
    ] {
        assert!(!v.is_valid(&bad), "{bad}");
    }
    let log: Value = serde_json::from_str(&run(&["-f", "sarif", &f])).unwrap();
    let s = validator(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sarif/sarif-schema-2.1.0.json"));
    assert!(s.is_valid(&log));
    let mut bad = log.clone();
    bad["runs"][0]["results"][0]["level"] = "fatal".into();
    assert!(!s.is_valid(&bad));
    let mut bad = log;
    bad["version"] = "2.0.0".into();
    assert!(!s.is_valid(&bad));
}
