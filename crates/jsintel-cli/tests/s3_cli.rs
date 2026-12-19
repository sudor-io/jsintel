//! v0.2 S3: a file's findings do not depend on which other files are in the run (client routes
//! are matched per file), and `--min-confidence` filters secrets as well as endpoints.
//! Synthetic inputs only.

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("jsintel-s3-{name}-{}", std::process::id()));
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

fn reports(args: &[&str]) -> Vec<Value> {
    let o = Command::new(env!("CARGO_BIN_EXE_jsintel")).args(args).output().unwrap();
    String::from_utf8_lossy(&o.stdout).lines().filter(|l| l.starts_with('{') && !l.contains(r#""type":"summary""#)).map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn endpoints_of(rs: &[Value], file_suffix: &str) -> Vec<String> {
    let r = rs.iter().find(|r| r["file"].as_str().is_some_and(|f| f.ends_with(file_suffix))).expect("report");
    let mut v: Vec<String> = r["endpoints"].as_array().unwrap().iter().map(|e| e["url"].as_str().unwrap().to_string()).collect();
    v.sort();
    v
}

#[test]
fn a_files_endpoints_do_not_depend_on_the_other_files_in_the_run() {
    let t = Tmp::new("xfile");
    let router = t.file("router.js", r#"const routes = [{ path: "/account/history", component: History }];"#);
    let page = t.file("page.js", r#"const u = "/account/history"; const v = "/api/history/items";"#);
    let alone = endpoints_of(&reports(&["-f", "jsonl", &page]), "page.js");
    let both = endpoints_of(&reports(&["-f", "jsonl", &router, &page]), "page.js");
    let swapped = endpoints_of(&reports(&["-f", "jsonl", &page, &router]), "page.js");
    assert!(alone.contains(&"/account/history".to_string()), "{alone:?}");
    assert_eq!(alone, both);
    assert_eq!(alone, swapped);
    // the router file itself still treats its own route as a route, not an endpoint
    let rs = reports(&["-f", "jsonl", &router, &page]);
    assert!(endpoints_of(&rs, "router.js").iter().all(|u| u != "/account/history"));
}

#[test]
fn min_confidence_filters_secrets() {
    let t = Tmp::new("minconf");
    let f = t.file("cfg.js", r#"const db_password = "Hw4$Nf8pLq2!Xs";"#);
    let low = reports(&["-f", "jsonl", &f]);
    assert_eq!(low[0]["secrets"].as_array().unwrap().len(), 1, "{:?}", low[0]["secrets"]);
    let medium = reports(&["-f", "jsonl", "-c", "medium", &f]);
    assert!(medium[0]["secrets"].as_array().unwrap().is_empty(), "{:?}", medium[0]["secrets"]);
}
