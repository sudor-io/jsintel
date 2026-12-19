//! End-to-end crawl of samples/site served by a tiny in-process HTTP server that
//! behaves like a single-page app: unknown paths get index.html with status 200.

use std::path::PathBuf;
use std::time::Duration;

use jsintel_core::Report;
use jsintel_fetch::{CrawlConfig, crawl};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

fn site_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../samples/site")
}

async fn serve() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut n = 0;
                while !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf[n..]).await {
                        Ok(0) | Err(_) => return,
                        Ok(k) => n += k,
                    }
                }
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").split('?').next().unwrap().to_string();
                let _ = tx.send(path.clone());
                let file = site_dir().join(path.trim_start_matches('/'));
                let (body, ctype) = match std::fs::read(&file) {
                    Ok(b) if file.is_file() => {
                        let ct = match file.extension().and_then(|e| e.to_str()) {
                            Some("js") => "application/javascript",
                            Some("map") => "application/json",
                            _ => "text/html",
                        };
                        (b, ct)
                    }
                    // SPA fallback: every unknown path is the app shell, status 200.
                    _ => (std::fs::read(site_dir().join("index.html")).unwrap(), "text/html"),
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            });
        }
    });
    (base, rx)
}

fn endpoint<'r>(reports: &'r [Report], method: &str, url: &str) -> &'r Report {
    reports
        .iter()
        .find(|r| r.endpoints.iter().any(|e| e.method.as_deref() == Some(method) && e.url == url))
        .unwrap_or_else(|| {
            let all: Vec<_> = reports.iter().flat_map(|r| r.endpoints.iter().map(|e| (e.method.clone(), e.url.clone()))).collect();
            panic!("missing {method} {url}\nfound: {all:#?}")
        })
}

#[tokio::test(flavor = "multi_thread")]
async fn crawls_the_whole_fixture_site() {
    let (base, mut requests) = serve().await;
    let mut reports = Vec::new();
    let cfg = CrawlConfig { timeout: Duration::from_secs(5), ..Default::default() };
    let stats = crawl(vec![Url::parse(&format!("{base}/")).unwrap()], cfg, |r| reports.push(r)).await.unwrap();

    // Inline script in the HTML.
    endpoint(&reports, "POST", "/api/v3/bootstrap");
    // main bundle (axios instance, minified).
    endpoint(&reports, "GET", "https://api.shop-example.test/v3/cart");
    // Lazy chunks found only through the webpack runtime's chunk-filename function.
    endpoint(&reports, "DELETE", "/api/v3/admin/users/{e.id}");
    // v0.4: the billing chunk calls `n(1).client`, an axios instance exported by main.
    let r = endpoint(&reports, "GET", "https://api.shop-example.test/v3/billing/invoices");
    let e = r.endpoints.iter().find(|e| e.url.ends_with("/billing/invoices")).unwrap();
    assert_eq!(e.confidence, jsintel_core::Confidence::High);
    assert_eq!(e.query_params, ["year"]);
    assert!(stats.linked >= 2, "{stats:?}");
    // The settings page calls a method of a class instance exported by the shared chunk.
    let r = endpoint(&reports, "DELETE", "/api/v2/tokens/{e.id}");
    assert!(r.file.contains("settings-5e6f.js"), "{}", r.file);
    // location.hash passed to a function that writes its parameter to innerHTML.
    let f = reports.iter().flat_map(|r| &r.dom_flows).find(|f| f.note.as_deref() == Some("via a()")).expect("flow via a()");
    assert_eq!((f.source.as_str(), f.sink.as_str()), ("location.hash", "innerHTML"));
    // Source map referenced by main: dead code that is NOT in the minified bundle.
    let r = endpoint(&reports, "GET", "https://api.shop-example.test/v3/internal/debug/dump");
    assert!(r.file.contains(".map!webpack://shop/./src/api/client.ts"), "{}", r.file);
    // Guessed <chunk>.map (no sourceMappingURL comment in the chunk).
    endpoint(&reports, "GET", "/api/v3/admin/audit-log?page={page}");
    // Inline data-URI source map.
    endpoint(&reports, "POST", "/legacy/reports/export.php");
    // Next.js build manifest → page chunk under /_next/, and the shared chunk.
    endpoint(&reports, "PUT", "/api/account/settings");
    endpoint(&reports, "POST", "/api/session/refresh");

    // v0.3: wrapper function, GraphQL, DOM flow, library.
    let e = endpoint(&reports, "POST", "/api/v3/profile/email");
    assert!(e.endpoints.iter().any(|e| e.source == "fetch+wrapper" && e.body_params == ["email", "otp"]));
    assert!(reports.iter().any(|r| r.graphql.iter().any(|g| g.name.as_deref() == Some("UpdateEmail"))));
    assert!(reports.iter().any(|r| r.dom_flows.iter().any(|f| f.sink == "innerHTML" && f.source == "postMessage data")));
    let jq = reports.iter().flat_map(|r| &r.libraries).find(|l| l.name == "jquery").expect("jquery detected");
    assert_eq!(jq.version, "3.4.1");
    // the fixture's jQuery is a banner without its code: a weak identity, so its advisories are
    // possible, not confirmed (v0.2 S4, E30)
    assert!(jq.advisories.is_empty(), "{:?}", jq.advisories);
    assert!(jq.possible_advisories.iter().any(|a| a.contains("CVE-2020-11022")), "{:?}", jq.possible_advisories);

    let routes: Vec<&String> = reports.iter().flat_map(|r| &r.routes).collect();
    for want in ["/admin/users", "/account/settings", "/partners/portal"] {
        assert!(routes.iter().any(|r| *r == want), "route {want} missing: {routes:?}");
    }
    assert!(reports.iter().any(|r| r.secrets.iter().any(|s| s.kind == "stripe_secret_key")));
    // node_modules sources in maps are skipped by default.
    assert!(reports.iter().all(|r| !r.endpoints.iter().any(|e| e.url.contains("should-not-appear"))));

    // Chunk 412 doesn't exist: the SPA answers with index.html, which must be a miss,
    // not a "script" (and not re-crawled as a page).
    assert!(stats.misses >= 1, "{stats:?}");
    assert_eq!(stats.pages, 1, "{stats:?}");
    assert!(reports.iter().all(|r| !r.file.contains("412")));
    // The third-party loader on another site is never contacted.
    assert!(stats.out_of_scope >= 1, "{stats:?}");
    assert!(!stats.budget_exhausted);

    // Nothing was requested twice.
    requests.close();
    let mut seen = std::collections::HashSet::new();
    while let Ok(p) = requests.try_recv() {
        assert!(seen.insert(p.clone()), "requested twice: {p}");
    }
    assert!(stats.requests == seen.len(), "stats {} vs server {}", stats.requests, seen.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn request_budget_is_a_hard_cap() {
    let (base, _rx) = serve().await;
    let cfg = CrawlConfig { max_requests: 3, ..Default::default() };
    let stats = crawl(vec![Url::parse(&format!("{base}/")).unwrap()], cfg, |_| {}).await.unwrap();
    assert!(stats.requests <= 3, "{stats:?}");
    assert!(stats.budget_exhausted);
}

/// A fake OSV API: knows two jQuery advisories, nothing else. Records request bodies.
async fn fake_osv() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Read headers, then Content-Length bytes of body.
                let (head_end, len) = loop {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(k) => buf.extend_from_slice(&chunk[..k]),
                    }
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                            .unwrap_or(0);
                        break (i + 4, len);
                    }
                };
                while buf.len() < head_end + len {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(k) => buf.extend_from_slice(&chunk[..k]),
                    }
                }
                let req = String::from_utf8_lossy(&buf).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let body = String::from_utf8_lossy(&buf[head_end..]).to_string();
                log.lock().unwrap().push(format!("{path} {body}"));
                let reply = if path == "/v1/querybatch" {
                    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
                    let results: Vec<serde_json::Value> = v["queries"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|q| {
                            if q["package"]["name"] == "jquery" && q["version"] == "3.4.1" {
                                serde_json::json!({"vulns": [{"id": "GHSA-gxr4-xjj5-5px2"}, {"id": "GHSA-jpcq-cgw6-v4j6"}]})
                            } else {
                                serde_json::json!({})
                            }
                        })
                        .collect();
                    serde_json::json!({ "results": results }).to_string()
                } else if path == "/v1/vulns/GHSA-gxr4-xjj5-5px2" {
                    r#"{"id":"GHSA-gxr4-xjj5-5px2","summary":"Potential XSS vulnerability in jQuery","aliases":["CVE-2020-11022"]}"#.into()
                } else if path == "/v1/vulns/GHSA-jpcq-cgw6-v4j6" {
                    r#"{"id":"GHSA-jpcq-cgw6-v4j6","summary":"Potential XSS vulnerability in jQuery","aliases":["CVE-2020-11023"]}"#.into()
                } else {
                    String::new()
                };
                let status = if reply.is_empty() { "404 Not Found" } else { "200 OK" };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    (base, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn osv_lookup_maps_names_and_formats_advisories() {
    use jsintel_fetch::osv::Osv;
    let (base, seen) = fake_osv().await;
    let osv = Osv::new(&base, "test", Duration::from_secs(5)).unwrap();
    let libs = vec![
        ("angularjs".to_string(), "1.8.2".to_string()),
        ("jquery".to_string(), "3.4.1".to_string()),
    ];
    let adv = osv.lookup(&libs).await.unwrap();
    let jq = &adv[&("jquery".to_string(), "3.4.1".to_string())];
    assert_eq!(jq.len(), 2, "{jq:?}");
    assert_eq!(jq[0], "GHSA-gxr4-xjj5-5px2 (CVE-2020-11022): Potential XSS vulnerability in jQuery");
    // OSV knows nothing here; the end-of-life note is still added.
    let ng = &adv[&("angularjs".to_string(), "1.8.2".to_string())];
    assert_eq!(ng.len(), 1);
    assert!(ng[0].contains("end-of-life"));
    // Only package names and versions were sent; AngularJS is "angular" on npm.
    let log = seen.lock().unwrap();
    let batch = log.iter().find(|l| l.starts_with("/v1/querybatch")).unwrap();
    assert!(batch.contains(r#""name":"angular""#) && batch.contains(r#""ecosystem":"npm""#), "{batch}");
}

#[tokio::test(flavor = "multi_thread")]
async fn crawl_with_osv_replaces_builtin_advisories() {
    let (site, _rx) = serve().await;
    let (osv, _seen) = fake_osv().await;
    let mut reports = Vec::new();
    let cfg = CrawlConfig { timeout: Duration::from_secs(5), osv: Some(osv), ..Default::default() };
    let stats = crawl(vec![Url::parse(&format!("{site}/")).unwrap()], cfg, |r| reports.push(r)).await.unwrap();
    assert_eq!(stats.osv_lookups, 1, "{stats:?}");
    let jq = reports.iter().flat_map(|r| &r.libraries).find(|l| l.name == "jquery").unwrap();
    assert_eq!(jq.advisories_from, "osv.dev");
    // weak identity (banner only): OSV's answer replaces the built-in one as possible advisories
    assert!(jq.advisories.is_empty());
    assert_eq!(jq.possible_advisories.len(), 2, "{:?}", jq.possible_advisories);
    assert!(jq.possible_advisories[1].starts_with("if this is jquery 3.4.1 (weak identity): GHSA-jpcq-cgw6-v4j6 (CVE-2020-11023)"));
}

#[tokio::test(flavor = "multi_thread")]
async fn osv_failure_keeps_builtin_advisories() {
    let (site, _rx) = serve().await;
    let mut reports = Vec::new();
    // Nothing listens on port 9 of localhost: the lookup fails.
    let cfg = CrawlConfig { timeout: Duration::from_secs(5), osv: Some("http://127.0.0.1:9".into()), ..Default::default() };
    let stats = crawl(vec![Url::parse(&format!("{site}/")).unwrap()], cfg, |r| reports.push(r)).await.unwrap();
    assert!(stats.errors.iter().any(|e| e.starts_with("OSV lookup failed")), "{stats:?}");
    let jq = reports.iter().flat_map(|r| &r.libraries).find(|l| l.name == "jquery").unwrap();
    assert_eq!(jq.advisories_from, "built-in");
    assert!(!jq.possible_advisories.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn scope_rules_and_save_index() {
    let (site, mut requests) = serve().await;
    let dir = std::env::temp_dir().join(format!("jsintel-save-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // A program scope: the fixture host, minus an excluded third-party host.
    let rules: jsintel_fetch::scope::ScopeRules =
        serde_json::from_str(r#"{"roots": ["127.0.0.1"], "exclude_exact": ["cdn.other-example.org"]}"#).unwrap();
    let cfg = CrawlConfig { timeout: Duration::from_secs(5), scope_rules: Some(rules), save_dir: Some(dir.clone()), ..Default::default() };
    let mut reports = Vec::new();
    let stats = crawl(vec![Url::parse(&format!("{site}/")).unwrap()], cfg, |r| reports.push(r)).await.unwrap();
    assert!(stats.scripts >= 5, "{stats:?}");
    assert!(stats.out_of_scope >= 1, "{stats:?}");
    // Every saved file is in the index with its URL, and exists.
    let index = std::fs::read_to_string(dir.join("index.jsonl")).unwrap();
    let rows: Vec<serde_json::Value> = index.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(rows.iter().any(|r| r["kind"] == "page"));
    assert!(rows.iter().any(|r| r["url"].as_str().unwrap().ends_with("/static/js/main.9f8e.js") && r["kind"] == "script"));
    for r in &rows {
        assert!(dir.join(r["path"].as_str().unwrap()).is_file(), "{r}");
    }
    requests.close();
    let _ = std::fs::remove_dir_all(&dir);
}
