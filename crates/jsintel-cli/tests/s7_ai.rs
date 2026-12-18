//! v0.2 S7: the opt-in AI review against a local mock provider. Off by default (no request, no
//! output change); payloads redacted (canaries never leave); only quotes found in the code are
//! emitted; every failure leaves the deterministic output complete with `ai_review: incomplete`
//! and exit 4; local inputs only. Synthetic inputs only; nothing leaves the machine.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

#[derive(Clone, Debug)]
struct Req {
    headers: String,
    body: String,
}

/// (status, body, delay)
type Script = Arc<dyn Fn(usize, &str) -> (u16, String, u64) + Send + Sync>;

struct Mock {
    port: u16,
    seen: Arc<Mutex<Vec<Req>>>,
}

impl Mock {
    fn start(script: Script) -> Mock {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<Req>>> = Arc::default();
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(mut stream) = stream else { continue };
                let seen = s2.clone();
                let script = script.clone();
                std::thread::spawn(move || {
                    let mut r = BufReader::new(stream.try_clone().unwrap());
                    let mut headers = String::new();
                    let mut len = 0usize;
                    loop {
                        let mut line = String::new();
                        if r.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                        headers.push_str(&line);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let mut body = vec![0u8; len];
                    r.read_exact(&mut body).unwrap();
                    let body = String::from_utf8_lossy(&body).into_owned();
                    let n = {
                        let mut s = seen.lock().unwrap();
                        s.push(Req { headers, body: body.clone() });
                        s.len() - 1
                    };
                    let (status, reply, delay) = script(n, &body);
                    std::thread::sleep(Duration::from_millis(delay));
                    let _ = write!(stream, "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\nretry-after: 0\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}", reply.len());
                });
            }
        });
        Mock { port, seen }
    }
    fn base(&self) -> String {
        format!("http://127.0.0.1:{}/v1", self.port)
    }
    fn requests(&self) -> Vec<Req> {
        self.seen.lock().unwrap().clone()
    }
}

fn completion(content: &Value) -> String {
    json!({"id": "x", "object": "chat.completion", "choices": [{"index": 0, "message": {"role": "assistant", "content": content.to_string()}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}}).to_string()
}

fn ok_reply() -> Script {
    Arc::new(|_, _| {
        let obs = json!({"observations": [
            {"category": "authorization", "title": "Client-side role check gates the admin panel", "quote": "if (user.role === \"admin\")", "line": 4,
             "observed": "The admin panel is shown when a client-side role field equals admin.", "inferred": "Whether the server checks the role is not visible here.", "review_relevance": "review", "confidence": "medium"},
            {"category": "authorization", "title": "Invented code", "quote": "if (user.isAdmin() && bypass)", "observed": "x", "inferred": "", "review_relevance": "review"},
            {"category": "vulnerability", "title": "Bad category", "quote": "Math.random().toString(36)", "observed": "x", "review_relevance": "review"}
        ]});
        (200, completion(&obs), 0)
    })
}

struct Tmp(PathBuf);
impl Tmp {
    fn new(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("jsintel-s7-{name}-{}", std::process::id()));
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

const CANARIES: &[&str] = &["Qm7CNRYA1B2", "CNRY5E6F7A8B", "CNRYC0FFEE11", "hunter2CNRY"];

fn app(t: &Tmp) -> String {
    let src = format!(
        "const sessionId = Math.random().toString(36).slice(2);\n\
         const stripeSecret = \"{}\";\n\
         const apiToken = \"Zp4{}x9Lw2Rt7Kv3Hn8Jd5\";\n\
         if (user.role === \"admin\") {{ showAdminPanel(); }}\n\
         window.addEventListener(\"message\", (e) => {{ document.getElementById(\"out\").innerHTML = e.data; }});\n\
         const sso = \"{}\";\n\
         fetch(\"https://svc:{}@internal.example.org/api/v2/items\");\n",
        concat!("sk_l", "ive_51", "Qm7CNRYA1B2", "Xv9Rk4Wp8Yn3Hc6"),
        CANARIES[1],
        concat!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ", "CNRYC0FFEE11", "In0.c2lnbmF0dXJlLXZhbHVl"),
        CANARIES[3],
    );
    t.file("app.js", &src)
}

fn jsintel(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_jsintel"));
    for k in ["JSINTEL_AI_BASE_URL", "JSINTEL_AI_API_KEY", "NVIDIA_API_KEY", "JSINTEL_AI_CACHE"] {
        c.env_remove(k);
    }
    c.env("JSINTEL_AI_CACHE", "off");
    for (k, v) in envs {
        c.env(k, v);
    }
    c.args(args).output().unwrap()
}

fn lines(o: &Output) -> Vec<Value> {
    String::from_utf8_lossy(&o.stdout).lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

fn schema() -> jsonschema::Validator {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/schema/jsintel-report-1.schema.json");
    jsonschema::validator_for(&serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()).unwrap()
}

fn assert_valid(v: &jsonschema::Validator, doc: &Value) {
    let errors: Vec<String> = v.iter_errors(doc).map(|e| format!("{e} at {}", e.instance_path())).take(5).collect();
    assert!(errors.is_empty(), "{errors:#?}\n{doc}");
}

#[test]
fn off_by_default_no_request_and_identical_output() {
    let mock = Mock::start(ok_reply());
    let t = Tmp::new("off");
    let f = app(&t);
    let base = mock.base();
    let env = [("JSINTEL_AI_BASE_URL", base.as_str()), ("JSINTEL_AI_API_KEY", "k-1234567890abcdefghij")];
    for fmt in ["jsonl", "json", "sarif", "text"] {
        let plain = jsintel(&["-f", fmt, &f], &[]);
        let with_env = jsintel(&["-f", fmt, &f], &env);
        assert_eq!(plain.stdout, with_env.stdout, "{fmt}");
        assert_eq!(plain.status.code(), with_env.status.code());
        assert!(!String::from_utf8_lossy(&plain.stdout).contains("ai_review"));
    }
    assert_eq!(mock.requests().len(), 0);
}

#[test]
fn payloads_are_redacted_and_only_grounded_observations_are_emitted() {
    let mock = Mock::start(ok_reply());
    let t = Tmp::new("ground");
    let f = app(&t);
    let base = mock.base();
    let o = jsintel(&["-f", "jsonl", "--ai-scan", "nvidia:test/model", "--ai-yes", &f], &[("JSINTEL_AI_BASE_URL", &base), ("NVIDIA_API_KEY", "nvapi-testkey-000000000000")]);
    let reqs = mock.requests();
    assert_eq!(reqs.len(), 1, "{}", String::from_utf8_lossy(&o.stderr));
    // canary: no planted secret byte sequence in any payload
    for r in &reqs {
        for c in CANARIES {
            assert!(!r.body.contains(c), "canary {c} leaked: {}", r.body);
        }
        assert!(r.body.contains("user.role"), "code is sent");
        assert!(r.headers.to_ascii_lowercase().contains("authorization: bearer nvapi-testkey-000000000000"));
        let b: Value = serde_json::from_str(&r.body).unwrap();
        assert_eq!(b["model"], "test/model");
        assert_eq!(b["temperature"], 0);
    }
    let out = lines(&o);
    let v = schema();
    for l in &out {
        assert_valid(&v, l);
    }
    let obs: Vec<&Value> = out.iter().filter(|l| l["type"] == "ai_observation").collect();
    assert_eq!(obs.len(), 1, "{out:?}");
    assert_eq!(obs[0]["location"]["line"], 4);
    assert_eq!(obs[0]["location"]["verified"], true);
    assert_eq!(obs[0]["evidence"][0]["quote"], "if (user.role === \"admin\")");
    let summary = out.last().unwrap();
    assert_eq!(summary["type"], "summary");
    let ai = &summary["ai_review"];
    assert_eq!((ai["status"].as_str(), ai["unverified_dropped"].as_u64(), ai["invalid_dropped"].as_u64()), (Some("complete"), Some(1), Some(1)));
    assert_eq!(ai["input_tokens"], 100);
    // deterministic report unchanged by the review
    let plain = jsintel(&["-f", "jsonl", &f], &[]);
    assert_eq!(lines(&plain)[0], out[0]);
    assert_eq!(o.status.code(), Some(0));
    // the key never appears in any output
    for s in [String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)] {
        assert!(!s.contains("nvapi-testkey"));
    }
}

#[test]
fn dry_run_shows_redacted_payloads_and_sends_nothing() {
    let mock = Mock::start(ok_reply());
    let t = Tmp::new("dry");
    let f = app(&t);
    let base = mock.base();
    let o = jsintel(&["-f", "jsonl", "--ai-scan", "custom:m", "--ai-dry-run", &f], &[("JSINTEL_AI_BASE_URL", &base)]);
    assert_eq!(mock.requests().len(), 0);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("jsintel AI dry run") && err.contains("«R:secret:"), "{err}");
    for c in CANARIES {
        assert!(!err.contains(c), "{c}");
    }
    let summary = lines(&o).pop().unwrap();
    assert_eq!(summary["ai_review"]["status"], "skipped");
    assert_eq!(o.status.code(), Some(0));
}

fn failing(script: Script, args: &[&str]) -> (Output, Value, usize) {
    let mock = Mock::start(script);
    let t = Tmp::new(&format!("fail{}", mock.port));
    let f = app(&t);
    let base = mock.base();
    let mut a = vec!["-f", "jsonl", "--ai-scan", "custom:m", "--ai-yes"];
    a.extend_from_slice(args);
    a.push(&f);
    let o = jsintel(&a, &[("JSINTEL_AI_BASE_URL", &base)]);
    let out = lines(&o);
    assert_eq!(out[0]["type"], "report", "deterministic output is complete");
    assert!(!out[0]["secrets"].as_array().unwrap().is_empty());
    let v = schema();
    for l in &out {
        assert_valid(&v, l);
    }
    (o, out.last().unwrap()["ai_review"].clone(), mock.requests().len())
}

#[test]
fn failures_leave_deterministic_output_complete_and_exit_4() {
    // rate limited every time: retried (Retry-After 0), then incomplete
    let (o, ai, n) = failing(Arc::new(|_, _| (429, json!({"error": {"message": "rate limited"}}).to_string(), 0)), &[]);
    assert_eq!((ai["status"].as_str(), o.status.code(), n), (Some("incomplete"), Some(4), 4), "{ai}");
    assert!(ai["failed_chunks"][0]["reason"].as_str().unwrap().contains("429"));
    // malformed output twice (one repair retry)
    let (o, ai, n) = failing(Arc::new(|_, _| (200, completion(&json!("I think this code is fine.")), 0)), &[]);
    assert_eq!((ai["status"].as_str(), ai["chunks_failed"].as_u64(), o.status.code(), n), (Some("incomplete"), Some(1), Some(4), 2), "{ai}");
    // key rejected: fatal, reported
    let (o, ai, _) = failing(Arc::new(|_, _| (401, json!({"error": {"message": "invalid key"}}).to_string(), 0)), &[]);
    assert_eq!(o.status.code(), Some(4));
    assert!(ai["reason"].as_str().unwrap().contains("401"), "{ai}");
    // an error inside a 200 reply (OpenRouter style)
    let (_, ai, _) = failing(Arc::new(|_, _| (200, json!({"error": {"message": "upstream failed", "code": 502}}).to_string(), 0)), &[]);
    assert_eq!(ai["status"], "incomplete");
    // provider rejects response_format: retried once with a minimal body, then works
    let (o, ai, n) = failing(
        Arc::new(|i, body| if i == 0 && body.contains("response_format") { (422, json!({"detail": "response_format not allowed"}).to_string(), 0) } else { (200, completion(&json!({"observations": []})), 0) }),
        &[],
    );
    assert_eq!((ai["status"].as_str(), o.status.code(), n), (Some("complete"), Some(0), 2), "{ai}");
}

#[test]
fn unreachable_provider_and_no_consent() {
    // a closed port: connection refused, retried, incomplete
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let t = Tmp::new("closed");
    let f = app(&t);
    let base = format!("http://127.0.0.1:{port}/v1");
    let o = jsintel(&["-f", "jsonl", "--ai-scan", "custom:m", "--ai-yes", &f], &[("JSINTEL_AI_BASE_URL", &base)]);
    let s = lines(&o).pop().unwrap();
    assert_eq!((s["ai_review"]["status"].as_str(), o.status.code()), (Some("incomplete"), Some(4)), "{s}");
    // without a terminal and without --ai-yes: nothing is sent
    let mock = Mock::start(ok_reply());
    let base = mock.base();
    let o = jsintel(&["-f", "jsonl", "--ai-scan", "custom:m", &f], &[("JSINTEL_AI_BASE_URL", &base)]);
    let s = lines(&o).pop().unwrap();
    assert_eq!((s["ai_review"]["status"].as_str(), o.status.code(), mock.requests().len()), (Some("skipped"), Some(4), 0), "{s}");
}

#[test]
fn invocation_rules() {
    let t = Tmp::new("rules");
    let f = app(&t);
    // local inputs only (D-011)
    let o = jsintel(&["--ai-scan", "custom:m", "--ai-yes", "https://example.invalid/"], &[("JSINTEL_AI_BASE_URL", "http://127.0.0.1:9/v1")]);
    assert_eq!(o.status.code(), Some(2));
    // a hosted preset without a key, an unknown provider, a missing model: invocation errors
    assert_eq!(jsintel(&["--ai-scan", "nvidia:m", &f], &[]).status.code(), Some(2));
    assert_eq!(jsintel(&["--ai-scan", "acme:m", &f], &[]).status.code(), Some(2));
    assert_eq!(jsintel(&["--ai-scan", "groq:", &f], &[]).status.code(), Some(2));
    assert_eq!(jsintel(&["--ai-dry-run", &f], &[]).status.code(), Some(2));
    // a literal key is accepted with a warning and never echoed
    let key = "gsk_literal0000000000000000000";
    let spec = format!("groq:llama-x:{key}");
    let o = jsintel(&["-f", "jsonl", "--ai-scan", &spec, "--ai-dry-run", &f], &[]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("shell history"), "{err}");
    assert!(!err.contains(key) && !String::from_utf8_lossy(&o.stdout).contains(key));
}

#[test]
fn json_and_sarif_carry_the_review_separately() {
    let mock = Mock::start(ok_reply());
    let t = Tmp::new("fmt");
    let f = app(&t);
    let base = mock.base();
    let env = [("JSINTEL_AI_BASE_URL", base.as_str())];
    let doc: Value = serde_json::from_slice(&jsintel(&["-f", "json", "--ai-scan", "custom:m", "--ai-yes", &f], &env).stdout).unwrap();
    assert_valid(&schema(), &doc);
    assert_eq!(doc["ai_review"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(doc["ai_review"]["observations"], 1);
    let log: Value = serde_json::from_slice(&jsintel(&["-f", "sarif", "--ai-scan", "custom:m", "--ai-yes", &f], &env).stdout).unwrap();
    let sarif = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sarif/sarif-schema-2.1.0.json");
    let sv = jsonschema::validator_for(&serde_json::from_str(&std::fs::read_to_string(sarif).unwrap()).unwrap()).unwrap();
    assert_valid(&sv, &log);
    assert_eq!(log["runs"].as_array().unwrap().len(), 2);
    assert_eq!(log["runs"][1]["tool"]["driver"]["name"], "jsintel-ai");
    assert!(log["runs"][1]["results"].as_array().unwrap().iter().all(|r| r["level"] == "note" && r["properties"]["origin"] == "ai"));
    let text = String::from_utf8_lossy(&jsintel(&["-f", "text", "--ai-scan", "custom:m", "--ai-yes", &f], &env).stdout).into_owned();
    assert!(text.contains("AI review (model inference, not verified findings)"), "{text}");
}

#[test]
fn cache_reuses_replies_and_holds_no_secrets() {
    let mock = Mock::start(ok_reply());
    let t = Tmp::new("cache");
    let f = app(&t);
    let cache = t.0.join("cache");
    let base = mock.base();
    let env = [("JSINTEL_AI_BASE_URL", base.as_str()), ("JSINTEL_AI_CACHE", cache.to_str().unwrap()), ("JSINTEL_AI_API_KEY", "secret-key-material-0000")];
    let a = jsintel(&["-f", "jsonl", "--ai-scan", "custom:m", "--ai-yes", &f], &env);
    let b = jsintel(&["-f", "jsonl", "--ai-scan", "custom:m", "--ai-yes", &f], &env);
    assert_eq!(mock.requests().len(), 1);
    let (la, lb) = (lines(&a), lines(&b));
    assert_eq!(la.iter().filter(|l| l["type"] == "ai_observation").collect::<Vec<_>>(), lb.iter().filter(|l| l["type"] == "ai_observation").collect::<Vec<_>>());
    assert_eq!(lb.last().unwrap()["ai_review"]["chunks_cached"], 1);
    for e in std::fs::read_dir(&cache).unwrap() {
        let s = std::fs::read_to_string(e.unwrap().path()).unwrap();
        assert!(!s.contains("secret-key-material"));
        for c in CANARIES {
            assert!(!s.contains(c));
        }
    }
}

#[test]
fn ctrl_c_cancels_the_review_not_the_output() {
    let mock = Mock::start(Arc::new(|_, _| (200, completion(&json!({"observations": []})), 20_000)));
    let t = Tmp::new("cancel");
    let f = app(&t);
    let base = mock.base();
    let mut c = Command::new(env!("CARGO_BIN_EXE_jsintel"));
    c.env("JSINTEL_AI_BASE_URL", &base).env("JSINTEL_AI_CACHE", "off").env_remove("JSINTEL_AI_API_KEY");
    c.args(["-f", "jsonl", "--ai-scan", "custom:m", "--ai-yes", &f]).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let child = c.spawn().unwrap();
    for _ in 0..100 {
        if !mock.requests().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(mock.requests().len(), 1);
    Command::new("kill").args(["-INT", &child.id().to_string()]).status().unwrap();
    let o = child.wait_with_output().unwrap();
    let out = lines(&o);
    assert_eq!(out[0]["type"], "report");
    let ai = &out.last().unwrap()["ai_review"];
    assert_eq!((ai["status"].as_str(), ai["reason"].as_str(), o.status.code()), (Some("incomplete"), Some("cancelled"), Some(4)), "{ai}");
}
