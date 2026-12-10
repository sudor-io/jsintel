//! Feature probe for the library builders (`tools/libfp/popular.py`, `tools/libfp/versions_db.py`):
//! the engine's own feature extraction (`jsintel_analyze::fnfp`), so build-time and scan-time
//! hashes agree.
//!
//! Usage:
//!   fnfp FILE…                  per file: function fingerprints, string features, literals
//!   fnfp --stdin                the same for framed documents on stdin (`<name>\t<byte length>\n<bytes>`)
//!   fnfp --find PATTERNS.json   per framed document: indexes of the patterns (a JSON array of
//!                               strings) that occur in it as substrings
//!   fnfp --features             per framed document: only the feature hashes (hex), compactly

use std::collections::BTreeSet;
use std::io::{BufRead, Read};

use jsintel_analyze::fnfp;

fn probe(name: &str, src: &str, full: bool) -> serde_json::Value {
    let f = fnfp::of_source(src);
    let hex = |v: &[(u64, u32)]| v.iter().map(|(h, _)| format!("{h:016x}")).collect::<Vec<_>>();
    if full {
        serde_json::json!({"file": name, "functions": f.function_count, "fps": hex(&f.functions), "sfeat": hex(&f.strings), "strings": f.literals})
    } else {
        serde_json::json!({"file": name, "fps": hex(&f.functions), "sfeat": hex(&f.strings)})
    }
}

fn read_docs() -> Vec<(String, String)> {
    let mut input = std::io::BufReader::new(std::io::stdin().lock());
    let mut out = Vec::new();
    loop {
        let mut head = String::new();
        if input.read_line(&mut head).unwrap_or(0) == 0 {
            break;
        }
        let Some((name, len)) = head.trim_end().rsplit_once('\t') else { break };
        let Ok(len) = len.parse::<usize>() else { break };
        let mut buf = vec![0u8; len];
        if input.read_exact(&mut buf).is_err() {
            break;
        }
        out.push((name.to_string(), String::from_utf8_lossy(&buf).into_owned()));
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--stdin") => {
            for (name, src) in read_docs() {
                println!("{}", probe(&name, &src, true));
            }
        }
        Some("--features") => {
            for (name, src) in read_docs() {
                println!("{}", probe(&name, &src, false));
            }
        }
        Some("--find") => {
            let pats: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&args[1]).expect("patterns file")).expect("JSON array");
            let ac = aho_corasick::AhoCorasick::new(&pats).expect("automaton");
            for (name, src) in read_docs() {
                let found: BTreeSet<usize> = ac.find_overlapping_iter(&src).map(|m| m.pattern().as_usize()).collect();
                println!("{}", serde_json::json!({"file": name, "found": found}));
            }
        }
        _ => {
            for path in args {
                let Ok(bytes) = std::fs::read(&path) else { continue };
                println!("{}", probe(&path, &String::from_utf8_lossy(&bytes), true));
            }
        }
    }
}
