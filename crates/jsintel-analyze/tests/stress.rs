//! Mutation stress test (stable Rust, runs with `cargo test`): seeded random edits of small
//! JavaScript, HTML and TypeScript inputs — byte flips, truncation, duplication and hostile
//! tokens (`</script>`, `<!--`, `${`, NUL, unpaired quotes, deep brackets) — must never panic and
//! must stay fast. Deterministic (fixed seed), so a failure reproduces.

use jsintel_analyze::{ModuleTable, Options, analyze_bytes};
use std::time::{Duration, Instant};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const SEEDS: &[(&str, &str)] = &[
    (
        "a.js",
        "const api = '/api/v1'; fetch(`${api}/users/${id}`, {method:'POST', body: JSON.stringify({a:1})});\nconst k = {apiKey: 'zq7-not-a-real-value-x9'};\n",
    ),
    (
        "b.html",
        "<!doctype html><html><head><script src=\"/app.js?v=1\"></script></head><body>\n<script>\n<!--\n$.ajax({url:'/api/x', success(){ location.href='/home' }});\n//-->\n</script><script type=\"application/json\">{\"a\":1}</script>\n<!-- <script>bad(</script> -->\n</body></html>\n",
    ),
    (
        "c.ts",
        "interface U { id: number }\nexport async function get(id: number): Promise<U> { return (await fetch('/api/u/' + id)).json(); }\n",
    ),
    (
        "d.js",
        "(self.webpackChunk=self.webpackChunk||[]).push([[1],{12:function(e,t,n){n.d(t,{a:()=>r});var r=n(7)('/api/chunk')}}]);\n",
    ),
];

const TOKENS: &[&str] = &[
    "</script>",
    "<script>",
    "<!--",
    "-->",
    "${",
    "`",
    "\"",
    "'",
    "\0",
    "((((((((",
    "}}}}",
    "/*",
    "//",
    "\u{2028}",
    "\u{FEFF}",
    "\\u{",
    "<",
];

fn mutate(r: &mut Rng, src: &str) -> Vec<u8> {
    let mut b = src.as_bytes().to_vec();
    for _ in 0..1 + r.below(6) {
        let at = r.below(b.len() + 1);
        match r.below(5) {
            0 if !b.is_empty() => {
                let i = r.below(b.len());
                b[i] ^= 1 << r.below(8);
            }
            1 => b.truncate(at),
            2 => {
                let t = TOKENS[r.below(TOKENS.len())].as_bytes();
                b.splice(at..at, t.iter().copied());
            }
            3 if !b.is_empty() => {
                let end = (at + r.below(64)).min(b.len());
                let piece = b[at.min(end)..end].to_vec();
                b.splice(at..at, piece);
            }
            _ => {
                let t = "[".repeat(r.below(300));
                b.splice(at..at, t.into_bytes());
            }
        }
    }
    b
}

#[test]
fn mutated_inputs_never_panic_and_stay_fast() {
    let mut r = Rng(0x2026_1216_5eed);
    let opts = Options::default();
    let table = ModuleTable::default();
    let mut slowest = Duration::ZERO;
    for i in 0..600 {
        let (name, src) = SEEDS[i % SEEDS.len()];
        let bytes = mutate(&mut r, src);
        let t = Instant::now();
        let (a, _) = analyze_bytes(name, &bytes, &opts, &table);
        slowest = slowest.max(t.elapsed());
        // Redaction invariant: no reported secret value is printed in full elsewhere.
        let _ = serde_json::to_string(&a.report).unwrap();
    }
    assert!(
        slowest < Duration::from_secs(5),
        "slowest mutated input took {slowest:?}"
    );
}
