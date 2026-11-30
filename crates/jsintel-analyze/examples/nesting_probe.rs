//! Stack-safety probe: analyse one generated, deeply nested input on a thread with
//! `RECOMMENDED_STACK`, the way the CLI does. Run each case in its own process: a stack
//! overflow aborts the process (it cannot be caught), which is what this measures.
//!
//!   cargo run --release --example nesting_probe -- <construct> <depth>
//!
//! Prints `ok <construct> <depth> <measured nesting> <skipped?>` on success.

use jsintel_analyze::{Options, RECOMMENDED_STACK, analyze, bracket_depth};

fn generate(construct: &str, d: usize) -> String {
    match construct {
        "array" => format!("x = {}1{};", "[".repeat(d), "]".repeat(d)),
        "object" => format!("x = {}1{};", "{a:".repeat(d), "}".repeat(d)),
        "paren" => format!("x = {}1{};", "(".repeat(d), ")".repeat(d)),
        "call" => format!("x = {}1{};", "f(".repeat(d), ")".repeat(d)),
        "block" => format!("{}x(){}", "{".repeat(d), "}".repeat(d)),
        "function" => format!("{}x(){}", "function f(){".repeat(d), "}".repeat(d)),
        "arrow" => format!("x = {}0;", "a=>".repeat(d)),
        "unary" => format!("x = {}1;", "!".repeat(d)),
        "ternary" => format!("x = {}0;", "a?b:".repeat(d)),
        "template" => format!("x = {}1{};", "`${".repeat(d), "}`".repeat(d)),
        "binary" => format!("x = 1{};", "+1".repeat(d)),
        "member" => format!("x = a{};", ".b".repeat(d)),
        "new" => format!("x = {}A;", "new ".repeat(d)),
        "await" => format!("async function f(){{ x = {}1; }}", "await ".repeat(d)),
        other => panic!("unknown construct {other}"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (construct, depth) = (args[1].clone(), args[2].parse::<usize>().unwrap());
    let src = generate(&construct, depth);
    let measured = bracket_depth(&src);
    let t = std::thread::Builder::new()
        .stack_size(RECOMMENDED_STACK)
        .spawn(move || {
            // The guard is set above the input's depth so the analysis really runs.
            let opts = Options {
                max_nesting: measured + 1,
                max_bytes: usize::MAX,
                ..Default::default()
            };
            let r = analyze("probe.js", &src, &opts);
            (r.skipped.is_some(), r.parse_errors)
        })
        .unwrap();
    let (skipped, errors) = t.join().unwrap();
    println!("ok {construct} {depth} nesting={measured} skipped={skipped} parse_errors={errors}");
}
