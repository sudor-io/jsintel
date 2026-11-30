//! Inputs nested to `MAX_SAFE_NESTING` must analyse without exhausting the stack (threads with
//! `RECOMMENDED_STACK`, as the CLI uses). A stack overflow aborts this test binary, which
//! fails the run. Release builds only: debug frames are much larger than shipped ones.
//! Deeper probing (one subprocess per case): `examples/nesting_probe.rs`.

use jsintel_analyze::{MAX_SAFE_NESTING, Options, RECOMMENDED_STACK, analyze};

#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "release builds only: run with cargo test --release"
)]
fn max_safe_nesting_analyses_every_construct() {
    let d = MAX_SAFE_NESTING;
    let cases = [
        format!("x = {}1{};", "[".repeat(d), "]".repeat(d)),
        format!("x = {}1{};", "{a:".repeat(d), "}".repeat(d)),
        format!("x = {}1{};", "f(".repeat(d), ")".repeat(d)),
        // `x()` inside the innermost body adds one level: d - 1 functions nest d deep.
        format!("{}x(){}", "function f(){".repeat(d - 1), "}".repeat(d - 1)),
        format!("x = {}1{};", "`${".repeat(d), "}`".repeat(d)),
        format!("x = {}0;", "a?b:".repeat(d)),
    ];
    std::thread::Builder::new()
        .stack_size(RECOMMENDED_STACK)
        .spawn(move || {
            let opts = Options {
                max_nesting: MAX_SAFE_NESTING,
                max_bytes: usize::MAX,
                ..Default::default()
            };
            for src in cases {
                let r = analyze("deep.js", &src, &opts);
                assert!(r.skipped.is_none(), "{:?}", r.skipped);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
