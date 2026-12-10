//! Inputs nested to `MAX_SAFE_NESTING` must analyse without exhausting the stack (threads with
//! `RECOMMENDED_STACK`, as the CLI uses). A stack overflow aborts this test binary, which
//! fails the run. Release builds only: debug frames are much larger than shipped ones.
//! Deeper probing (one subprocess per case): `examples/nesting_probe.rs`.

use jsintel_analyze::{MAX_SAFE_COST, MAX_SAFE_NESTING, Options, RECOMMENDED_STACK, analyze, nesting};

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

/// Unbracketed chains (`a + a + …`, `new new …`, `a => a => …`, `a.b.b…`) build trees as deep
/// as brackets do. Up to the bound they are analysed; past it they are skipped with a reason,
/// never a stack overflow (5 million `+` aborted 0.1 with a 10 MB input).
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "release builds only: run with cargo test --release"
)]
fn operator_chains_are_analysed_or_skipped_never_overflow() {
    let under = MAX_SAFE_COST * 3 - 30; // links (a third of a level each)
    let analysed = [
        format!("x = 1{};", "+1".repeat(under)),
        format!("x = {}A;", "new ".repeat(under)),
        format!("x = a{};", ".b".repeat(under)),
        format!("x = {}0;", "a?b:".repeat(under / 2)),
    ];
    let skipped = [
        format!("x = 1{};", "+1".repeat(5_000_000)),
        format!("x = {}0;", "a=>".repeat(2_000_000)),
        format!("x = {}A;", "new ".repeat(2_000_000)),
        format!("x = {}0;", "a?b:".repeat(2_000_000)),
        format!("x = {}1;", "!".repeat(2_000_000)),
        format!("{}x();", "if (a)\n".repeat(1_000_000)),
    ];
    for src in analysed.iter().chain(skipped.iter()) {
        let n = nesting(src);
        assert!(n.cost > 0, "{n:?}");
    }
    std::thread::Builder::new()
        .stack_size(RECOMMENDED_STACK)
        .spawn(move || {
            let opts = Options { max_nesting: MAX_SAFE_NESTING, max_bytes: usize::MAX, ..Default::default() };
            for src in &analysed {
                let r = analyze("chain.js", src, &opts);
                assert!(r.skipped.is_none(), "{:?}", r.skipped);
            }
            for src in &skipped {
                let r = analyze("chain.js", src, &opts);
                let why = r.skipped.expect("skipped");
                assert!(why.contains("expression nesting"), "{why}");
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
