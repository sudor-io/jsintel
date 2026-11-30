//! Print what a bundle file exports for cross-file linking: `exports FILE [FILTER]`.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let src = std::fs::read_to_string(&args[1]).expect("read file");
    let a = jsintel_analyze::analyze_linked(&args[1], &src, &Default::default(), &Default::default());
    println!("needs: {:?}", a.needs);
    for line in a.exports.describe() {
        if args.get(2).is_none_or(|f| line.contains(f.as_str())) {
            println!("{line}");
        }
    }
}
