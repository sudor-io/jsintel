//! Prints a file after the engine's deobfuscation steps (string arrays, packer, eval of
//! constant strings): `cargo run --release --example deobf FILE`.
fn main() {
    let path = std::env::args().nth(1).expect("FILE");
    let src = std::fs::read_to_string(&path).expect("readable UTF-8 file");
    let ty = oxc_span::SourceType::from_path(&path).unwrap_or_default();
    let mut text = src;
    for _ in 0..3 {
        match jsintel_analyze::deobf::rewrite(&text, ty) {
            Some(rw) if rw.text != text => text = rw.text,
            _ => break,
        }
    }
    print!("{text}");
}
