//! `docs/secret-rules.md` lists exactly the secret rules the engine has (v0.2 S6, R3).
//! Regenerate with `JSINTEL_WRITE_DOCS=1 cargo test -p jsintel-analyze --test docs_sync`.

use jsintel_core::SecretClass;

fn render() -> String {
    let mut s = String::from(
        "# Secret rules\n\nGenerated from the engine's rule table (`secret_rule_table`); `cargo test` fails when this file and the\n\
         code disagree. Class: `sensitive` (a credential), `public` (meant to be visible in browsers), `unknown`; rules marked\n\
         *by evidence* decide the class from the name and the value (credential-named variables, JWT claims).\n\n\
         Source: the provider documentation a format was written from (formats added from v0.3 on).\n\n\
         | Kind | Class | Note | Source |\n|---|---|---|---|\n",
    );
    for (kind, class, note, source) in jsintel_analyze::secret_rule_table() {
        let class = match class {
            Some(SecretClass::Sensitive) => "sensitive",
            Some(SecretClass::Public) => "public",
            Some(SecretClass::Unknown) => "unknown",
            Some(SecretClass::Example) => "example",
            None => "by evidence",
        };
        s.push_str(&format!("| `{kind}` | {class} | {} | {} |\n", note.unwrap_or("").replace('|', "\\|"), source.map(|u| format!("<{u}>")).unwrap_or_default()));
    }
    s
}

#[test]
fn secret_rules_doc_matches_the_rule_table() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/secret-rules.md");
    let want = render();
    if std::env::var("JSINTEL_WRITE_DOCS").is_ok() {
        std::fs::write(&path, &want).unwrap();
    }
    let have = std::fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(have, want, "docs/secret-rules.md is out of date: regenerate it (see the test's header)");
}
