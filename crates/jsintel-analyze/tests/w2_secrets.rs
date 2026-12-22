//! Launch-fix step 2 (W2): provider formats written from the providers' own documentation, the
//! generic key rule (`generic_api_key`, replacing `high_entropy_string`), and a specific rule
//! winning over a generic one. Every value is generated here (a fixed pseudo-random sequence);
//! provider prefixes are joined at run time so no token-shaped literal sits in the source.

use jsintel_analyze::{Options, analyze};
use jsintel_core::{Confidence, SecretClass};

/// `n` characters from `alphabet`, deterministic per `seed` (a small LCG; random-looking enough
/// for the randomness test, never a real credential).
fn chars(seed: u64, n: usize, alphabet: &str) -> String {
    let a: Vec<char> = alphabet.chars().collect();
    let mut x = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            a[((x >> 33) % a.len() as u64) as usize]
        })
        .collect()
}

const ALNUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const UPPER_NUM: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const HEX: &str = "0123456789abcdef";

fn uuid(seed: u64) -> String {
    let h = chars(seed, 32, HEX);
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

fn secrets(src: &str) -> Vec<(String, SecretClass, Confidence, String)> {
    let mut o = Options::default();
    o.show_secrets = true;
    analyze("t.js", src, &o).secrets.into_iter().map(|s| (s.kind, s.class, s.confidence, s.value)).collect()
}

fn has(src: &str, kind: &str, class: SecretClass) -> bool {
    secrets(src).iter().any(|(k, c, _, _)| k == kind && *c == class)
}

#[test]
fn provider_formats_from_documentation() {
    let cases: Vec<(&str, String, SecretClass)> = vec![
        ("doppler_token", format!("{}{}", concat!("dp", ".st.", "prd."), chars(1, 43, ALNUM)), SecretClass::Sensitive),
        ("doppler_token", format!("{}{}", concat!("dp", ".pt."), chars(2, 42, ALNUM)), SecretClass::Sensitive),
        ("dynatrace_token", format!("{}{}.{}", concat!("dt0", "c01."), chars(3, 24, UPPER_NUM), chars(4, 64, UPPER_NUM)), SecretClass::Sensitive),
        ("newrelic_user_key", format!("{}{}", concat!("NR", "AK-"), chars(5, 27, UPPER_NUM)), SecretClass::Sensitive),
        ("newrelic_license_key", format!("{}{}", chars(6, 36, ALNUM), concat!("NR", "AL")), SecretClass::Sensitive),
        ("launchdarkly_sdk_key", format!("{}{}", concat!("sd", "k-"), uuid(7)), SecretClass::Sensitive),
        ("launchdarkly_mobile_key", format!("{}{}", concat!("mo", "b-"), uuid(8)), SecretClass::Unknown),
        ("grafana_service_account_token", format!("{}{}", concat!("gl", "sa_"), chars(9, 40, ALNUM)), SecretClass::Sensitive),
    ];
    for (kind, value, class) in cases {
        let src = format!("var cfg = {{ value: \"{value}\" }};\n");
        assert!(has(&src, kind, class), "{kind}: {value} not found as {class:?}: {:?}", secrets(&src));
    }
    let key = format!("{}-{}-{}-{}-{}", chars(10, 5, ALNUM), chars(11, 5, ALNUM), chars(12, 5, ALNUM), chars(13, 5, ALNUM), chars(14, 5, ALNUM));
    let src = format!("(function(){{var u=\"https://c.go-mpulse.net/boomerang/{key}\";}})();\n");
    assert!(has(&src, "mpulse_api_key", SecretClass::Public), "{:?}", secrets(&src));
}

#[test]
fn provider_look_alikes_are_not_reported() {
    for src in [
        // a prefix in prose, a short tail, a word-like tail
        "var s = \"dp.st. is the service token prefix\";\n".to_string(),
        format!("var s = \"{}{}\";\n", concat!("NR", "AK-"), "SHORT"),
        format!("var s = \"{}{}\";\n", concat!("sd", "k-"), "version-1.2.3-with-words-and-more-words"),
        format!("var s = \"{}{}\";\n", concat!("gl", "sa_"), "x".repeat(40)),
    ] {
        let found = secrets(&src);
        assert!(found.is_empty(), "{src}: {found:?}");
    }
}

#[test]
fn the_generic_key_rule_reports_key_material_as_a_low_confidence_lead() {
    let v = chars(20, 28, ALNUM);
    for src in [format!("const key = \"{v}\";\n"), format!("var o = {{ mapsKey: \"{v}\" }};\n"), format!("cfg.SERVICE_TOKEN_KEY = '{v}';\n")] {
        let found = secrets(&src);
        assert!(
            found.iter().any(|(k, c, conf, val)| k == "generic_api_key" && *c == SecretClass::Unknown && *conf == Confidence::Low && *val == v),
            "{src}: {found:?}"
        );
    }
    // a client or application id is kept in its own slot, even in id shape
    let id = uuid(21);
    let src = format!("var o = {{ clientId: \"{id}\" }};\n");
    assert!(secrets(&src).iter().any(|(k, _, _, val)| k == "generic_api_key" && *val == id), "{:?}", secrets(&src));
}

#[test]
fn the_generic_key_rule_leaves_ids_hashes_words_and_non_credential_keys() {
    let v = chars(30, 28, ALNUM);
    for src in [
        format!("var o = {{ cacheKey: \"{v}\" }};\n"),
        format!("var o = {{ licenseKey: \"{v}\" }};\n"),
        format!("var o = {{ csrfToken: \"{v}\" }};\n"),
        format!("var o = {{ token: \"{}\" }};\n", uuid(31)),
        format!("var o = {{ key: \"{}\" }};\n", chars(32, 40, HEX)),
        "var o = { key: \"primaryButtonLabelText2\" };\n".to_string(),
    ] {
        let found = secrets(&src);
        assert!(!found.iter().any(|(k, _, _, _)| k == "generic_api_key" || k == "generic_secret"), "{src}: {found:?}");
    }
}

#[test]
fn a_specific_rule_wins_over_a_generic_one() {
    let token = format!("{}{}", concat!("gl", "sa_"), chars(40, 40, ALNUM));
    for src in [format!("var cfg = {{ apiKey: \"{token}\" }};\n"), format!("var cfg = {{ authToken: \"Bearer {token}\" }};\n")] {
        let found = secrets(&src);
        assert!(found.iter().any(|(k, _, _, _)| k == "grafana_service_account_token"), "{src}: {found:?}");
        assert!(!found.iter().any(|(k, _, _, _)| matches!(k.as_str(), "generic_secret" | "generic_api_key")), "{src}: {found:?}");
    }
}

#[test]
fn a_firebase_app_id_is_not_a_generic_key() {
    let id = format!("1:{}:web:{}", chars(50, 12, "0123456789"), chars(51, 16, HEX));
    let src = format!("var firebaseConfig = {{ appId: \"{id}\", projectId: \"demo\" }};\n");
    assert!(!secrets(&src).iter().any(|(k, _, _, _)| k == "generic_api_key"), "{:?}", secrets(&src));
}
