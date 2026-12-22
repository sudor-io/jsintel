//! Launch-fix parity pass: more provider formats (each written from the provider's documentation)
//! and per-visit values (form keys, paging and feedback tokens) kept out of the generic key rule.
//! Every value is generated here; provider prefixes are joined at run time.

use jsintel_analyze::{Options, analyze};
use jsintel_core::SecretClass;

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
const LOWER_NUM: &str = "abcdefghijklmnopqrstuvwxyz0123456789";
const HEX: &str = "0123456789abcdef";

fn secrets(src: &str) -> Vec<(String, SecretClass, String)> {
    let mut o = Options::default();
    o.show_secrets = true;
    analyze("t.js", src, &o).secrets.into_iter().map(|s| (s.kind, s.class, s.value)).collect()
}

#[test]
fn parity_provider_formats() {
    use SecretClass::{Public, Sensitive};
    let cases: Vec<(&str, String, SecretClass)> = vec![
        ("sentry_user_token", format!("{}{}", concat!("sntr", "yu_"), chars(1, 64, HEX)), Sensitive),
        ("sentry_org_token", format!("{}{}_{}", concat!("sntr", "ys_"), chars(2, 60, ALNUM), chars(3, 43, ALNUM)), Sensitive),
        ("vault_token", format!("{}{}", concat!("hv", "s."), chars(4, 28, ALNUM)), Sensitive),
        ("contentful_pat", format!("{}{}", concat!("CFP", "AT-"), chars(5, 43, ALNUM)), Sensitive),
        ("mailchimp_api_key", format!("{}{}", chars(6, 32, HEX), concat!("-u", "s21")), Sensitive),
        ("databricks_token", format!("{}{}", concat!("da", "pi"), chars(7, 32, HEX)), Sensitive),
        ("docker_hub_token", format!("{}{}", concat!("dckr", "_pat_"), chars(8, 27, ALNUM)), Sensitive),
        ("heroku_token", format!("{}{}", concat!("HR", "KU-"), chars(9, 60, ALNUM)), Sensitive),
        ("planetscale_token", format!("{}{}", concat!("pscale", "_tkn_"), chars(10, 43, ALNUM)), Sensitive),
        ("square_access_token", format!("{}{}", concat!("sq0", "atp-"), chars(11, 22, ALNUM)), Sensitive),
        ("flutterwave_secret_key", format!("{}{}-X", concat!("FLW", "SECK_TEST-"), chars(12, 32, HEX)), Sensitive),
        ("replicate_api_token", format!("{}{}", concat!("r", "8_"), chars(13, 37, ALNUM)), Sensitive),
        ("pulumi_access_token", format!("{}{}", concat!("pu", "l-"), chars(14, 40, HEX)), Sensitive),
        ("groq_api_key", format!("{}{}", concat!("gs", "k_"), chars(15, 52, ALNUM)), Sensitive),
        ("square_application_id", format!("{}{}", concat!("sq0", "idp-"), chars(16, 22, ALNUM)), Public),
        ("flutterwave_public_key", format!("{}{}-X", concat!("FLW", "PUBK-"), chars(17, 32, HEX)), Public),
        ("razorpay_key_id", format!("{}{}", concat!("rzp", "_live_"), chars(18, 14, ALNUM)), Public),
        ("braintree_tokenization_key", format!("{}{}_{}", concat!("produc", "tion_"), chars(19, 8, LOWER_NUM), chars(20, 16, LOWER_NUM)), Public),
    ];
    for (kind, value, class) in cases {
        let src = format!("var cfg = {{ value: \"{value}\" }};\n");
        let found = secrets(&src);
        assert!(found.iter().any(|(k, c, v)| k == kind && *c == class && *v == value), "{kind}: {found:?}");
    }
    let key = format!("{}{}", concat!("li", "ve_"), chars(21, 32, ALNUM));
    let src = format!("const checkout = new AdyenCheckout({{ clientKey: \"{key}\", environment: \"live\" }});\n");
    assert!(secrets(&src).iter().any(|(k, c, _)| k == "adyen_client_key" && *c == SecretClass::Public), "{:?}", secrets(&src));
}

#[test]
fn parity_look_alikes_stay_quiet() {
    for src in [
        "var s = \"hvs. is the Vault service token prefix\";\n".to_string(),
        format!("var s = \"{}\";\n", concat!("dapi", "-docs-page")),
        format!("var s = \"{}{}\";\n", concat!("pu", "l-"), "request"),
        "var env = \"production_build\";\n".to_string(),
    ] {
        let found = secrets(&src);
        assert!(found.is_empty(), "{src}: {found:?}");
    }
}

#[test]
fn per_visit_values_are_not_generic_keys() {
    let v = chars(30, 32, HEX);
    let w = chars(31, 40, ALNUM);
    for src in [
        format!("window.ansFrontendGlobals = {{ formkey: \"{v}\", postkey: \"{v}\" }};\n"),
        format!("var cfg = {{ form_key: \"{w}\" }};\n"),
        format!("window.g.earlySettings = {{\"formkey\": \"{v}\", \"postkey\": \"{v}\"}};\n"),
        format!("window.g[\"settings\"][\"formkey\"] = \"{v}\";\n"),
        format!("var ctx = {{ feedbackToken: \"{w}\" }};\n"),
        format!("var p = {{ nextPageToken: \"{w}\" }};\n"),
        format!("var f = {{ authenticity_token: \"{w}\" }};\n"),
    ] {
        let found = secrets(&src);
        assert!(!found.iter().any(|(k, _, _)| k == "generic_api_key"), "{src}: {found:?}");
    }
    // a real key-like slot is still reported
    let src = format!("var cfg = {{ mapsKey: \"{w}\" }};\n");
    assert!(secrets(&src).iter().any(|(k, _, _)| k == "generic_api_key"), "{:?}", secrets(&src));
}
