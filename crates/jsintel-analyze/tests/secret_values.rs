//! Secrets as the program builds them (decoded, joined, reversed) and named by their context
//! (enclosing object, env fallback, array, class field, default parameter, comment notes).
//! Synthetic values only; provider prefixes are split (`concat!`) so repository secret scanners
//! do not take them for live credentials.

use jsintel_analyze::{Options, analyze};
use jsintel_core::SecretClass;

fn secrets(src: &str) -> Vec<(String, String, SecretClass)> {
    let opts = Options { show_secrets: true, ..Default::default() };
    let mut v: Vec<_> = analyze("t.js", src, &opts).secrets.into_iter().map(|s| (s.kind, s.value, s.class)).collect();
    v.sort();
    v
}

fn has(src: &str, value: &str) -> bool {
    secrets(src).iter().any(|(_, v, c)| v == value && *c != SecretClass::Example)
}

#[test]
fn decoded_and_reconstructed_values() {
    let gh = concat!("ghs", "_iAMld7ZQRZYmMsbRDtscKmxW10voOGVP5t5n");
    let cases = [
        // escapes (cooked string values)
        r#"const credential = '\x41\x4b\x49\x41\x32\x45\x30\x41\x38\x46\x33\x42\x32\x34\x34\x43\x39\x39\x38\x36';"#.to_string(),
        // base64
        r#"const token = Buffer.from('Z2hzX2lBTWxkN1pRUlpZbU1zYlJEdHNjS214VzEwdm9PR1ZQNXQ1bg==', 'base64').toString('utf8');"#.to_string(),
        r#"const t = atob("Z2hzX2lBTWxkN1pRUlpZbU1zYlJEdHNjS214VzEwdm9PR1ZQNXQ1bg==");"#.to_string(),
        // concatenation, join, reverse, fromCharCode, split over an object
        r#"const credential = "ghs_iAMld7ZQ" + "RZYmMsbRDtscKmxW10" + "voOGVP5t5n";"#.to_string(),
        r#"const key = ["ghs_iAMld7ZQ", "RZYmMsbRDtscKmxW10", "voOGVP5t5n"].join("");"#.to_string(),
        format!(r#"const token = "{}".split("").reverse().join("");"#, gh.chars().rev().collect::<String>()),
        format!("const s = String.fromCharCode({});", gh.bytes().map(|b| b.to_string()).collect::<Vec<_>>().join(", ")),
        r#"const parts = { a: "ghs_iAMld7", b: "ZQRZYmMsbRDtscKmxW10", c: "voOGVP5t5n" }; const t = parts.a + parts.b + parts.c;"#.to_string(),
    ];
    assert!(has(&cases[0], "AKIA2E0A8F3B244C9986"), "{:?}", secrets(&cases[0]));
    for c in &cases[1..] {
        assert!(has(c, gh), "{c} -> {:?}", secrets(c));
    }
}

#[test]
fn names_from_the_context() {
    // enclosing object, env fallback, comment notes
    assert!(has(r#"const twilioConfig = { accountSid: "x", authToken: '403731ac9ad316bad77abadd3716261f' };"#, "403731ac9ad316bad77abadd3716261f"));
    assert!(has(r#"const k = process.env.TWILIO_AUTH_TOKEN || "f126fd55e4f1bc959479ca2ffcde2318";"#, "f126fd55e4f1bc959479ca2ffcde2318"));
    assert!(has(r#"const s = process.env.AWS_SECRET_ACCESS_KEY ?? "/l7u1U6gE4VMdmYzgBtROlkMAVv10eo9qgPsPsPq";"#, "/l7u1U6gE4VMdmYzgBtROlkMAVv10eo9qgPsPsPq"));
    assert!(has("// do not commit - AWS_SECRET_ACCESS_KEY=kPWKN62AYn/WqmMXrSYaTdLyiu1xkTPw7sZLm1sS\nlet x = 1;", "kPWKN62AYn/WqmMXrSYaTdLyiu1xkTPw7sZLm1sS"));
    assert!(has("// staging database password: Rre4VB2s4@!SX2JpZ@pcxX\nlet x = 1;", "Rre4VB2s4@!SX2JpZ@pcxX"));
    // a label before the note (`temporary: password=…`) does not hide the name after it
    assert!(has("// temporary: password=910d4960781765fdee62f0362aa7d6596cadbd41988b4352\nlet x = 1;", "910d4960781765fdee62f0362aa7d6596cadbd41988b4352"));
    assert!(has("// temporary: Authorization=v4V7YeWtP0XXDy6P1FMirJBAlLcspc1-UsZGk2PLiuiDOWerPwdaoSpl5IFygMu_\nlet x = 1;", "v4V7YeWtP0XXDy6P1FMirJBAlLcspc1-UsZGk2PLiuiDOWerPwdaoSpl5IFygMu_"));
    assert!(has(r#"class ApiClient { datadogApiKey = "93365568ee24b755edc441bee609453d"; }"#, "93365568ee24b755edc441bee609453d"));
    assert!(has(r#"function connect(DD_API_KEY = "2ed5557771a9f3b858538df1ba3dccc9") {}"#, "2ed5557771a9f3b858538df1ba3dccc9"));
}

#[test]
fn paired_ids_and_secrets() {
    // an AWS secret next to its access key id: in one array, or on the next line
    assert!(has(concat!(r#"const creds = ["AKIA"#, r#"2E0A8F3B244C9986", "ohpkUV5JqrERnXUbhavbUXlKAd1No/fTa01lxXln"];"#), "ohpkUV5JqrERnXUbhavbUXlKAd1No/fTa01lxXln"));
    assert!(has(concat!("var keyId = \"AKIA", "2E0A8F3B244C9986\";\nvar value = \"khzyhPYL/I2i+BL5Y7oUPgYMY1TjrqlRYULcBIaN\";"), "khzyhPYL/I2i+BL5Y7oUPgYMY1TjrqlRYULcBIaN"));
    assert!(has(concat!(r#"const client = twilio("AC"#, r#"0123456789abcdef0123456789abcdef", "4274a9a37112b61241eb83e3ba846930");"#), "4274a9a37112b61241eb83e3ba846930"));
    // without the id, a 40-character value alone is not reported
    assert!(!has(r#"const v = "ohpkUV5JqrERnXUbhavbUXlKAd1No/fTa01lxXln";"#, "ohpkUV5JqrERnXUbhavbUXlKAd1No/fTa01lxXln"));
}

#[test]
fn key_blocks_split_over_array_elements() {
    let body = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7VJTUt9Us8cKj";
    let src = format!(r#"const sa = {{ private_key: ["-----BEGIN PRIVATE KEY-----", "{body}", "-----END PRIVATE KEY-----"] }};"#);
    assert!(secrets(&src).iter().any(|(k, v, _)| k == "private_key" && v.contains(body)), "{:?}", secrets(&src));
}

#[test]
fn ordinary_strings_stay_quiet() {
    let src = r#"
        const labels = { title: "Account settings", save: "Save changes", key: "a5a7ef2a1a519d81e1b2d8b7d58bbc1e9a3df255" };
        const routes = ["/api/v1/users", "/api/v1/orders"];
        const id = "550e8400-e29b-41d4-a716-446655440000";
        // see https://example.com/docs?page=2 for details
        const sha = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
    "#;
    assert!(secrets(src).is_empty(), "{:?}", secrets(src));
}

#[test]
fn values_named_where_they_flow() {
    // header, storage and cookie sinks name their value
    assert!(has(concat!(r#"xhr.setRequestHeader("X-Api-Key", "sk_"#, r#"live_51HCuMvLUQu7PBNtdqzTSw3Ik");"#), concat!("sk_", "live_51HCuMvLUQu7PBNtdqzTSw3Ik")));
    assert!(has(r#"const h = new Headers(); h.set("X-Datadog-Api-Key", "93365568ee24b755edc441bee609453d");"#, "93365568ee24b755edc441bee609453d"));
    assert!(has(r#"localStorage.setItem("api_secret", "Kq8vT2nRw5yZ1bXc4mHj7sLp0dFg3aEu");"#, "Kq8vT2nRw5yZ1bXc4mHj7sLp0dFg3aEu"));
    assert!(has(r#"document.cookie = "auth_token=Kq8vT2nRw5yZ1bXc4mHj7sLp0dFg3aEu; path=/";"#, "Kq8vT2nRw5yZ1bXc4mHj7sLp0dFg3aEu"));
    // arguments are named after the parameters of local functions and constructors
    assert!(has(r#"function init(apiSecret) { return apiSecret; } init("Kq8vT2nRw5yZ1bXc4mHj7sLp0dFg3aEu");"#, "Kq8vT2nRw5yZ1bXc4mHj7sLp0dFg3aEu"));
    assert!(has(r#"const connect = (host, password) => 0; connect("db", "Rre4VB2s4@!SX2JpZ@pcxX");"#, "Rre4VB2s4@!SX2JpZ@pcxX"));
    assert!(has(r#"class Client { constructor(clientSecret) { this.s = clientSecret; } } new Client("Kq8vT2nRw5yZ1bXc4mHj7sLp0dFg3aEu");"#, "Kq8vT2nRw5yZ1bXc4mHj7sLp0dFg3aEu"));
    // ordinary values in the same places stay quiet
    let quiet = r##"
        localStorage.setItem("theme", "dark"); headers.set("Content-Type", "application/json");
        document.cookie = "lang=en-US; path=/"; function mount(selector) {} mount("#app-root-container");
        map.set("sessionKey", "user-settings-panel");
    "##;
    assert!(secrets(quiet).is_empty(), "{:?}", secrets(quiet));
}

#[test]
fn runtime_obfuscation_is_evaluated() {
    let gh = concat!("ghs", "_iAMld7ZQRZYmMsbRDtscKmxW10voOGVP5t5n");
    let xor: Vec<String> = gh.bytes().map(|b| (b ^ 23).to_string()).collect();
    let shifted: String = gh.chars().map(|c| char::from_u32(c as u32 + 1).unwrap()).collect();
    let codes: Vec<String> = gh.bytes().map(|b| b.to_string()).collect();
    let hex: String = gh.bytes().map(|b| format!("{b:02x}")).collect();
    let cases = [
        // XOR over a code array, map + fromCharCode + join
        format!("const token = [{}].map(c => String.fromCharCode(c ^ 23)).join('');", xor.join(",")),
        // shift over the characters of a string
        format!("const token = '{shifted}'.split('').map(function (c) {{ return String.fromCharCode(c.charCodeAt(0) - 1); }}).join('');"),
        // reduce
        format!("const token = [{}].reduce((a, c) => a + String.fromCharCode(c), '');", codes.join(",")),
        // TextDecoder over bytes; fromCharCode.apply
        format!("const token = new TextDecoder().decode(new Uint8Array([{}]));", codes.join(",")),
        format!("const token = String.fromCharCode.apply(null, [{}]);", codes.join(",")),
        // hex pairs decoded with parseInt
        format!("const token = '{hex}'.match(/../g).map(h => String.fromCharCode(parseInt(h, 16))).join('');"),
        // padding removed with replace / slice
        format!("const token = '{}'.replace(/#/g, '');", gh.chars().flat_map(|c| [c, '#']).collect::<String>()),
        format!("const token = 'XXXX{gh}YYYY'.slice(4, -4);"),
        format!("const token = Array.from('{shifted}', c => String.fromCharCode(c.charCodeAt(0) - 1)).join('');"),
    ];
    for c in &cases {
        assert!(has(c, gh), "{c} -> {:?}", secrets(c));
    }
}

#[test]
fn weakly_named_values_need_random_material() {
    // a bare `key` (or a list of keys) holding random key material is reported, as unknown/low
    let found = |src: &str| secrets(src).into_iter().find(|(k, _, _)| k == "high_entropy_string").map(|(_, v, c)| (v, c));
    assert_eq!(
        found(r#"const keyLines = ["pBgqfvXvpE92g5QYOvw4ClAL6FcS8oNxxCUEhOQ/miC="];"#),
        Some(("pBgqfvXvpE92g5QYOvw4ClAL6FcS8oNxxCUEhOQ/miC=".into(), SecretClass::Unknown))
    );
    assert!(has(r#"let key = "o_*6bhBrY^#3I61Iu2";"#, "o_*6bhBrY^#3I61Iu2"));
    // identifiers, message ids, namespaces, ids and hashes under such names stay quiet
    let quiet = r#"
        const m = { key: "Identifier_expected_1003" }; const t = { key: "TIME_24_WITH_SECONDS" };
        const n = { key: "getXAxisTickTextY2Overflow" }; var SessionCredentialValue = ["com.amazonaws.s3"];
        const ELEMENT_ID_KEY = "element-6066-11e4-a52e-4f735466cecf"; const r = { key: "a5a7ef2a1a519d81e1b2d8b7d58bbc1e9a3df255" };
        const cacheKey = "Qx7mN2pL9vR4tY8wK3zB6cD1fG5hJ0sA";
    "#;
    assert!(secrets(quiet).iter().all(|(_, _, c)| *c == SecretClass::Example), "{:?}", secrets(quiet));
    // a VAPID public key (Web Push) is public by design
    let vapid = "BDOU99-h67HcA6JeFXHbSNMu7e2yNNu3RzoMj8TM4W88jITfq7ZmPvIM1Iv-4_l2LxQcYwhqby2xGpWwzjfAnG4";
    let s = secrets(&format!(r#"const P = "{vapid}"; messaging.getToken({{ vapidKey: P }});"#));
    assert!(s.iter().all(|(_, _, c)| *c == SecretClass::Public) && !s.is_empty(), "{s:?}");
}

/// Confidence weighs evidence beyond the matching rule: a value sent in a credential header is
/// raised, a test/example name or a test file lowers it; the note says why. `"Bearer " + token`
/// reaches the rules as one value.
#[test]
fn confidence_weighs_context() {
    use jsintel_core::Confidence::{High, Low, Medium};
    let src = r#"
fetch("/api/x", {headers: {"X-Api-Key": "a8f5f167f44f4964e6c998dee827110c"}});
const TEST_SECRET = "f3K9xLm2Qp7Rv4Tz8Wb1Yc6Nd0Hj5Gs3";
xhr.setRequestHeader("Authorization", "Bearer " + "eyQ7Lm3Kx9Pz2Wv8Rt4Yb1Nc6Hd0Js5Fg");
"#;
    let r = analyze("app.js", src, &Options { show_secrets: true, ..Options::default() });
    let get = |v: &str| r.secrets.iter().find(|s| s.value.starts_with(v)).unwrap_or_else(|| panic!("{v}: {:?}", r.secrets));
    let header = get("a8f5f167");
    assert_eq!(header.confidence, Medium);
    assert!(header.note.as_deref().unwrap_or("").contains("`X-Api-Key` request header"));
    assert_eq!(get("f3K9xLm2").confidence, Low);
    let bearer = get("eyQ7Lm3K");
    assert_eq!((bearer.kind.as_str(), bearer.confidence), ("bearer_token", High));
    // the same code in a test file: one level lower
    let t = analyze("src/__tests__/api.test.js", src, &Options { show_secrets: true, ..Options::default() });
    let bearer = t.secrets.iter().find(|s| s.value.starts_with("eyQ7Lm3K")).unwrap();
    assert_eq!(bearer.confidence, Medium);
    assert!(bearer.note.as_deref().unwrap_or("").contains("test or example file"));
}
