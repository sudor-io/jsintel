//! Secret detectors. Runs on raw source text (secrets also hide in comments).
//!
//! Design:
//! - a table of rules, each with a kind, a class (sensitive / public by design / unknown), a
//!   confidence, trigger keywords and a pattern for the provider's documented format;
//! - a keyword pre-filter: a rule runs only when one of its keywords occurs in the file;
//! - provider rules first; the generic credential-name rules last, only for values no provider
//!   rule claimed, with their own reject filters and an "unknown" class for ambiguous evidence;
//! - one finding per distinct value per file.
//!
//! Token formats come from the providers' public documentation.

use std::collections::HashSet;
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use jsintel_core::{Confidence, Secret, SecretClass};
use regex::Regex;

use crate::LineIndex;

use Confidence::{High, Low, Medium};
use SecretClass::{Public, Sensitive, Unknown};

/// Decides the class from the matched text when the format alone does not; `None` drops the
/// candidate (not enough evidence that it is a credential of any provider).
type Classify = fn(&regex::Captures) -> Option<SecretClass>;

struct Rule {
    kind: &'static str,
    class: SecretClass,
    confidence: Confidence,
    /// Lower-case; the rule runs only if one occurs in the file (case-insensitive).
    keywords: &'static [&'static str],
    re: Regex,
    /// Capture group holding the secret value.
    group: usize,
    /// Minimum Shannon entropy (bits/char) of the value; 0 = none.
    min_entropy: f64,
    note: Option<&'static str>,
    /// Credential-name rules: reject filters apply, class from the name and the value's shape.
    generic: bool,
    classify: Option<Classify>,
    /// Extra check on the value (e.g. a Basic credential must decode to `user:password`).
    check: Option<fn(&str) -> bool>,
}

fn rule(kind: &'static str, class: SecretClass, confidence: Confidence, keywords: &'static [&'static str], re: &str) -> Rule {
    Rule {
        kind,
        class,
        confidence,
        keywords,
        re: Regex::new(re).unwrap_or_else(|e| panic!("{kind}: {e}")),
        group: 1,
        min_entropy: 0.0,
        note: None,
        generic: false,
        classify: None,
        check: None,
    }
}

impl Rule {
    fn entropy(mut self, e: f64) -> Self {
        self.min_entropy = e;
        self
    }
    fn note(mut self, n: &'static str) -> Self {
        self.note = Some(n);
        self
    }
    fn generic(mut self, classify: Classify) -> Self {
        self.generic = true;
        self.classify = Some(classify);
        self
    }
    fn check(mut self, f: fn(&str) -> bool) -> Self {
        self.check = Some(f);
        self
    }
}

/// `name = "value"`, `name: 'value'`, `"name": "value"`, `obj["name"] = "value"` with the
/// name matched by `name` (a regex fragment) and the value by `value`.
fn assign(name: &str, value: &str) -> String {
    format!(r#"(?i)["'\[]?[\w.$-]*?(?:{name})["']?\]?\s*[:=]\s*["'`]({value})["'`]"#)
}

const PUBLIC_GOOGLE: &str = "Google API key. Keys used in browser code (Maps, Firebase) are public by design: \
     report only if it is unrestricted (no HTTP-referrer / API restrictions) or enables a billable API";

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        // ── cloud and source hosting ────────────────────────────────────────────────
        rule("aws_access_key_id", Sensitive, High, &["akia", "asia", "abia", "acca"], r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
        rule("aws_secret_access_key", Sensitive, Medium, &["secret"],
             &assign(r"aws_?secret_?(?:access_?)?key|secret_?access_?key", r"[A-Za-z0-9/+]{40}")).entropy(3.5),
        rule("github_token", Sensitive, High, &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"], r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b"),
        rule("github_fine_grained_pat", Sensitive, High, &["github_pat_"], r"\b(github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b"),
        rule("gitlab_token", Sensitive, High, &["glpat-", "gldt-", "glrt-", "glptt-", "glft-", "glsoat-", "glimt-", "glcbt-", "gloas-", "glagent-"],
             r"\b((?:glpat|gldt|glrt|glptt|glft|glsoat|glimt|glcbt|gloas|glagent)-[0-9A-Za-z_\-]{20,})"),
        rule("digitalocean_token", Sensitive, High, &["dop_v1_", "doo_v1_", "dor_v1_"], r"\b(do[opr]_v1_[a-f0-9]{64})\b"),
        rule("azure_storage_key", Sensitive, High, &["accountkey="], r"(?i)AccountKey=([A-Za-z0-9+/]{86}==)"),
        rule("google_oauth_client_secret", Sensitive, High, &["gocspx-"], r"\b(GOCSPX-[A-Za-z0-9_\-]{28})"),
        // ── messaging, email, payments ──────────────────────────────────────────────
        rule("slack_token", Sensitive, High, &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe-"], r"\b(xox[abeprs]-[A-Za-z0-9-]{10,})"),
        rule("slack_app_token", Sensitive, High, &["xapp-"], r"\b(xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+)"),
        rule("slack_webhook", Sensitive, High, &["hooks.slack.com"], r"(https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_\-]{20,})"),
        rule("discord_webhook", Sensitive, High, &["discord"], r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{60,})"),
        rule("telegram_bot_token", Sensitive, High, &[":aa"], r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})\b"),
        rule("sendgrid_api_key", Sensitive, High, &["sg."], r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"),
        rule("mailgun_api_key", Sensitive, High, &["key-"], r"\b(key-[0-9a-f]{32})\b"),
        rule("mailgun_api_key", Sensitive, Medium, &["mailgun"], &assign(r"mailgun[\w.]*", r"[0-9a-f]{32}-[0-9a-f]{8}-[0-9a-f]{8}")),
        rule("twilio_api_key", Sensitive, High, &["sk"], r"\b(SK[0-9a-fA-F]{32})\b").entropy(3.0),
        rule("twilio_auth_token", Sensitive, Medium, &["twilio"], &assign(r"twilio[\w.]*(?:auth_?)?token", r"[0-9a-f]{32}")),
        rule("stripe_secret_key", Sensitive, High, &["sk_live_", "rk_live_"], r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"),
        rule("stripe_test_secret_key", Sensitive, Medium, &["sk_test_", "rk_test_"], r"\b((?:sk|rk)_test_[A-Za-z0-9]{20,})\b")
            .note("Stripe test-mode secret key: no access to live data, but should not ship in client code"),
        rule("shopify_token", Sensitive, High, &["shpat_", "shpca_", "shppa_", "shpss_"], r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"),
        rule("square_token", Sensitive, High, &["eaaa", "sq0csp-"], r"\b(EAAA[A-Za-z0-9_\-]{60}|sq0csp-[A-Za-z0-9_\-]{43})\b"),
        // ── developer platforms and AI APIs ─────────────────────────────────────────
        rule("npm_token", Sensitive, High, &["npm_"], r"\b(npm_[A-Za-z0-9]{36})\b"),
        rule("openai_api_key", Sensitive, High, &["sk-proj-", "sk-svcacct-", "sk-admin-", "t3blbkfj"],
             r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})"),
        rule("anthropic_api_key", Sensitive, High, &["sk-ant-"], r"\b(sk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{80,})"),
        rule("huggingface_token", Sensitive, High, &["hf_"], r"\b(hf_[A-Za-z0-9]{34,40})\b"),
        rule("postman_api_key", Sensitive, High, &["pmak-"], r"\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\b"),
        rule("linear_api_key", Sensitive, High, &["lin_api_"], r"\b(lin_api_[A-Za-z0-9]{40})\b"),
        rule("notion_token", Sensitive, High, &["ntn_"], r"\b(ntn_[A-Za-z0-9]{46})\b"),
        rule("mapbox_secret_token", Sensitive, High, &["sk.ey"], r"\b(sk\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"),
        // ── keys and tokens identified by structure ─────────────────────────────────
        // Key material must follow: UI placeholders ("Begins with -----BEGIN RSA PRIVATE
        // KEY-----") are not keys. Newlines may be real or escaped (`\n` in a JS string).
        Rule {
            group: 0,
            ..rule("private_key", Sensitive, High, &["private key-----"],
                   r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----(?:\\[rn]|\s)+([A-Za-z0-9+/=]{40,})")
        },
        rule("jwt", Unknown, Medium, &["eyj"], r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"),
        rule("basic_auth", Sensitive, High, &["basic"], r"\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})").check(decodes_to_credential),
        rule("bearer_token", Sensitive, Medium, &["bearer"], r"\bBearer\s+([A-Za-z0-9\-._~+/]{20,}=*)").entropy(3.0),
        rule("credential_url", Sensitive, High, &["://"],
             r#"\b[a-z][a-z0-9+.\-]{1,20}://[^\s:@/"'`]{1,64}:([^\s:@/"'`]{3,128})@[A-Za-z0-9.\-]+"#).check(not_placeholder),
        // ── public by design (vendor documentation says these are meant for browsers) ─
        rule("google_api_key", Public, High, &["aiza"], r"\b(AIza[0-9A-Za-z_\-]{35})").note(PUBLIC_GOOGLE),
        rule("stripe_publishable_key", Public, High, &["pk_live_", "pk_test_"], r"\b(pk_(?:live|test)_[A-Za-z0-9]{20,})\b")
            .note("Stripe publishable key: public by design"),
        rule("mapbox_public_token", Public, High, &["pk.ey"], r"\b(pk\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})")
            .note("Mapbox public token: public by design; check its URL restrictions"),
        rule("sentry_dsn", Public, High, &["sentry", "ingest"], r"(https://[0-9a-f]{32}@[A-Za-z0-9.\-]+\.(?:ingest\.)?sentry\.io/\d+|https://[0-9a-f]{32}@o\d+\.ingest\.[a-z.]+/\d+)")
            .note("Sentry DSN: public by design (lets clients send events only)"),
        rule("recaptcha_site_key", Public, High, &["sitekey", "recaptcha", "render="],
             r#"(?i)(?:site_?key|data-sitekey|render=|grecaptcha\.\w+\(\s*)["'=:\s]*(6L[0-9A-Za-z_\-]{38})"#)
            .note("reCAPTCHA site key: public by design"),
        rule("recaptcha_secret_key", Sensitive, High, &["secret"], &assign(r"recaptcha_?secret|secret_?key", r"6L[0-9A-Za-z_\-]{38}")),
        rule("google_oauth_client_id", Public, High, &["googleusercontent"], r"\b(\d{6,}-[a-z0-9]{32}\.apps\.googleusercontent\.com)")
            .note("Google OAuth client ID: public by design"),
        rule("algolia_search_key", Public, Medium, &["algolia", "search"],
             r#"(?i)(?:algoliasearch\(\s*["'][A-Z0-9]{8,12}["']\s*,\s*|search_?(?:only_?)?api_?key["']?\s*[:=]\s*)["']([a-f0-9]{32})["']"#)
            .note("Algolia search-only key: public by design (an admin key would be critical)"),
        rule("posthog_project_key", Public, High, &["phc_"], r"\b(phc_[A-Za-z0-9]{39,45})\b").note("PostHog project key: public by design"),
        rule("datadog_client_token", Public, Medium, &["clienttoken", "pub"], &assign(r"client_?token", r"pub[a-f0-9]{32}"))
            .note("Datadog browser client token: public by design"),
        rule("google_analytics_id", Public, High, &["gtag", "measurementid"],
             r#"(?i)(?:gtag\(\s*["']config["']\s*,\s*|measurement_?id["']?\s*[:=]\s*)["'](G-[A-Z0-9]{6,12})["']"#)
            .note("Google Analytics measurement ID: a public identifier"),
        rule("segment_write_key", Public, Medium, &["analytics.load"], r#"analytics\.load\(\s*["']([A-Za-z0-9]{20,40})["']"#)
            .note("Segment write key: public by design for browser sources"),
        rule("jwplayer_key", Public, Medium, &["jwplayer"], r#"jwplayer\.key\s*=\s*["']([A-Za-z0-9+/=]{20,})["']"#)
            .note("JW Player licence key: public by design"),
        // ── generic: a credential-named variable, property, header or URL parameter ──
        // `apiKey: "…"`, `config.app.mapsDeveloperKey = '…'`, `headers['X-MAPS-DeveloperKey']
        // = '…'`, `"Ocp-Apim-Subscription-Key": "…"`. A bare `key` (React list keys, player
        // licence keys) is deliberately not enough.
        rule("generic_secret", Sensitive, Low,
             &["key", "token", "secret", "password", "passwd"],
             &format!(
                 r#"(?i)["'\[]?([\w.$-]*?(?:(?:api|developer|dev|app|client|subscription|access|auth|secret|private|master|service|consumer|bearer|admin|signing|encryption)[_-]?(?:key|token|secret)|password|passwd))["']?\]?\s*[:=]\s*["'`]({})["'`]"#,
                 r"[A-Za-z0-9_\-+/=.]{16,128}"
             ))
            .entropy(3.5)
            .generic(class_from_name),
        rule("url_secret_param", Sensitive, Low, &["key=", "token=", "secret="],
             r#"(?i)[?&](api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|secret|token|key)=([A-Za-z0-9_\-.~]{16,128})"#)
            .entropy(3.5)
            .generic(class_from_name),
    ]
    .into_iter()
    .map(|r| if r.generic { Rule { group: 2, ..r } } else { r })
    .collect()
});

static PREFILTER: LazyLock<(AhoCorasick, Vec<&'static str>)> = LazyLock::new(|| {
    let mut words: Vec<&'static str> = RULES.iter().flat_map(|r| r.keywords.iter().copied()).collect();
    words.sort_unstable();
    words.dedup();
    let ac = AhoCorasick::builder().ascii_case_insensitive(true).build(&words).expect("keyword automaton");
    (ac, words)
});

/// The credential name decides: a secret/password/private/token name is sensitive; a plain
/// "api key"-style name of no known provider is ambiguous in browser code.
///
/// A value shaped like a UUID or a bare hash is common for non-secrets (request IDs, cache
/// keys, content hashes), so it is kept only when the name ties it to a specific provider
/// (`herokuApiKey`, `mapsDeveloperKey`, `Ocp-Apim-Subscription-Key`) — the provider-proximity
/// idea — and then as unknown.
fn class_from_name(caps: &regex::Captures) -> Option<SecretClass> {
    let name = caps.get(1).map_or("", |m| m.as_str());
    let value = caps.get(2).map_or("", |m| m.as_str());
    if is_uuid(value) || is_bare_hash(value) {
        return names_a_provider(name).then_some(Unknown);
    }
    let lower = name.to_ascii_lowercase();
    let strong = ["secret", "password", "passwd", "private", "master", "signing", "encryption", "admin", "service"];
    let tail = lower.rsplit(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or("");
    let token = tail.ends_with("token") && !tail.starts_with("dev") && !tail.starts_with("app");
    Some(if strong.iter().any(|s| tail.contains(s)) || token { Sensitive } else { Unknown })
}

/// Words that say "this is a credential" or locate it in code, but name no provider.
const NON_PROVIDER: &[&str] = &[
    "api", "apis", "app", "apps", "application", "client", "clients", "access", "auth", "authorization", "dev",
    "developer", "subscription", "service", "services", "secret", "secrets", "private", "public", "x", "key", "keys",
    "token", "tokens", "master", "admin", "bearer", "consumer", "signing", "encryption", "password", "passwd", "pwd",
    "config", "cfg", "conf", "configuration", "settings", "options", "opts", "env", "process", "window", "global",
    "globals", "default", "defaults", "headers", "header", "common", "http", "https", "request", "req", "data",
    "params", "param", "this", "self", "my", "the", "prod", "production", "staging", "live", "test", "value",
    "values", "session", "cache", "id", "user", "credentials", "creds", "init", "settings", "constants", "const",
    "module", "exports", "props", "state", "store", "vue", "react", "next", "vite", "import", "meta",
];

/// Splits `config.app.mapsDeveloperKey` / `X-MAPS-DeveloperKey` into words and checks that
/// one of them (3+ letters) is not a generic credential or code-location word.
fn names_a_provider(name: &str) -> bool {
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() {
            words.push(std::mem::take(&mut cur));
            prev_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_lower {
            words.push(std::mem::take(&mut cur));
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        cur.push(c.to_ascii_lowercase());
    }
    words.push(cur);
    words.iter().any(|w| w.len() >= 3 && w.bytes().all(|b| b.is_ascii_alphabetic()) && !NON_PROVIDER.contains(&w.as_str()))
}

fn is_uuid(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { *c == b'-' } else { c.is_ascii_hexdigit() })
}

fn is_bare_hash(v: &str) -> bool {
    matches!(v.len(), 32 | 40 | 64 | 128) && v.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Reject filters for the generic rules: values that are evidently not credentials.
fn rejected(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
    // paths, URLs, names without digits (`access_graph_authorized_key`)
    if v.starts_with('/') || v.contains("://") || !v.bytes().any(|b| b.is_ascii_digit()) {
        return true;
    }
    // template placeholders and placeholder words
    if ["${", "{{", "%s", "<", ">"].iter().any(|t| v.contains(t)) {
        return true;
    }
    const PLACEHOLDER: [&str; 14] = [
        "xxxx", "your_", "your-", "yourkey", "example", "sample", "dummy", "placeholder", "changeme", "change_me",
        "insert", "replace", "redacted", "0000000000",
    ];
    if PLACEHOLDER.iter().any(|p| lower.contains(p)) {
        return true;
    }
    // Subresource Integrity values are hashes of files
    if ["sha256-", "sha384-", "sha512-"].iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    // CSS-module class names: `Button_primary__a1B2c`
    if let Some((left, right)) = v.split_once("__") {
        if left.contains('_') && left.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && right.len() <= 12 {
            return true;
        }
    }
    if WORDS.iter().any(|w| lower.contains(w)) {
        return true;
    }
    repetitive(v)
}

/// Ordinary words that random keys do not contain (written for JSIntel; 5+ letters so that
/// random strings rarely contain one by chance).
const WORDS: &[&str] = &[
    "about", "access", "account", "action", "active", "address", "admin", "after", "alert", "allow", "angular", "apple",
    "array", "async", "audio", "author", "backend", "basic", "before", "begin", "black", "block", "board", "border",
    "bottom", "browser", "buffer", "build", "button", "cache", "callback", "cancel", "change", "channel", "check",
    "child", "class", "clear", "click", "client", "close", "color", "column", "command", "common", "component",
    "config", "confirm", "connect", "console", "constant", "content", "context", "control", "cookie", "count",
    "create", "current", "custom", "dashboard", "default", "delete", "description", "design", "detail", "development",
    "device", "dialog", "disable", "display", "document", "domain", "download", "dropdown", "element", "email",
    "empty", "enable", "error", "event", "expire", "export", "false", "feature", "field", "filter", "first", "footer",
    "format", "frame", "function", "group", "handle", "header", "height", "hello", "hidden", "history", "image",
    "import", "index", "input", "insert", "label", "language", "layout", "length", "level", "light", "limit", "links",
    "listen", "loader", "loading", "local", "location", "login", "logout", "manager", "message", "method", "mobile",
    "modal", "model", "module", "mount", "number", "object", "option", "order", "output", "owner", "padding", "params",
    "parent", "password", "payment", "pending", "phone", "plugin", "position", "primary", "private", "process",
    "product", "profile", "project", "promise", "property", "provider", "public", "query", "random", "react", "ready",
    "record", "redirect", "refresh", "register", "release", "remove", "render", "request", "reset", "resource",
    "response", "result", "return", "route", "router", "sample", "schema", "screen", "script", "search", "secret",
    "section", "select", "server", "service", "session", "settings", "share", "short", "should", "show", "signin",
    "signup", "simple", "source", "staging", "start", "state", "status", "storage", "store", "string", "style",
    "submit", "success", "support", "switch", "system", "table", "target", "template", "testing", "thread", "title",
    "toggle", "token", "total", "track", "update", "upload", "username", "version",
    "video", "visible", "warning", "where", "white", "width", "window", "world", "wrapper", "write",
];

/// A run like `aaaaaaaa1`, `12345678abcd`, `abcabcabc1`: few distinct characters, or mostly a
/// single ascending sequence.
fn repetitive(v: &str) -> bool {
    let b = v.as_bytes();
    let distinct: HashSet<u8> = b.iter().copied().collect();
    if distinct.len() * 4 < b.len().min(32) {
        return true;
    }
    let steps = b.windows(2).filter(|w| w[1] == w[0].wrapping_add(1)).count();
    steps * 2 > b.len()
}

/// The longest alphanumeric run (a token's random part, after its prefix) is repetitive.
fn placeholder_like(v: &str) -> bool {
    let run = v.split(|c: char| !c.is_ascii_alphanumeric()).max_by_key(|r| r.len()).unwrap_or("");
    run.len() >= 12 && repetitive(run)
}

fn decodes_to_credential(v: &str) -> bool {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(v)
        .ok()
        .and_then(|d| String::from_utf8(d).ok())
        .is_some_and(|s| matches!(s.split_once(':'), Some((u, p)) if !u.is_empty() && p.len() >= 3 && s.chars().all(|c| !c.is_control())))
}

fn not_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    !["password", "pass", "passwd", "pwd", "secret", "changeme", "xxxx", "****", "${", "{{", "<"].iter().any(|p| l == *p || l.contains("${") || l.contains("{{") || l.starts_with('<'))
}

fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

pub fn redact(v: &str) -> String {
    let chars: Vec<char> = v.chars().collect();
    if chars.len() <= 12 {
        return "****".into();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

/// What a JWT is, from its (unverified) payload: class, and a note with the Supabase key type,
/// issuer and expiry. Never includes the token or the subject.
fn jwt_info(token: &str) -> (SecretClass, Option<String>) {
    use base64::Engine;
    let Some(claims) = token
        .split('.')
        .nth(1)
        .and_then(|p| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(p.trim_end_matches('=')).ok())
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
    else {
        return (Unknown, None);
    };
    let s = |k: &str| claims.get(k).and_then(|v| v.as_str()).map(str::to_string);
    let (iss, role) = (s("iss").unwrap_or_default(), s("role").unwrap_or_default());
    let mut parts: Vec<String> = Vec::new();
    let mut class = Unknown;
    if iss.contains("supabase") {
        parts.push(match role.as_str() {
            "service_role" => {
                class = Sensitive;
                "Supabase SERVICE ROLE key: bypasses Row Level Security, full database access (critical)".into()
            }
            "anon" => {
                class = Public;
                "Supabase anon key: public by design; safe only if Row Level Security is enabled on every table".into()
            }
            r => format!("Supabase key, role={r}"),
        });
        if let Some(r) = s("ref") {
            parts.push(format!("project {r}"));
        }
    } else {
        if !iss.is_empty() {
            parts.push(format!("iss={iss}"));
        }
        if !role.is_empty() {
            parts.push(format!("role={role}"));
        }
    }
    if let Some(exp) = claims.get("exp").and_then(|v| v.as_i64()) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let days = (exp - now) / 86_400;
        parts.push(if exp < now { format!("expired {} days ago", -days) } else { format!("expires in {days} days") });
    }
    (class, (!parts.is_empty()).then(|| format!("JWT: {}", parts.join("; "))))
}

/// Bytes scanned around a keyword hit: the credential name or provider keyword sits before the
/// value or inside it, and no value is longer than a few hundred bytes.
const WINDOW_BEFORE: usize = 256;
const WINDOW_AFTER: usize = 640;

/// Merged windows around `hits`, on char boundaries.
fn windows(src: &str, hits: &mut [usize]) -> Vec<(usize, usize)> {
    hits.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for &h in hits.iter() {
        let mut s = h.saturating_sub(WINDOW_BEFORE);
        let mut e = (h + WINDOW_AFTER).min(src.len());
        while !src.is_char_boundary(s) {
            s -= 1;
        }
        while !src.is_char_boundary(e) {
            e += 1;
        }
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

pub fn find(src: &str, lines: &LineIndex, show: bool) -> Vec<Secret> {
    // One pass of the keyword automaton gives every keyword's positions; each rule then scans
    // only windows around its own keywords.
    let (ac, words) = &*PREFILTER;
    let mut hits: Vec<Vec<usize>> = vec![Vec::new(); words.len()];
    for m in ac.find_overlapping_iter(src) {
        hits[m.pattern().as_usize()].push(m.start());
    }
    let mut out = Vec::new();
    // Earlier (more specific) rules claim a value's position first.
    let mut claimed: Vec<(usize, usize)> = Vec::new();
    // One finding per distinct value per file (a key set in 25 request helpers is one key).
    let mut values: HashSet<&str> = HashSet::new();
    for rule in RULES.iter() {
        let mut positions: Vec<usize> = rule
            .keywords
            .iter()
            .filter_map(|k| words.binary_search(k).ok())
            .flat_map(|i| hits[i].iter().copied())
            .collect();
        if positions.is_empty() {
            continue;
        }
        for (base, end) in windows(src, &mut positions) {
            for caps in rule.re.captures_iter(&src[base..end]) {
                let Some(m) = caps.get(rule.group) else { continue };
                let (start, stop) = (base + m.start(), base + m.end());
                let value = &src[start..stop];
                if rule.min_entropy > 0.0 && entropy(value) < rule.min_entropy {
                    continue;
                }
                if rule.generic && rejected(value) {
                    continue;
                }
                // Documentation placeholders in a provider's format (`ghp_xxxx…xxxx`,
                // `sk_live_0000…`): the random part of a real token is never repetitive.
                if placeholder_like(value) {
                    continue;
                }
                if rule.check.is_some_and(|f| !f(value)) {
                    continue;
                }
                if claimed.iter().any(|&(s, e)| start < e && s < stop) || values.contains(value) {
                    continue;
                }
                let (class, note) = match (rule.kind, rule.classify) {
                    ("jwt", _) => jwt_info(value),
                    (_, Some(f)) => match f(&caps) {
                        Some(c) => (c, None),
                        None => continue,
                    },
                    _ => (rule.class, rule.note.map(str::to_string)),
                };
                claimed.push((start, stop));
                values.insert(value);
                out.push(Secret {
                    kind: rule.kind.to_string(),
                    value: if show { value.to_string() } else { redact(value) },
                    location: lines.locate(start as u32),
                    note,
                    class,
                    confidence: rule.confidence,
                });
            }
        }
    }
    out.sort_by_key(|s| (s.location.line, s.location.column));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<(String, SecretClass)> {
        find(src, &LineIndex::new(src), false).into_iter().map(|s| (s.kind, s.class)).collect()
    }

    /// Every provider rule finds its documented format and nothing in look-alikes.
    /// (Values are synthetic; they follow the documented shape only.)
    #[test]
    fn rule_examples() {
        let positives: &[(&str, &str, SecretClass)] = &[
            ("aws_access_key_id", r#"k = "AKIAIOSFODNN7EXAMPLE""#, Sensitive),
            ("aws_secret_access_key", r#"secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKE""#, Sensitive),
            ("github_token", r#"t = "ghp_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5""#, Sensitive),
            ("github_fine_grained_pat", r#"t = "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""#, Sensitive),
            ("gitlab_token", r#"t = "glpat-Ab3De5Fg7Hi9Jk1Lm3No""#, Sensitive),
            ("digitalocean_token", r#"t = "dop_v1_9f3a1c7e52b04d8e6a19c3f07b2d58e4a6c1f9b37d20e5a84c6b1f3d97e02a5c""#, Sensitive),
            ("google_oauth_client_secret", r#"s = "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""#, Sensitive),
            ("slack_token", r#"t = "xoxb-1234567890-abcdefghij""#, Sensitive),
            ("slack_webhook", r#"u = "https://hooks.slack.com/services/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""#, Sensitive),
            ("sendgrid_api_key", &format!(r#"k = "SG.{}.{}""#, "a1B2c3D4e5F6g7H8i9J0kL", "M1n2O3p4Q5r6S7t8U9v0W1x2Y3z4A5b6C7d8E9f0G1h"), Sensitive),
            ("mailgun_api_key", r#"k = "key-2b92bcd013e7b2fad6e57dd6d987df49""#, Sensitive),
            ("twilio_api_key", r#"k = "SK9fc3b484a2c5dde94a6800cd4d490119""#, Sensitive),
            ("stripe_secret_key", r#"k = "sk_live_51HxQ2bAbCdEfGh1234567890""#, Sensitive),
            ("npm_token", r#"t = "npm_aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5""#, Sensitive),
            ("anthropic_api_key", &format!(r#"k = "sk-ant-api03-{}""#, "Ab3De5Fg7H".repeat(9)), Sensitive),
            ("basic_auth", r#"h = {Authorization: "Basic c3ZjLWFiY2RlOnMzY3IzdFBhc3N3MHJk"}"#, Sensitive),
            ("bearer_token", r#"h = {Authorization: "Bearer Zx8Qw2Er4Ty6Ui8Op0As2Df4Gh6Jk8L""#, Sensitive),
            ("credential_url", r#"db = "postgres://app:S3cr3tPw0rd@db.internal:5432/app""#, Sensitive),
            ("google_api_key", r#"loadJS("https://maps.googleapis.com/maps/api/js?key=AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q")"#, Public),
            ("stripe_publishable_key", r#"k = "pk_live_51HxQ2bAbCdEfGh1234567890""#, Public),
            ("sentry_dsn", r#"dsn: "https://3011045eb72068f046351c7667a7038a@o12345.ingest.sentry.io/678""#, Public),
            ("recaptcha_site_key", r#"<div data-sitekey="6LcAbCdEfGhIjKlMnOpQrStUvWxYz0123456789A">"#, Public),
            ("google_oauth_client_id", r#"clientId: "480215379614-k7q2pz9lm4rt8wv1ny6hs3cx5bd0fj2a.apps.googleusercontent.com""#, Public),
            ("algolia_search_key", r#"algoliasearch("ABCDEF1234", "7d1ad959d3d1cdf0ac445bfc2a6f1e77")"#, Public),
            ("posthog_project_key", r#"posthog.init("phc_Ab3De5Fg7Hi9Jk1Lm3No5Pq7Rs9Tu1Vw3Xy5Za7Bc9D")"#, Public),
            ("jwplayer_key", r#"jwplayer.key="aUHwq2Wb3mE9xR4tY7uI1oP5aS8dF0gH2jK4lZ6xC8vB0nM=""#, Public),
            ("generic_secret", r#"cfg = {clientSecret: "x9F2kLq8ZpR4vT7wB1nM"}"#, Sensitive),
            ("generic_secret", r#"cfg = {apiKey: "x9F2kLq8ZpR4vT7wB1nM"}"#, Unknown),
            ("url_secret_param", r#"fetch("https://api.example.test/data?api_key=Zx8Qw2Er4Ty6Ui8Op0As2Df4Gh6Jk8Lz0Xc2Vb4N")"#, Unknown),
        ];
        for (kind, src, class) in positives {
            let got = kinds(src);
            assert!(got.iter().any(|(k, c)| k == kind && c == class), "{kind}: expected ({kind}, {class:?}) in {got:?} for {src}");
        }
    }

    #[test]
    fn look_alikes_are_not_secrets() {
        let negatives = [
            r#"{placeholder: "Begins with -----BEGIN RSA PRIVATE KEY-----", onChange: f}"#,
            r#"get cmcApiToken() { return "/copilot/agent-sessions/cmc-api-token" }"#,
            r#"e.AccessGraphSecretAuthorizedKey="access_graph_authorized_key"; const t = {authToken: "currentSessionAuthToken"};"#,
            r#"password: "aaaaaaaaaaaaaaaaaaaa""#,
            r#"apiKey: "YOUR_API_KEY_1234567890""#,
            r#"apiKey: "${process.env.API_KEY_123}""#,
            r#"apiKey: "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC""#,
            r#"accessToken: "Button_primary__a1B2c3""#,
            r#"apiKey: "abcdefghij1234567890""#,
            r#"h = "Basic realm=\"x\"""#,
            r#"db = "postgres://user:${PASSWORD}@localhost/db""#,
            r#"return I(A,{key:"a5a7ef2a1a519d81e1b2d8b7d58bbc1e9a3df255"});"#,
            r#"fetch("/search?key=" + q + "&token=" + t);"#,
            r#"input.placeholder = "e.g. ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";"#,
            r#"var k = "sk_live_000000000000000000000000";"#,
        ];
        for src in negatives {
            assert!(kinds(src).is_empty(), "{src} -> {:?}", kinds(src));
        }
    }

    /// UUID- or hash-shaped values count only when the name ties them to a provider.
    #[test]
    fn ambiguous_shapes_need_a_provider_name() {
        assert_eq!(kinds(r#"herokuApiKey: "3f2b8c1e-9d4a-4f6b-8e2c-1a7d5b9c0e4f""#), [("generic_secret".into(), Unknown)]);
        assert_eq!(kinds(r#"{"Ocp-Apim-Subscription-Key": "9f8e7d6c5b4a39281706f5e4d3c2b1a0"}"#), [("generic_secret".into(), Unknown)]);
        for src in [
            r#"clientSecret: "3f2b8c1e-9d4a-4f6b-8e2c-1a7d5b9c0e4f""#,
            r#"headers.common["X-Service-Token"] = "9f8e7d6c5b4a39281706f5e4d3c2b1a0""#,
            r#"config.apiKey = "d1794a0c2e9b8f7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b""#,
            r#"fetch("https://svc.example.test/v2/data?api_key=3f2b8c1e-9d4a-4f6b-8e2c-1a7d5b9c0e4f")"#,
        ] {
            assert!(kinds(src).is_empty(), "{src} -> {:?}", kinds(src));
        }
    }

    #[test]
    fn values_with_words_are_not_keys() {
        assert!(kinds(r#"apiKey: "development1234567890x""#).is_empty());
        assert!(kinds(r#"accessToken: "refreshTokenValue2024abc""#).is_empty());
    }

    /// Scanning windows around keywords still find a key deep inside a large bundle, once.
    #[test]
    fn keys_far_into_large_files() {
        let filler = "var a=1;".repeat(200_000);
        let src = format!("{filler}\nconst k = \"AKIAIOSFODNN7EXAMPLE\";\n{filler}apiKey: \"x9F2kLq8ZpR4vT7wB1nM\"\n");
        assert_eq!(kinds(&src), [("aws_access_key_id".into(), Sensitive), ("generic_secret".into(), Unknown)]);
    }

    #[test]
    fn header_config_and_url_credentials() {
        let src = r#"
            config.app.mapsDeveloperKey = 'k3J9xQ2mV7pL1zR8tY4wN6bC0dF5hG2a';
            $http.defaults.headers.common['X-MAPS-DeveloperKey'] = 'k3J9xQ2mV7pL1zR8tY4wN6bC0dF5hG2b';
            const h = {"Ocp-Apim-Subscription-Key": "9f8e7d6c5b4a39281706f5e4d3c2b1a0"};
            // const url = "https://api.nasa.gov/planetary/apod?api_key=Zx8Qw2Er4Ty6Ui8Op0As2Df4Gh6Jk8Lz0Xc2Vb4N";
        "#;
        let found = find(src, &LineIndex::new(src), false);
        let got: Vec<_> = found.iter().map(|s| (s.kind.as_str(), s.location.line, s.confidence)).collect();
        assert_eq!(got, [("generic_secret", 2, Low), ("generic_secret", 3, Low), ("generic_secret", 4, Low), ("url_secret_param", 5, Low)], "{found:?}");
        // The same value used again later is reported once.
        let twice = format!("{src}\nconfig.app.mapsDeveloperKey = 'k3J9xQ2mV7pL1zR8tY4wN6bC0dF5hG2a';");
        assert_eq!(find(&twice, &LineIndex::new(&twice), false).len(), found.len());
    }

    #[test]
    fn private_key_needs_key_material() {
        let src = r#"
            {privateKeyBeginsWith: "-----BEGIN RSA PRIVATE KEY-----"}
            const real = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n-----END RSA PRIVATE KEY-----";
        "#;
        let found = find(src, &LineIndex::new(src), false);
        assert_eq!(found.iter().map(|s| (s.kind.as_str(), s.location.line)).collect::<Vec<_>>(), [("private_key", 3)], "{found:?}");
    }

    fn jwt(claims: &str) -> String {
        use base64::Engine;
        let e = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        format!("{}.{}.{}", e(r#"{"alg":"HS256","typ":"JWT"}"#), e(claims), "sIgNaTuRee5a551e1e91397a7")
    }

    #[test]
    fn jwt_claims_explain_and_classify_the_token() {
        let anon = jwt(r#"{"iss":"supabase","ref":"abcdefghijklmnop","role":"anon","iat":1764000000,"exp":2079360000}"#);
        let service = jwt(r#"{"iss":"supabase","ref":"abcdefghijklmnop","role":"service_role","exp":2079360000}"#);
        let old = jwt(r#"{"iss":"https://auth.example.com","sub":"user-42","exp":1500000000}"#);
        let src = format!("const a = \"{anon}\";\nconst b = \"{service}\";\nconst c = \"{old}\";");
        let found = find(&src, &LineIndex::new(&src), false);
        let notes: Vec<_> = found.iter().map(|s| s.note.clone().unwrap_or_default()).collect();
        assert!(notes[0].contains("Supabase anon key") && notes[0].contains("project abcdefghijklmnop"), "{notes:?}");
        assert!(notes[1].contains("SERVICE ROLE") && notes[1].contains("critical"), "{notes:?}");
        assert!(notes[2].contains("iss=https://auth.example.com") && notes[2].contains("expired"), "{notes:?}");
        assert!(notes.iter().all(|n| !n.contains("user-42")), "the subject is never shown");
        assert_eq!(found.iter().map(|s| s.class).collect::<Vec<_>>(), [Public, Sensitive, Unknown]);
    }

    #[test]
    fn google_keys_are_public_with_a_note() {
        let src = r#"loadJS("https://maps.googleapis.com/maps/api/js?key=AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q")"#;
        let found = find(src, &LineIndex::new(src), false);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].kind.as_str(), found[0].class), ("google_api_key", Public));
        assert!(found[0].note.as_deref().is_some_and(|n| n.contains("public by design")));
    }

    #[test]
    fn values_are_redacted_unless_asked() {
        let src = r#"const k = "AKIAIOSFODNN7EXAMPLE";"#;
        assert!(find(src, &LineIndex::new(src), false).iter().all(|s| !s.value.contains("IOSFODNN7")));
        assert!(find(src, &LineIndex::new(src), true).iter().any(|s| s.value == "AKIAIOSFODNN7EXAMPLE"));
    }
}
