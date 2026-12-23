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
use SecretClass::{Example, Public, Sensitive, Unknown};

/// Decides the class from the matched text when the format alone does not; `None` drops the
/// candidate (not enough evidence that it is a credential of any provider).
type Classify = fn(&regex::Captures) -> Option<SecretClass>;

struct Rule {
    kind: &'static str,
    class: SecretClass,
    confidence: Confidence,
    /// Lower-case; the rule runs only if one occurs in the file (case-insensitive).
    keywords: &'static [&'static str],
    /// Compiled on first use: most files trigger few rules, and compiling every pattern up
    /// front cost each process ~30 ms.
    re: std::sync::OnceLock<Regex>,
    pattern: String,
    /// Capture group holding the secret value.
    group: usize,
    /// Minimum Shannon entropy (bits/char) of the value; 0 = none.
    min_entropy: f64,
    /// The value's random part must look random for its length and alphabet
    /// (`randomness::random_like`), instead of a fixed entropy threshold.
    random: bool,
    note: Option<&'static str>,
    /// Credential-name rules: reject filters apply, class from the name and the value's shape.
    generic: bool,
    classify: Option<Classify>,
    /// Extra check on the value (e.g. a Basic credential must decode to `user:password`).
    check: Option<fn(&str) -> bool>,
    /// Generic rules: apply the reject filters for identifier-like values (off for passwords,
    /// whose own check is stricter about shape and looser about words).
    reject: bool,
    /// The provider's own documentation of the format (listed in `docs/secret-rules.md`).
    source: Option<&'static str>,
}

fn rule(kind: &'static str, class: SecretClass, confidence: Confidence, keywords: &'static [&'static str], re: &str) -> Rule {
    Rule {
        kind,
        class,
        confidence,
        keywords,
        re: std::sync::OnceLock::new(),
        pattern: re.to_string(),
        group: 1,
        min_entropy: 0.0,
        random: false,
        note: None,
        generic: false,
        classify: None,
        check: None,
        reject: true,
        source: None,
    }
}

impl Rule {
    fn regex(&self) -> &Regex {
        self.re.get_or_init(|| Regex::new(&self.pattern).unwrap_or_else(|e| panic!("{}: {e}", self.kind)))
    }
    fn entropy(mut self, e: f64) -> Self {
        self.min_entropy = e;
        self
    }
    fn random(mut self) -> Self {
        self.random = true;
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
    fn no_reject(mut self) -> Self {
        self.reject = false;
        self
    }
    fn source(mut self, url: &'static str) -> Self {
        self.source = Some(url);
        self
    }
}

/// `name = "value"`, `name: 'value'`, `"name": "value"`, `obj["name"] = "value"` with the
/// name matched by `name` (a regex fragment) and the value by `value`.
fn assign(name: &str, value: &str) -> String {
    format!(r#"(?i)["'\[]?[A-Za-z0-9_.$-]*?(?:{name})["']?\]?[ \t]*[:=][ \t]*["'`]({value})["'`]"#)
}

const PUBLIC_GOOGLE: &str = "Google API key. Keys used in browser code (Maps, Firebase) are public by design: \
     report only if it is unrestricted (no HTTP-referrer / API restrictions) or enables a billable API";

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    vec![
        // ── cloud and source hosting ────────────────────────────────────────────────
        rule("aws_access_key_id", Sensitive, High, &["akia", "asia", "abia", "acca"], r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
        rule("aws_secret_access_key", Sensitive, Medium, &["secret"],
             &assign(r"aws_?secret_?(?:access_?)?key|secret_?access_?key", r"[A-Za-z0-9/+]{40}")).random(),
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
        rule("twilio_api_key", Sensitive, High, &["sk"], r"\b(SK[0-9a-fA-F]{32})\b").random(),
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
        rule("stripe_webhook_secret", Sensitive, High, &["whsec_"], r"\b(whsec_[A-Za-z0-9+/=]{24,})"),
        rule("supabase_secret_key", Sensitive, High, &["sb_secret_"], r"\b(sb_secret_[A-Za-z0-9_\-]{20,})"),
        rule("discord_bot_token", Sensitive, High, &["discord"], r"\b([MNO][A-Za-z\d_\-]{23,25}\.[A-Za-z\d_\-]{6}\.[A-Za-z\d_\-]{27,38})\b"),
        // ── provider credentials recognised by their name (the format alone is too common) ──
        rule("datadog_api_key", Sensitive, Medium, &["datadog", "dd_api", "dd-api", "ddapi"],
             &assign(r"(?:datadog|dd)[\w.\-]*api[_-]?key", r"[a-f0-9]{32}")),
        rule("datadog_app_key", Sensitive, Medium, &["datadog", "dd_app", "dd-app", "ddapp"],
             &assign(r"(?:datadog|dd)[\w.\-]*app(?:lication)?[_-]?key", r"[a-f0-9]{40}")),
        rule("discord_bot_token", Sensitive, Medium, &["discord", "bottoken", "bot_token", "bot-token"],
             &assign(r"discord[\w.\-]*token|bot_?token", r"[A-Za-z\d_\-]{23,28}\.[A-Za-z\d_\-]{6}\.[A-Za-z\d_\-]{27,40}")),
        // The empirical `AA` after the colon is not part of Telegram's documented `id:secret`.
        rule("telegram_bot_token", Sensitive, Medium, &["telegram", "bottoken", "bot_token", "bot-token"],
             &assign(r"telegram[\w.\-]*|bot_?token", r"\d{8,10}:[A-Za-z0-9_\-]{35}")),
        rule("openai_api_key", Sensitive, Medium, &["openai"], &assign(r"openai[\w.\-]*(?:api_?)?key", r"sk-[A-Za-z0-9_\-]{20,}")),
        rule("twilio_auth_token", Sensitive, Medium, &["twilio"],
             &assign(r"twilio[\w.\-]*(?:auth_?)?(?:token|secret)", r"[0-9a-f]{32}")),
        // ── formats added in v0.3 (launch-fix step 2): each pattern is written by us from the
        //    provider's own documentation, recorded in `source` ──
        rule("doppler_token", Sensitive, High, &["dp.pt.", "dp.st.", "dp.sa."],
             r"\b(dp\.(?:pt|sa|st(?:\.[a-z0-9_\-]{2,35})?)\.[A-Za-z0-9]{40,44})\b")
            .random()
            .source("https://docs.doppler.com/reference/auth-token-formats"),
        rule("dynatrace_token", Sensitive, High, &["dt0"], r"\b(dt0[A-Za-z][0-9]{2}\.[A-Z0-9]{24}\.[A-Z0-9]{64})\b")
            .source("https://docs.dynatrace.com/docs/manage/identity-access-management/access-tokens-and-oauth-clients/access-tokens"),
        rule("newrelic_user_key", Sensitive, High, &["nrak-"], r"\b(NRAK-[A-Z0-9]{27})\b")
            .random()
            .source("https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/"),
        rule("newrelic_license_key", Sensitive, High, &["nral"], r"\b([A-Za-z0-9]{36}NRAL)\b")
            .random()
            .source("https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/"),
        rule("launchdarkly_sdk_key", Sensitive, High, &["sdk-"], r"\b(sdk-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b")
            .source("https://launchdarkly.com/docs/home/account/environment/keys"),
        rule("launchdarkly_mobile_key", Unknown, Medium, &["mob-"], r"\b(mob-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b")
            .note("LaunchDarkly mobile key: meant for mobile apps; in web code check which environment it opens")
            .source("https://launchdarkly.com/docs/home/account/environment/keys"),
        rule("grafana_service_account_token", Sensitive, High, &["glsa_"], r"\b(glsa_[A-Za-z0-9_]{32,64})\b")
            .random()
            .source("https://grafana.com/docs/grafana/latest/administration/service-accounts/migrate-api-keys/"),
        // A DER SubjectPublicKeyInfo for an RSA key starts with these fixed bytes (RFC 5280, RFC
        // 8017): the public half of a key pair (extension manifests, JWT verification).
        rule("rsa_public_key", Public, High, &["miibijanbgkqhki", "miicijanbgkqhki", "migfma0gcsqgsib3"],
             r"\b((?:MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A|MIICIjANBgkqhkiG9w0BAQEFAAOCAg8A|MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCB)[A-Za-z0-9+/]{100,}={0,2})")
            .note("RSA public key: public by definition")
            .source("https://www.rfc-editor.org/rfc/rfc5280"),
        rule("mpulse_api_key", Public, High, &["go-mpulse"], r"go-mpulse\.net/boomerang/([A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4})\b")
            .note("Akamai mPulse API key: public by design (in every page's beacon loader)")
            .source("https://techdocs.akamai.com/mpulse-boomerang/docs/implementation"),
        // ── formats added in v0.3 (parity pass): written by us from each provider's documentation ──
        rule("sentry_user_token", Sensitive, High, &["sntryu_"], r"\b(sntryu_[a-f0-9]{64})\b")
            .source("https://docs.sentry.io/security-legal-pii/security/token-formats/"),
        rule("sentry_org_token", Sensitive, High, &["sntrys_", "sntrym_"], r"\b(sntry[sm]_[A-Za-z0-9+/=]{20,}_[A-Za-z0-9+/]{43})")
            .source("https://docs.sentry.io/security-legal-pii/security/token-formats/"),
        rule("vault_token", Sensitive, High, &["hvs.", "hvb.", "hvr."], r"\b(hv[sbr]\.[A-Za-z0-9_\-]{24,})")
            .random()
            .source("https://developer.hashicorp.com/vault/docs/concepts/tokens"),
        rule("contentful_pat", Sensitive, High, &["cfpat-"], r"\b(CFPAT-[A-Za-z0-9_\-]{40,})")
            .random()
            .source("https://www.contentful.com/help/scim-faq/"),
        rule("mailchimp_api_key", Sensitive, High, &["-us"], r"\b([0-9a-f]{32}-us[0-9]{1,2})\b")
            .random()
            .source("https://mailchimp.com/developer/marketing/guides/marketing-api-conventions/"),
        rule("databricks_token", Sensitive, High, &["dapi"], r"\b(dapi[0-9a-f]{32}(?:-[0-9])?)\b")
            .random()
            .source("https://docs.databricks.com/aws/en/dev-tools/databricks-sql-cli"),
        rule("docker_hub_token", Sensitive, High, &["dckr_pat_", "dckr_oat_"], r"\b(dckr_(?:pat|oat)_[A-Za-z0-9_\-]{20,})")
            .random()
            .source("https://docs.docker.com/reference/api/ai-governance/latest"),
        rule("heroku_token", Sensitive, High, &["hrku-"], r"\b(HRKU-[A-Za-z0-9_\-]{36,60})\b")
            .random()
            .source("https://devcenter.heroku.com/articles/oauth"),
        rule("planetscale_token", Sensitive, High, &["pscale_"], r"\b(pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.\-]{32,})")
            .random()
            .source("https://planetscale.com/docs/postgres/connecting"),
        rule("square_access_token", Sensitive, High, &["sq0atp-"], r"\b(sq0atp-[A-Za-z0-9_\-]{22,})")
            .random()
            .source("https://developer.squareup.com/blog/oauth-with-php-part-two-refreshing-revoking-tokens/"),
        rule("flutterwave_secret_key", Sensitive, High, &["flwseck"], r"\b(FLWSECK(?:_TEST)?-[A-Za-z0-9]{32}-X)\b")
            .source("https://developer.flutterwave.com/docs/authentication"),
        rule("replicate_api_token", Sensitive, High, &["r8_"], r"\b(r8_[A-Za-z0-9]{37})\b")
            .random()
            .source("https://replicate.com/docs/topics/security/api-tokens"),
        rule("pulumi_access_token", Sensitive, High, &["pul-"], r"\b(pul-[A-Za-z0-9]{40})\b")
            .random()
            .source("https://www.pulumi.com/docs/reference/cloud-rest-api/personal-access-tokens/"),
        rule("groq_api_key", Sensitive, High, &["gsk_"], r"\b(gsk_[A-Za-z0-9]{48,56})\b")
            .random()
            .source("https://console.groq.com/docs/production-readiness/security-onboarding"),
        rule("square_application_id", Public, High, &["sq0idp-", "sq0idb-"], r"\b((?:sandbox-)?sq0id[pb]-[A-Za-z0-9_\-]{22})\b")
            .note("Square application (client) ID: a public identifier")
            .source("https://developer.squareup.com/reference/square/o-auth-api/obtain-token"),
        rule("flutterwave_public_key", Public, High, &["flwpubk"], r"\b(FLWPUBK(?:_TEST)?-[A-Za-z0-9]{32}-X)\b")
            .note("Flutterwave public key: meant for client-side code")
            .source("https://developer.flutterwave.com/docs/authentication"),
        rule("razorpay_key_id", Public, High, &["rzp_live_", "rzp_test_"], r"\b(rzp_(?:live|test)_(?:partner_|oauth_)?[A-Za-z0-9]{14,})\b")
            .note("Razorpay key ID: public by design (the Checkout `key`); the key secret must stay on the server")
            .source("https://razorpay.com/docs/payments/payment-gateway/web-integration/standard/integration-steps"),
        rule("adyen_client_key", Public, High, &["clientkey", "client_key"], &assign(r"client_?key", r"(?:live|test)_[A-Za-z0-9]{20,}"))
            .note("Adyen client key: public by design (client-side authentication only)")
            .source("https://docs.adyen.com/development-resources/client-side-authentication"),
        rule("braintree_tokenization_key", Public, High, &["production_", "sandbox_"], r#"["'`]((?:production|sandbox)_[a-z0-9]{8}_[a-z0-9]{16})["'`]"#)
            .note("Braintree tokenization key: reduced privilege, meant to ship with client code")
            .source("https://developer.paypal.com/braintree/docs/guides/authorization/tokenization-key/javascript/v3/"),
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
        // A raw token in an Authorization header or slot (no scheme word before it).
        rule("bearer_token", Sensitive, Medium, &["authorization"], &assign(r"authorization", r"[A-Za-z0-9\-._~+/]{20,}=*")).entropy(3.5),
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
        // `siteKey`, `RECAPTCHA_SITE_KEY`, `recaptchaKey`, `recaptcha_public_key`: one naming rule.
        rule("recaptcha_secret_key", Sensitive, High, &["secret"], &assign(r"recaptcha[_-]?secret(?:[_-]?key)?|secret[_-]?key", r"6L[0-9A-Za-z_\-]{38}")),
        rule("recaptcha_site_key", Public, High, &["sitekey", "site_key", "site-key", "recaptcha", "render="],
             r#"(?i)(?:recaptcha[_-]?(?:(?:site|public|enterprise|invisible|checkbox|score|v2|v3)[_-]?){0,4}key|site[_-]?key|data-sitekey|render=|grecaptcha\.\w+\(\s*)["'=:,\s]*(6L[0-9A-Za-z_\-]{38})"#)
            .note("reCAPTCHA site key: public by design"),
        // hCaptcha site keys are UUIDs (hCaptcha documentation); a UUID in a site-key slot.
        rule("hcaptcha_site_key", Public, High, &["sitekey", "site_key", "site-key", "hcaptcha"],
             r#"(?i)(?:hcaptcha[_-]?(?:site[_-]?)?key|site[_-]?key|data-sitekey)["']?\]?[ \t]*[:=]?[ \t]*["'`]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["'`]"#)
            .note("hCaptcha site key: public by design"),
        // Azure Application Insights: `InstrumentationKey=<uuid>;IngestionEndpoint=…` connection
        // strings and `instrumentationKey: "<uuid>"` (Microsoft documentation).
        rule("azure_appinsights_key", Public, High, &["instrumentationkey", "instrumentation_key"],
             r#"(?i)instrumentation_?key["']?\]?[ \t]*[:=][ \t]*["'`]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"#)
            .note("Azure Application Insights instrumentation key / connection string: public by design (lets clients send telemetry only)"),
        // MSAL: an application (client) ID next to a Microsoft identity platform authority.
        rule("msal_client_id", Public, Medium, &["login.microsoftonline", "b2clogin"],
             r#"(?i)client_?id["']?[ \t]*:[ \t]*["'`]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["'`][^{}]{0,300}?authority["']?[ \t]*:[ \t]*["'`]https://(?:login\.microsoftonline\.com|[a-z0-9-]+\.b2clogin\.com)"#)
            .note("Microsoft Entra (MSAL) application client ID: a public identifier"),
        rule("msal_client_id", Public, Medium, &["login.microsoftonline", "b2clogin"],
             r#"(?i)authority["']?[ \t]*:[ \t]*["'`]https://(?:login\.microsoftonline\.com|[a-z0-9-]+\.b2clogin\.com)[^{}]{0,300}?client_?id["']?[ \t]*:[ \t]*["'`]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["'`]"#)
            .note("Microsoft Entra (MSAL) application client ID: a public identifier"),
        rule("google_oauth_client_id", Public, High, &["googleusercontent"], r"\b(\d{6,}-[a-z0-9]{32}\.apps\.googleusercontent\.com)")
            .note("Google OAuth client ID: public by design"),
        rule("algolia_search_key", Public, Medium, &["algolia", "search"],
             r#"(?i)(?:algoliasearch\(\s*["'][A-Z0-9]{8,12}["']\s*,\s*|search_?(?:only_?)?api_?key["']?\s*[:=]\s*)["']([a-f0-9]{32})["']"#)
            .note("Algolia search-only key: public by design (an admin key would be critical)"),
        // An Algolia key under Algolia's own name. The search-only key is meant for browsers, the admin
        // key never is (Algolia documentation, "API keys"); the value does not tell them apart, so
        // only a name that says admin or write does.
        rule("algolia_admin_key", Sensitive, Medium, &["algolia"],
             &assign(r"algolia[\w.\-]*(?:admin|write)[\w.\-]*key", r"[a-f0-9]{32}"))
            .source("https://www.algolia.com/doc/guides/security/api-keys/"),
        rule("algolia_api_key", Unknown, Medium, &["algolia"],
             &assign(r"algolia[_-]?(?:api[_-]?)?key", r"[a-f0-9]{32}"))
            .note("Algolia API key: a search-only key is public by design, an admin key would be critical: verify which one it is")
            .source("https://www.algolia.com/doc/guides/security/api-keys/"),
        // Web Push: the application server (VAPID) public key is an uncompressed P-256 point
        // (65 bytes, base64url, starts with `B`) that every subscribing browser receives.
        rule("vapid_public_key", Public, High, &["vapid", "applicationserverkey", "application_server_key"],
             &assign(r"vapid[_-]?(?:public[_-]?)?key|application[_-]?server[_-]?key|vapid", r"B[A-Za-z0-9_\-]{86}"))
            .note("VAPID public key (Web Push application server key): public by design"),
        rule("posthog_project_key", Public, High, &["phc_"], r"\b(phc_[A-Za-z0-9]{39,45})\b").note("PostHog project key: public by design"),
        rule("supabase_publishable_key", Public, High, &["sb_publishable_"], r"\b(sb_publishable_[A-Za-z0-9_\-]{20,})")
            .note("Supabase publishable key: public by design (with Row Level Security)"),
        rule("algolia_search_key", Public, Medium, &["searchonly", "search_only", "searchkey", "search_key", "search-only"],
             &assign(r"search[_-]?only[_-]?(?:api[_-]?)?key|search[_-]?(?:api[_-]?)?key", r"[A-Za-z0-9]{32}"))
            .note("Algolia search-only key: public by design (an admin key would be critical)"),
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
        // Passwords: a password-named slot with a password-shaped value (symbols allowed).
        rule("password_literal", Sensitive, Medium, &["password", "passwd", "passphrase", "passcode", "pwd", "pass:", "pass=", "pass\"", "pass'", "pass ", "_pass", "-pass"],
             r#"(?i)(?:^|[ \t\r\n{,;(\[])["']?([A-Za-z0-9_.$-]*?(?:pass(?:word|wd|phrase|code)?|pwd)(?:[_-]?(?:value|val|str|string))?)["']?\]?[ \t]*[:=][ \t]*["'`]([^\s"'`]{5,128})["'`][ \t\r]*(?:[,;})\]\n]|$)"#)
            .generic(password_class)
            .no_reject(),
        rule("generic_secret", Sensitive, Low,
             &["key", "token", "secret", "password", "passwd", "credential"],
             &format!(
                 r#"(?i)["'\[]?([A-Za-z0-9_.$-]*?(?:(?:api|developer|dev|app|client|subscription|access|auth|secret|private|master|service|consumer|bearer|admin|signing|encryption)[_-]?(?:key|token|secret)|password|passwd|secret|token|credentials?)(?:[_-]?(?:value|val|str|string))?)["']?\]?[ \t]*[:=][ \t]*["'`]({})["'`]"#,
                 r"[A-Za-z0-9_\-+/=.]{16,128}"
             ))
            .random()
            .generic(class_from_name),
        // ── generic key rule (v0.3, replaces `high_entropy_string`): a key-like name — a bare or
        // qualified `key`/`keys`, a `…token`/`…secret` the credential-name rule above did not
        // take, a client or application id — holding a value that carries the evidence itself:
        // random for its length and alphabet (`randomness`), no words (word list, SCOWL-based
        // wordiness), not a digest, CSS class, translation or (outside a provider-named slot) an
        // id or bare hash. Key-named slots mostly hold React keys, message ids and storage keys:
        // the value decides. Reported as unknown, low confidence: a lead to verify.
        rule("generic_api_key", Unknown, Low, &["key", "token", "secret", "clientid", "client_id", "client-id", "appid", "app_id", "app-id", "applicationid"],
             r#"(?i)["'\[]?([A-Za-z0-9_.$-]*?(?:key(?:s|[_-]?lines?)?|token|secret|client[_-]?id|app(?:lication)?[_-]?id))["']?\]?[ \t]*[:=][ \t]*["'`]([^\s"'`]{16,256})["'`]"#)
            .random()
            .generic(generic_key_class)
            .note("random-looking value under a key-like name, in no known provider format: verify whether it is a credential"),
        // The project token an SDK is started with: `analytics.init({token: "<uuid>"})`. A UUID
        // under a bare `token` is usually an id; handed to `init` it is the SDK's key.
        rule("generic_api_key", Unknown, Low, &["init(", "init ("],
             r#"(?i)\.init\s*\(\s*\{[^{}]{0,200}?\b(token|(?:api|client|project|app|public)[_-]?(?:key|token))["']?\s*:\s*["'`]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["'`]"#)
            .generic(|_| Some(Unknown))
            .note("random-looking value under a key-like name, in no known provider format: verify whether it is a credential"),
        rule("url_secret_param", Sensitive, Low, &["key=", "token=", "secret="],
             r#"(?i)[?&](api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|secret|token|key)=([A-Za-z0-9_\-.~+/]{16,128}={0,2})"#)
            .random()
            .generic(class_from_name),
    ]
    .into_iter()
    .map(|r| if r.generic { Rule { group: 2, ..r } } else { r })
    .collect()
});

/// The rule table as documentation rows: (kind, class, note, source), one row per kind in rule order;
/// generic credential-name rules have no fixed class (`None`). `docs/secret-rules.md` is generated
/// from this and a test keeps the two in sync.
pub fn rule_table() -> Vec<SecretRuleRow> {
    let mut out: Vec<SecretRuleRow> = Vec::new();
    for r in RULES.iter() {
        if let Some(row) = out.iter_mut().find(|row| row.0 == r.kind) {
            if row.3.is_none() {
                row.3 = r.source;
            }
            continue;
        }
        let class = if r.generic || r.kind == "jwt" { None } else { Some(r.class) };
        out.push((r.kind, class, r.note, r.source));
    }
    out
}

/// (kind, class or `None` when decided by evidence, note, the provider documentation the format
/// was written from).
pub type SecretRuleRow = (&'static str, Option<SecretClass>, Option<&'static str>, Option<&'static str>);

static PREFILTER: LazyLock<(AhoCorasick, Vec<&'static str>)> = LazyLock::new(|| {
    let mut words: Vec<&'static str> = RULES.iter().flat_map(|r| r.keywords.iter().copied()).collect();
    words.sort_unstable();
    words.dedup();
    let ac = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .kind(Some(aho_corasick::AhoCorasickKind::DFA))
        .build(&words)
        .expect("keyword automaton");
    (ac, words)
});

/// The credential name decides: a secret/password/private/token name is sensitive; a plain
/// "api key"-style name of no known provider is ambiguous in browser code.
///
/// A slot whose name says it holds something meant for browsers, so the value is an identifier and
/// not a lead: an OAuth client or application id (RFC 6749 section 2.2: "the client identifier is
/// not a secret"), a CAPTCHA site key, an analytics write key that ships in the page snippet.
/// A name that also says `secret`, `private`, `admin` or `server` is never public.
fn public_slot(name: &str) -> bool {
    let slot = name.rsplit('.').next().unwrap_or(name);
    let words = core_words(slot);
    let has = |w: &str| words.iter().any(|x| x == w);
    if ["secret", "private", "admin", "server", "master", "password"].iter().any(|w| slot.to_ascii_lowercase().contains(w)) {
        return false;
    }
    let last = words.last().map(String::as_str).unwrap_or("");
    let prev = words.len().checked_sub(2).map(|i| words[i].as_str()).unwrap_or("");
    let id = (last == "id" && matches!(prev, "client" | "app" | "application")) || matches!(last, "clientid" | "appid" | "applicationid");
    let key = last == "key" || last.ends_with("key");
    let captcha = ["recaptcha", "hcaptcha", "turnstile"].iter().any(|w| has(w)) || matches!((prev, last), ("site", "key")) || last == "sitekey";
    let analytics = (has("segment") && has("write")) || has("boomr");
    id || (key && (captcha || analytics))
}

const PUBLIC_SLOT_NOTE: &str = "the name says a public identifier (client or application id, site key, analytics write key): meant to be visible in browsers";

/// A value shaped like a UUID or a bare hash is common for non-secrets (request IDs, cache
/// keys, content hashes), so it is kept only when the name ties it to a specific provider
/// (`herokuApiKey`, `mapsDeveloperKey`, `Ocp-Apim-Subscription-Key`) — the provider-proximity
/// idea — and then as unknown.
fn class_from_name(caps: &regex::Captures) -> Option<SecretClass> {
    let name = caps.get(1).map_or("", |m| m.as_str());
    let value = caps.get(2).map_or("", |m| m.as_str());
    let words = core_words(name);
    let last = words.last().map(String::as_str).unwrap_or("");
    // Anti-forgery tokens and nonces are embedded in pages by design; not credentials.
    if words.iter().any(|w| matches!(w.as_str(), "csrf" | "xsrf" | "nonce" | "csrftoken" | "xsrftoken")) {
        return None;
    }
    // A bare `secret`/`token`/`credentials` (no qualifying word) is weaker evidence than
    // `clientSecret`; React/i18n/cache slots are not named this way, but generated values are.
    let bare = words.len() == 1 || words.iter().rev().skip(1).all(|w| NON_PROVIDER.contains(&w.as_str()));
    if is_uuid(value) || is_bare_hash(value) {
        // A hash or UUID shape in a slot named for a credential is still a credential (OAuth
        // client secrets are 40 hex, many API keys and auth tokens are hex); under other names
        // (`key`, `token`, `csrfToken`, `cacheKey`) it is as likely an id or a content hash.
        let prev = words.len().checked_sub(2).map(|i| words[i].as_str()).unwrap_or("");
        let strong = matches!(last, "secret" | "password" | "passwd")
            || (last == "token" && matches!(prev, "auth" | "access" | "api" | "bearer" | "private" | "refresh" | "session" | "service" | "admin" | "master" | "secret"))
            || (last == "key" && matches!(prev, "api" | "secret" | "private" | "signing" | "encryption" | "master" | "admin" | "access"))
            || matches!(last, "apikey" | "authtoken" | "accesstoken" | "secretkey" | "privatekey");
        // (the slot's own name: in `row.token` the object is no provider)
        // an analytics visit or visitor token is an id made for one browser, not an API credential
        if !strong && last == "token" && matches!(prev, "visit" | "visitor") {
            return None;
        }
        if strong || names_a_provider(name.rsplit('.').next().unwrap_or(name)) {
            return Some(if public_slot(name) { Public } else { Unknown });
        }
        return None;
    }
    if public_slot(name) {
        return Some(Public);
    }
    let lower = name.to_ascii_lowercase();
    let strong = ["secret", "password", "passwd", "private", "master", "signing", "encryption", "admin", "service"];
    let tail = lower.rsplit(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or("");
    let token = tail.ends_with("token") && !tail.starts_with("dev") && !tail.starts_with("app");
    if bare && matches!(last, "token" | "credential" | "credentials") {
        return Some(Unknown);
    }
    Some(if strong.iter().any(|s| tail.contains(s)) || token { Sensitive } else { Unknown })
}

/// The words of a name without a trailing carrier word: `apiKeyValue` → `api key`,
/// `secretStr` → `secret` (the name of the holder, not of what it holds).
///
/// Build tools expose configuration to browser code only under a fixed prefix (Create React App
/// `REACT_APP_`, Next.js `NEXT_PUBLIC_`, Vite `VITE_`, Vue CLI `VUE_APP_`, Expo `EXPO_PUBLIC_`,
/// Gatsby, Nuxt, Angular): the prefix is not part of the name (`react` and `public` would
/// otherwise make `REACT_APP_CLIENT_ID` a React list key and `NEXT_PUBLIC_MAPS_KEY` a public key).
fn core_words(name: &str) -> Vec<String> {
    const ENV_PREFIX: &[&str] = &["REACT_APP_", "NEXT_PUBLIC_", "VITE_APP_", "VITE_", "VUE_APP_", "EXPO_PUBLIC_", "NUXT_PUBLIC_", "GATSBY_", "NG_APP_"];
    let slot = name.rsplit('.').next().unwrap_or(name);
    let slot = ENV_PREFIX.iter().find_map(|p| slot.strip_prefix(p)).filter(|r| !r.is_empty());
    let mut w = match slot {
        Some(rest) => name_words(rest),
        None => name_words(name),
    };
    while w.len() > 1 && w.last().is_some_and(|l| matches!(l.as_str(), "value" | "val" | "str" | "string")) {
        w.pop();
    }
    w
}

/// `config.app.mapsDeveloperKey` / `X-MAPS-DeveloperKey` / `DB_PASSWORD` → lower-case words.
fn name_words(name: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if !c.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Qualifiers that make a `…Key` name something other than a credential: public keys, React and
/// list keys, storage/cache/i18n/route keys, ids, hashes, licence keys.
const KEY_NOT: &[&str] = &[
    "public", "pub", "cache", "storage", "store", "sort", "primary", "foreign", "hot", "i18n", "translation", "message",
    "msg", "query", "route", "router", "component", "element", "shadow", "root", "event", "react", "list", "map",
    "state", "local", "unique", "id", "index", "row", "column", "col", "field", "form", "menu", "nav", "tab", "page",
    "item", "node", "label", "title", "lang", "locale", "theme", "style", "class", "css", "icon", "image", "file",
    "path", "url", "link", "object", "hash", "sha", "md5", "etag", "integrity", "checksum", "digest", "fingerprint", "nonce",
    "csrf", "xsrf", "version", "build", "commit", "release", "license", "licence", "group", "type", "name", "prop",
    "props", "attr", "data", "meta", "symbol", "prefix", "suffix", "lookup", "dict", "enum", "mode", "option",
];

/// A Firebase app ID (`1:<project number>:web:<hex>`, also `android`/`ios`): the public
/// identifier in every Firebase config object, not a credential.
fn firebase_app_id(v: &str) -> bool {
    let p: Vec<&str> = v.split(':').collect();
    p.len() == 4
        && p[0].bytes().all(|b| b.is_ascii_digit())
        && !p[0].is_empty()
        && p[1].len() >= 6
        && p[1].bytes().all(|b| b.is_ascii_digit())
        && matches!(p[2], "web" | "android" | "ios")
        && !p[3].is_empty()
        && p[3].bytes().all(|b| b.is_ascii_hexdigit())
}

/// Slots that hold a value the server generated for one page view or request: form and post keys,
/// anti-forgery and verification tokens, paging cursors, feedback and click-tracking tokens. Not
/// credentials (measured: 11 of 60 new generic findings on the real-world corpus were such values).
const PER_VISIT_WORDS: &[&str] = &[
    "form", "post", "feedback", "tracking", "click", "continuation", "cursor", "page", "authenticity", "verification",
    "antiforgery", "requestverification", "nonce", "csrf", "xsrf", "captcha", "challenge", "state", "visit", "visitor", "view",
];
const PER_VISIT_NAMES: &[&str] = &[
    "formkey", "postkey", "form_key", "sesskey", "formhash", "formtoken", "pagetoken", "nextpagetoken", "feedbacktoken",
    "clicktrackingparams", "authenticity_token", "__requestverificationtoken", "requestverificationtoken", "wpnonce",
    "_wpnonce", "continuationtoken", "synctoken",
];

fn per_visit_slot(name: &str) -> bool {
    // the slot's own name: the last part of `a.b["formkey"]`, `cfg['form_key']`, `x.postkey`
    let slot = name.split(['.', '[', ']', '"', '\'', '`']).filter(|p| !p.is_empty()).last().unwrap_or(name);
    let lower = slot.to_ascii_lowercase();
    PER_VISIT_NAMES.contains(&lower.as_str())
        || name_words(slot).iter().any(|w| PER_VISIT_WORDS.contains(&w.as_str()) || PER_VISIT_NAMES.contains(&w.as_str()))
}

/// `generic_api_key`: a key-like slot whose value carries the evidence itself.
fn generic_key_class(caps: &regex::Captures) -> Option<SecretClass> {
    let name = caps.get(1).map_or("", |m| m.as_str());
    let value = caps.get(2).map_or("", |m| m.as_str());
    let mut words = core_words(name);
    if words.last().is_some_and(|w| matches!(w.as_str(), "lines" | "line")) {
        words.pop();
    }
    let last = words.last().map(String::as_str).unwrap_or("");
    let prev = words.len().checked_sub(2).map(|i| words[i].as_str()).unwrap_or("");
    // `clientId`, `client_id`, `appId`, `applicationId` (one word when written in lower case)
    let id_name = (last == "id" && matches!(prev, "client" | "app" | "application")) || matches!(last, "clientid" | "appid" | "applicationid");
    let key_name = matches!(last, "key" | "keys" | "token" | "secret") || last.ends_with("key") || last.ends_with("token") || last.ends_with("secret");
    if !(key_name || id_name) {
        return None;
    }
    // anti-forgery tokens, nonces and the other non-credential qualifiers (`id` itself is the
    // carrier word of a client/app id, not a qualifier there)
    let qualifiers = if id_name { &words[..words.len().saturating_sub(if last == "id" { 2 } else { 1 })] } else { &words[..words.len() - 1] };
    if words.iter().any(|w| matches!(w.as_str(), "csrf" | "xsrf" | "nonce" | "csrftoken" | "xsrftoken"))
        || qualifiers.iter().any(|w| KEY_NOT.contains(&w.as_str()))
        || per_visit_slot(name)
    {
        return None;
    }
    let body = crate::randomness::strip_prefix(value);
    let uuid_tail = value.len() >= 27 && value.get(value.len() - 27..).is_some_and(|t| is_uuid(&format!("00000000-{t}")));
    if crate::randomness::wordiness(body) >= 0.4 || value.starts_with("eyJ") || firebase_app_id(value) {
        return None;
    }
    // A hash or UUID shape is as likely a content hash or an id: kept only in a slot that names a
    // provider (`mpulseApiKey`, `instrumentationKey`) or holds a client/application id, which is
    // what such values identify.
    // (the slot's own name only: in `labels.key` the object name is no provider)
    let slot = name.rsplit('.').next().unwrap_or(name);
    if (is_uuid(value) || uuid_tail || is_bare_hash(value)) && !(id_name || names_a_provider(slot)) {
        return None;
    }
    Some(if public_slot(name) { Public } else { Unknown })
}

/// Words that make a password-named slot something else: a form label, a rule, a UI state.
const PASSWORD_NOT: &[&str] = &[
    "confirm", "confirmation", "placeholder", "label", "hint", "field", "input", "pattern", "regex", "regexp", "policy",
    "min", "max", "length", "len", "type", "reset", "forgot", "show", "hide", "toggle", "visible", "visibility", "error",
    "errors", "message", "msg", "text", "title", "strength", "rule", "rules", "requirement", "requirements",
    "validation", "validator", "mask", "change", "update", "new", "old", "repeat", "retype", "icon", "class", "id",
    "selector", "name", "key", "url", "path", "route", "page", "form", "modal", "button", "btn", "link", "required",
    "expired", "expires", "expiry", "hash", "hashed", "salt", "encrypted", "bypass", "compass", "pass", "passes",
];

/// A password-named slot (`password`, `dbPass`, `DB_PASSWORD`, `smtp_pwd`) holding a value that
/// looks like a real password: 8–128 characters, two or more character classes with a digit or
/// symbol, not a placeholder, template or reference.
fn password_class(caps: &regex::Captures) -> Option<SecretClass> {
    let name = caps.get(1).map_or("", |m| m.as_str());
    let value = caps.get(2).map_or("", |m| m.as_str());
    let words = core_words(name);
    let last = words.last()?.as_str();
    let pw = matches!(last, "pass" | "password" | "passwd" | "pwd" | "passphrase" | "passcode")
        || ["password", "passwd"].iter().any(|p| last.ends_with(p));
    if !pw || words.iter().rev().skip(1).any(|w| PASSWORD_NOT.contains(&w.as_str())) || words.len() > 5 {
        return None;
    }
    let lower = value.to_ascii_lowercase();
    // A symbol is ASCII punctuation other than the separators of identifiers, slugs and keys
    // (`_ - : .`); non-ASCII letters (translations) are not symbols.
    let classes = [
        value.bytes().any(|b| b.is_ascii_lowercase()),
        value.bytes().any(|b| b.is_ascii_uppercase()),
        value.bytes().any(|b| b.is_ascii_digit()),
        value.bytes().any(|b| b.is_ascii_punctuation() && !matches!(b, b'_' | b'-' | b':' | b'.')),
    ];
    let n_classes = classes.iter().filter(|c| **c).count();
    // `${PW}`, `{{pw}}`, `%DB_PASSWORD%`, `%s`, `<password>`, `process.env.PW`, paths and URLs
    let format_spec = ["%s", "%d", "%("].iter().any(|t| value.contains(t)) || (value.starts_with('%') && value.ends_with('%'));
    let reference = format_spec || ["${", "{{", "<", "process.env", "env.", "://"].iter().any(|t| value.contains(t)) || value.starts_with('/');
    let placeholder = ["password", "passwd", "changeme", "change_me", "example", "sample", "dummy", "placeholder", "your",
        "secret", "hunter2", "xxxx", "****", "redacted", "todo", "n/a", "none", "null", "undefined"]
        .iter()
        .any(|p| lower.contains(p));
    let email = value.contains('@') && value.rsplit('@').next().is_some_and(|d| d.contains('.') && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'));
    // `internal-error`, `auth/wrong-password`, `passwordInput`: slugs and identifiers, and code
    // fragments (`),h?a.createElement(`) are not passwords.
    // Case does not matter: `Wrong-Password` is as much a slug as `wrong-password`.
    let slug = value.split(['-', '_', '.', '/', ':']).all(|w| w.bytes().all(|b| b.is_ascii_alphabetic()));
    let code = value.contains('(') && value.contains(')') || value.contains("=>") || value.contains("),") || value.contains("?.");
    if slug || code || css_class(value) {
        return None;
    }
    // Short values cannot reach a fixed entropy: ask for (nearly) all-distinct characters. Under
    // 8 characters the scan also requires a login context, so one repeated character is allowed.
    let n = value.chars().count();
    let min_entropy = if n < 8 { 1.5 } else { 2.5f64.min((n as f64).log2() - 0.25) };
    if n_classes < 2 || !(classes[2] || classes[3]) || reference || placeholder || email || repetitive(value) || entropy(value) < min_entropy {
        return None;
    }
    Some(Sensitive)
}

/// Generated CSS class names: CSS modules (`Login_password__3kLmQ`, Vite's `_password_1x2y3_12`)
/// and CSS-in-JS (`css-1a2b3c`, `sc-AxjAm`, `jss123`, `makeStyles-password-12`).
fn css_class(v: &str) -> bool {
    static CSS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:_[A-Za-z][A-Za-z0-9]*_[a-z0-9]{5}(?:_\d+)?|[A-Z][A-Za-z]{1,40}_[a-z][A-Za-z]{1,40}__[A-Za-z0-9_-]{5,8}|(?:css|sc|jss|emotion|tw|makeStyles|styled)-[A-Za-z0-9_-]{3,12}|jss\d+)$").unwrap()
    });
    CSS.is_match(v)
}

/// Up to `reach` bytes of `src` on each side of `start..stop`, cut at character boundaries.
fn around(src: &str, start: usize, stop: usize, reach: usize) -> (&str, &str) {
    let mut a = start.saturating_sub(reach);
    while !src.is_char_boundary(a) {
        a += 1;
    }
    let mut b = (stop + reach).min(src.len());
    while !src.is_char_boundary(b) {
        b -= 1;
    }
    (&src[a..start], &src[stop..b])
}

/// The value sits in a translation table: two or more neighbouring string values are prose
/// (spaces or non-ASCII letters), or the object is keyed by a locale (`en: {`, `"zh-CN": {`).
/// `password: "Contraseña1"` next to `username: "Usuario"` and `submit: "Iniciar sesión"`.
fn i18n_container(src: &str, start: usize, stop: usize) -> bool {
    static QUOTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"[:=][ \t]*["'`]([^"'`\n]{1,200})["'`]"#).unwrap());
    static LOCALE_KEY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?:^|[{,\s(])["']?(?:en|de|fr|es|it|pt|nl|ru|ja|zh|ko|ar|pl|tr|sv|da|fi|nb|no|cs|he|hi|uk|el|hu|ro|th|vi|id)(?:[-_][A-Za-z]{2,4})?["']?[ \t]*:[ \t]*\{"#).unwrap()
    });
    // within the same object: stop at the nearest `;` or `}` on each side (a locale key such as
    // `de: {` opens the object the value is in, after the previous locale's `}`)
    let (before, after) = around(src, start, stop, 300);
    let before = before.rfind([';', '}']).map_or(before, |i| &before[i + 1..]);
    let after = after.find([';', '}']).map_or(after, |i| &after[..i]);
    let prose = |t: &str| t.contains(' ') || t.chars().any(|c| c.is_alphabetic() && !c.is_ascii());
    let n = QUOTED.captures_iter(before).chain(QUOTED.captures_iter(after)).filter(|c| prose(&c[1])).count();
    n >= 2 || LOCALE_KEY.is_match(before)
}

/// Evidence that a password-named value is used to log in: a user/login/e-mail key beside it,
/// or a sign-in call or auth path close by.
fn credential_context(src: &str, start: usize, stop: usize) -> bool {
    static CTX: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)(?:^|[\s{,.(\["'])(?:user(?:_?name)?|login|e-?mail|account|uid)["']?\]?[ \t]*[:=]|\b(?:log_?in|sign_?in|authenticate|auth|connect|createConnection|createPool|createTransport)\s*\(|["'`/](?:auth|login|signin|token|session)s?\b"#).unwrap()
    });
    // Within the same object or statement: stop at the nearest `;` or `}` on each side.
    let (before, after) = around(src, start, stop, 200);
    let before = before.rfind([';', '}']).map_or(before, |i| &before[i + 1..]);
    let after = after.find([';', '}']).map_or(after, |i| &after[..i]);
    CTX.is_match(before) || CTX.is_match(after)
}

/// A digest, hash, IV, salt or nonce under a name that says so: hex of a digest length or
/// base64 decoding to a digest/IV size. Not a credential.
fn digest_value(name: &str, value: &str) -> bool {
    use base64::Engine;
    let hinted = name_words(name).iter().any(|w| {
        matches!(w.as_str(), "digest" | "hash" | "hashes" | "integrity" | "iv" | "salt" | "nonce" | "checksum" | "fingerprint" | "sha" | "sha1" | "sha256" | "sha512" | "md5" | "hmac")
    });
    if !hinted {
        return false;
    }
    let hex = value.bytes().all(|b| b.is_ascii_hexdigit()) && matches!(value.len(), 32 | 40 | 56 | 64 | 96 | 128);
    let b64 = [&base64::engine::general_purpose::STANDARD, &base64::engine::general_purpose::URL_SAFE]
        .iter()
        .chain([&base64::engine::general_purpose::STANDARD_NO_PAD, &base64::engine::general_purpose::URL_SAFE_NO_PAD].iter())
        .any(|e| e.decode(value).is_ok_and(|d| matches!(d.len(), 16 | 20 | 28 | 32 | 48 | 64)));
    hex || b64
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
    name_words(name).iter().any(|w| w.len() >= 3 && w.bytes().all(|b| b.is_ascii_alphabetic()) && !NON_PROVIDER.contains(&w.as_str()))
}

fn is_uuid(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { *c == b'-' } else { c.is_ascii_hexdigit() })
}

fn is_bare_hash(v: &str) -> bool {
    matches!(v.len(), 32 | 40 | 56 | 64 | 96 | 128) && v.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Reject filters for the generic identifier-like rules: values that are evidently not
/// credentials.
fn rejected(v: &str) -> bool {
    // paths, URLs, names without digits (`access_graph_authorized_key`)
    if v.starts_with('/') || v.contains("://") || !v.bytes().any(|b| b.is_ascii_digit()) {
        return true;
    }
    if rejected_common(v) {
        return true;
    }
    let body = crate::randomness::strip_prefix(v);
    let lower_body = body.to_ascii_lowercase();
    if WORDS.iter().any(|w| lower_body.contains(w)) {
        return true;
    }
    // mostly words (`com.amazonaws.s3`, `Invalid_character_1127`): a name or an identifier
    crate::randomness::wordiness(body) >= 0.5
}

/// Reject filters for every generic rule, passwords included: templates, placeholders, SRI
/// hashes, generated CSS class names, repetitive runs.
fn rejected_common(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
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
    css_class(v) || repetitive(v)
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

/// Values published in providers' documentation and SDK samples: valid shapes, never live.
/// Secret-key prefixes are split (`concat!`) so repository secret scanners do not flag them.
const DOCUMENTATION_VALUES: &[&str] = &[
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    concat!("sk_", "test_4eC39HqLyjWDarjtT1zdp7dc"),
    "pk_test_TYooMQauvdEDq54NiTphI7jx",
    concat!("sk_", "test_BQokikJOvBiI2HlWgH4olfQ2"),
    "pk_test_6pRNASCoBOKtIshFeQd4XMUh",
    concat!("sk_", "test_26PHem9AhJZvU623DfE1x4sd"),
    concat!("ghp", "_16C7e42F292c6912E7710c838347Ae178B4a"),
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
];

/// A documentation example: a published sample value, or the `…EXAMPLE` suffix AWS uses in
/// every sample access key and secret.
fn documentation_example(value: &str) -> bool {
    DOCUMENTATION_VALUES.contains(&value) || value.ends_with("EXAMPLE") || value.contains("EXAMPLEKEY")
}

/// A credential URL whose host is reserved for documentation and testing (RFC 2606 / 6761:
/// `example.com|net|org`, `.example`, `.test`, `.invalid`, `localhost`, loopback): a usage
/// sample or test fixture, not a deployment's credential. Still reported, as an example.
fn example_host(kind: &str, src: &str, start: usize) -> bool {
    if kind != "credential_url" {
        return false;
    }
    let rest = &src[start..src.len().min(start + 300)];
    let Some(at) = rest.find('@') else { return false };
    let host: String = rest[at + 1..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-').collect::<String>().to_ascii_lowercase();
    host == "localhost"
        || host.starts_with("127.")
        || ["example.com", "example.org", "example.net"].iter().any(|d| host == *d || host.ends_with(&format!(".{d}")))
        || [".test", ".invalid", ".example", ".localhost"].iter().any(|t| host.ends_with(t))
}

/// A secret candidate found in the syntax tree: a decoded or folded string value and the name
/// its context gives it (`twilioConfig.authToken`, the `X` of `process.env.X || "…"`, an
/// array's variable, a `NAME=value` comment). `at` is the source offset reported.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub name: String,
    pub value: String,
    pub at: u32,
}

/// One rule hit in some text: rule index (lower = more specific), offset, value, kind, class.
struct Hit {
    rank: usize,
    /// found by a credential-name rule (no provider format)
    generic: bool,
    start: usize,
    value: String,
    kind: &'static str,
    class: SecretClass,
    note: Option<String>,
    confidence: Confidence,
}

/// Every secret in `src`: the raw text (comments, strings, markup, files that do not parse) and,
/// when given, the syntax tree's candidates written as `name = "value"` lines. One finding per
/// distinct value; when both layers find a value, the more specific rule's view wins.
/// `doc_comments` are spans of documentation comments (`@example`, "e.g."): credentials there
/// are reported as examples.
pub fn find_all(src: &str, lines: &LineIndex, show: bool, candidates: &[Candidate], doc_comments: &[(u32, u32)]) -> Vec<Secret> {
    let in_doc = |at: u32| doc_comments.iter().any(|&(s, e)| at >= s && at < e);
    // Every occurrence: (hit, reported offset, name, example context, layer: 0 raw text, 1 tree).
    let mut occ: Vec<Occurrence> = Vec::new();
    for h in scan(src) {
        let at = h.start as u32;
        let example = example_host(h.kind, src, h.start) || in_doc(at);
        let name = near_name(src, h.start);
        occ.push((h, at, name, example, 0));
    }
    if !candidates.is_empty() {
        // Virtual text: one candidate per line. A PEM block keeps its line breaks as `\n`.
        let mut text = String::new();
        let mut starts: Vec<(usize, usize)> = Vec::new();
        for (i, c) in candidates.iter().enumerate() {
            let v = c.value.replace('\r', "").replace('\n', "\\n");
            if v.contains(['"', '\u{0}']) || v.len() > 8192 || c.name.contains(['\n', '"']) {
                continue;
            }
            starts.push((text.len(), i));
            text.push_str(&c.name);
            text.push_str(" = \"");
            text.push_str(&v);
            text.push_str("\"\n");
        }
        for h in scan(&text) {
            let i = match starts.binary_search_by(|(s, _)| s.cmp(&h.start)) {
                Ok(k) => k,
                Err(k) => k.saturating_sub(1),
            };
            let c = &candidates[starts[i].1];
            let example = example_host(h.kind, &text, h.start) || in_doc(c.at);
            occ.push((h, c.at, c.name.clone(), example, 1));
        }
    }
    // A specific rule wins over a generic one: a name-only finding whose value holds, or is part
    // of, a value a provider rule found (in either layer) is that provider's credential, already
    // reported (`apiKey: "Bearer <token>"` next to the token's own finding).
    let specific: Vec<String> = occ.iter().filter(|o| !o.0.generic).map(|o| o.0.value.clone()).collect();
    occ.retain(|o| !o.0.generic || !specific.iter().any(|v| v.len() >= 16 && (o.0.value.contains(v.as_str()) || (o.0.value.len() >= 16 && v.contains(o.0.value.as_str())))));
    // One finding per distinct value. The strongest occurrence speaks for it: the more specific
    // rule, then a live assignment over a documentation example, then the raw text, then the
    // earliest. The other places it occurs are kept as `also_at`.
    let mut groups: std::collections::BTreeMap<String, Vec<usize>> = std::collections::BTreeMap::new();
    for (i, o) in occ.iter().enumerate() {
        groups.entry(o.0.value.clone()).or_default().push(i);
    }
    let mut taken: Vec<Option<Occurrence>> = occ.into_iter().map(Some).collect();
    let mut out: Vec<Secret> = Vec::new();
    for idx in groups.into_values() {
        let best = *idx
            .iter()
            .min_by_key(|&&i| {
                let o = taken[i].as_ref().expect("each occurrence is in one group");
                (o.0.rank, o.3, o.4, o.1)
            })
            .expect("groups are not empty");
        let mut others: Vec<u32> = idx.iter().filter(|&&i| i != best).map(|&i| taken[i].as_ref().map_or(0, |o| o.1)).collect();
        let (h, at, name, example, _) = taken[best].take().expect("best occurrence");
        // The raw text and the syntax tree see one occurrence a quote apart: one place.
        others.sort_unstable();
        let mut places: Vec<u32> = Vec::new();
        for o in others {
            if o.abs_diff(at) > 2 && places.last().is_none_or(|&p| o.abs_diff(p) > 2) {
                places.push(o);
            }
        }
        let mut others = places;
        others.truncate(MAX_ALSO_AT);
        let (class, mut note) = if (h.class == Sensitive || h.class == Unknown) && (documentation_example(&h.value) || example) {
            let why = if example { "in a documentation comment or example" } else { "a value published in the provider's documentation" };
            (Example, Some(format!("documentation example ({why}): valid format, not a live credential")))
        } else {
            (h.class, h.note)
        };
        let (confidence, why) = weigh(h.confidence, &name);
        if let Some(w) = why {
            note = Some(match note {
                Some(n) => format!("{n}; {w}"),
                None => w,
            });
        }
        out.push(Secret {
            kind: h.kind.to_string(),
            value: if show { h.value.clone() } else { redact(&h.value) },
            location: lines.locate(at),
            also_at: others.into_iter().map(|o| lines.locate(o)).collect(),
            note,
            class,
            confidence,
        });
    }
    out.sort_by(|a, b| (a.location.line, a.location.column, &a.kind).cmp(&(b.location.line, b.location.column, &b.kind)));
    out
}

/// `\"name\":\"value\"`: a string property of JSON held inside another string (a page's state
/// serialised twice, `__NEXT_DATA__` fields, streamed React payloads), at any escaping depth.
static ESCAPED_PROPERTY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\\+"([A-Za-z_$][\w$.\-]{1,80})\\+"[ \t]*:[ \t]*\\+"([^"\\\s]{8,512})\\+""#).unwrap()
});

/// Named values of JSON held inside strings, for the same rules as any other named value: the
/// text rules expect a quote next to the name, and a data block is not in the syntax tree.
pub fn escaped_properties(src: &str) -> Vec<Candidate> {
    if !src.contains("\\\":") {
        return Vec::new();
    }
    ESCAPED_PROPERTY
        .captures_iter(src)
        // `key`, `_key`: the id of a content block or list item
        .filter(|c| crate::secret_values::TELLING_NAME.is_match(&c[1]) && !c[1].trim_matches(['_', '$']).eq_ignore_ascii_case("key"))
        .filter_map(|c| Some(Candidate { name: c[1].to_string(), value: c[2].to_string(), at: c.get(2)?.start() as u32 }))
        .collect()
}

/// One place a value was found: hit, reported offset, name, example context, layer (0 raw
/// text, 1 syntax tree).
type Occurrence = (Hit, u32, String, bool, u8);

/// At most this many further locations per secret (a key set in hundreds of helpers).
const MAX_ALSO_AT: usize = 20;

/// The name a value is written under on its line: the last identifier or quoted key before the
/// value (`const TEST_SECRET = "…"` → `TEST_SECRET`, `setRequestHeader("X-Api-Key", "…"` →
/// `X-Api-Key`).
static NEAR_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"([A-Za-z_$][\w$.\-]*)["'`]?\]?[ \t]*[:=(,][ \t]*(?:["'`][ \t]*)?(?:Bearer[ \t]+|Basic[ \t]+|Token[ \t]+)?$"#).unwrap());

fn near_name(src: &str, at: usize) -> String {
    let line_start = src[..at].rfind('\n').map_or(0, |i| i + 1);
    let from = line_start.max(at.saturating_sub(160));
    let from = (from..=at).find(|&i| src.is_char_boundary(i)).unwrap_or(at);
    NEAR_NAME.captures(&src[from..at]).map(|c| c[1].to_string()).unwrap_or_default()
}

/// Request headers that carry credentials: `Authorization`, `X-Api-Key`, `X-Auth-Token`,
/// `Ocp-Apim-Subscription-Key`, … (header names are hyphenated; `apiKey` is a variable).
static CREDENTIAL_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:proxy-)?authorization$|^x-[a-z0-9-]*(?:key|token|auth|secret|signature|session)[a-z0-9-]*$|^[a-z0-9]+(?:-[a-z0-9]+)*-[a-z0-9]*(?:key|token|auth|secret|signature)$").unwrap()
});

/// Words that mark a test or example value (`TEST_SECRET`, `dummyToken`, `mockApiKey`).
const TEST_WORDS: &[&str] = &["test", "tests", "testing", "dummy", "fake", "mock", "mocked", "sample", "example", "demo", "placeholder", "fixture", "stub"];

fn up(c: Confidence) -> Confidence {
    match c {
        Low => Medium,
        _ => High,
    }
}

pub(crate) fn down(c: Confidence) -> Confidence {
    match c {
        High => Medium,
        _ => Low,
    }
}

/// Evidence beyond the rule that matched: a value sent in a credential request header is used
/// as a credential (one level up); a name that marks a test or example value lowers it one level.
/// Returns the confidence and why it changed.
fn weigh(base: Confidence, name: &str) -> (Confidence, Option<String>) {
    let last = name.rsplit('.').next().unwrap_or(name);
    let mut c = base;
    let mut why = Vec::new();
    if CREDENTIAL_HEADER.is_match(last) && c != High {
        c = up(c);
        why.push(format!("confidence raised: sent in the `{last}` request header"));
    }
    if name_words(last).iter().any(|w| TEST_WORDS.contains(&w.as_str())) && c != Low {
        c = down(c);
        why.push(format!("confidence lowered: the name `{last}` marks a test or example value"));
    }
    (c, (!why.is_empty()).then(|| why.join("; ")))
}

/// The raw-text layer only (no syntax tree).
#[cfg(test)]
pub fn find(src: &str, lines: &LineIndex, show: bool) -> Vec<Secret> {
    find_all(src, lines, show, &[], &[])
}

fn scan(src: &str) -> Vec<Hit> {
    // One pass of the keyword automaton gives every keyword's positions; each rule then scans
    // only windows around its own keywords.
    let (ac, words) = &*PREFILTER;
    let mut hits: Vec<Vec<usize>> = vec![Vec::new(); words.len()];
    for m in ac.find_overlapping_iter(src) {
        hits[m.pattern().as_usize()].push(m.start());
    }
    let mut out = Vec::new();
    // Earlier (more specific) rules claim a value's position first. Repeated values are all
    // kept here; `find_all` reports one finding per value, from its strongest occurrence.
    let mut claimed: Vec<(usize, usize)> = Vec::new();
    for (rank, rule) in RULES.iter().enumerate() {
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
            for caps in rule.regex().captures_iter(&src[base..end]) {
                let Some(m) = caps.get(rule.group) else { continue };
                let (start, stop) = (base + m.start(), base + m.end());
                let value = &src[start..stop];
                if rule.min_entropy > 0.0 && entropy(value) < rule.min_entropy {
                    continue;
                }
                if rule.random && !crate::randomness::random_like(value) {
                    continue;
                }
                if rule.generic && if rule.reject { rejected(value) } else { rejected_common(value) } {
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
                if claimed.iter().any(|&(s, e)| start < e && s < stop) {
                    continue;
                }
                let name = caps.get(1).map_or("", |m| m.as_str());
                if rule.generic && matches!(rule.kind, "generic_secret" | "generic_api_key" | "url_secret_param") && digest_value(name, value) {
                    continue;
                }
                // Passwords: never in a translation table; a login context (user key, sign-in
                // call) is what makes one medium, and is required for a 5-7 character value.
                let mut login = false;
                if rule.kind == "password_literal" {
                    if i18n_container(src, start, stop) {
                        continue;
                    }
                    login = credential_context(src, start, stop);
                    if value.chars().count() < 8 && !login {
                        continue;
                    }
                }
                let (class, note) = match (rule.kind, rule.classify) {
                    ("jwt", _) => jwt_info(value),
                    (_, Some(f)) => match f(&caps) {
                        Some(Public) => (Public, Some(PUBLIC_SLOT_NOTE.to_string())),
                        Some(c) => (c, rule.note.map(str::to_string)),
                        None => continue,
                    },
                    _ => (rule.class, rule.note.map(str::to_string)),
                };
                claimed.push((start, stop));
                // Name-derived findings: a secret/password/private/qualified-token name (class
                // sensitive) and a random value are two independent pieces of evidence.
                let confidence = match rule.kind {
                    "generic_secret" if class == Sensitive => Medium,
                    "password_literal" if login && value.chars().count() >= 8 => Medium,
                    "password_literal" => Low,
                    _ => rule.confidence,
                };
                out.push(Hit { rank, generic: rule.generic, start, value: value.to_string(), kind: rule.kind, class, note, confidence });
            }
        }
    }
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
            ("aws_access_key_id", r#"k = "AKIA2E0A8F3B244C9986""#, Sensitive),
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

    /// UUID- or hash-shaped values count only when the name says credential (`clientSecret`,
    /// `X-Service-Token`, `apiKey`, `auth_token`) or ties them to a provider, and then as
    /// unknown; under generic names (`key`, `token`, `cacheKey`, `id`) they are ids or hashes.
    #[test]
    fn ambiguous_shapes_need_a_credential_name() {
        for src in [
            r#"herokuApiKey: "3f2b8c1e-9d4a-4f6b-8e2c-1a7d5b9c0e4f""#,
            r#"{"Ocp-Apim-Subscription-Key": "9f8e7d6c5b4a39281706f5e4d3c2b1a0"}"#,
            r#"clientSecret: "3f2b8c1e-9d4a-4f6b-8e2c-1a7d5b9c0e4f""#,
            r#"headers.common["X-Service-Token"] = "9f8e7d6c5b4a39281706f5e4d3c2b1a0""#,
            r#"config.apiKey = "d1794a0c2e9b8f7a6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b""#,
        ] {
            assert_eq!(kinds(src), [("generic_secret".into(), Unknown)], "{src}");
        }
        for src in [
            r#"return I(A,{key:"a5a7ef2a1a519d81e1b2d8b7d58bbc1e9a3df255"});"#,
            r#"const t = {token: "9f8e7d6c5b4a39281706f5e4d3c2b1a0"};"#,
            r#"cacheKey: "d1794a0c2e9b8f7a6c5d4e3f2a1b0c9d""#,
            r#"csrfToken: "9f8e7d6c5b4a39281706f5e4d3c2b1a0""#,
        ] {
            assert!(kinds(src).is_empty(), "{src} -> {:?}", kinds(src));
        }
    }

    #[test]
    fn documentation_values_are_examples() {
        assert_eq!(kinds(r#"const k = "AKIAIOSFODNN7EXAMPLE";"#), [("aws_access_key_id".into(), Example)]);
        assert_eq!(kinds(r#"aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY""#), [("aws_secret_access_key".into(), Example)]);
        assert_eq!(kinds(concat!(r#"stripe("sk_"#, r#"test_4eC39HqLyjWDarjtT1zdp7dc")"#)), [("stripe_test_secret_key".into(), Example)]);
        // in a documentation comment
        let src = "/**\n * @example\n * fetch(url, {headers: {Authorization: \"Basic c3ZjLWFiY2RlOnMzY3IzdFBhc3N3MHJk\"}})\n */";
        let found = find_all(src, &LineIndex::new(src), false, &[], &[(0, src.len() as u32)]);
        assert_eq!(found.iter().map(|s| (s.kind.as_str(), s.class)).collect::<Vec<_>>(), [("basic_auth", Example)]);
    }

    #[test]
    fn named_provider_credentials_and_passwords() {
        let positives: &[(&str, &str, SecretClass)] = &[
            ("stripe_webhook_secret", concat!(r#"const s = "whsec"#, r#"_bSYADRwtsLL1MMd5q2lJR1a56vnksolK";"#), Sensitive),
            ("supabase_secret_key", concat!(r#"k = "sb_secret"#, r#"_NOnfZgtFKq7Hc2Lm9Wd4Xp1Rb8""#), Sensitive),
            ("supabase_publishable_key", r#"k = "sb_publishable_a9hPMOx7E9ulMkRXVImDhPmN9H3""#, Public),
            ("datadog_api_key", r#"const DD_API_KEY = "85d03b1a8cae7f3d2b438d158ed6d10b";"#, Sensitive),
            ("datadog_api_key", r#"datadogApiKey = "93365568ee24b755edc441bee609453d""#, Sensitive),
            ("telegram_bot_token", r#"TELEGRAM_TOKEN: '8849965783:vHgKj35-YAP9AiAvPngoe2lUTGfe9NUSOhf'"#, Sensitive),
            ("discord_bot_token", r#"botToken: "ibDx6IqaMfsr6Z2ccoVNeclW.EZ0uJL.k54Wtkw9XvAV_PPpdENhcY1a_pm""#, Sensitive),
            ("discord_bot_token", concat!("// discord: MTA1NjQ3ODg2NDc4NDk1NTU1Mg", ".GhT3xq.Zk2e9Lm4Rt8Wv1Ny6Hs3cX5bD0fJ2aQ7p"), Sensitive),
            ("openai_api_key", r#"openaiApiKey: "sk-Ab3De5Fg7Hi9Jk1Lm3No5Pq7Rs9Tu1Vw3Xy5Za7Bc9De1Fg""#, Sensitive),
            ("twilio_auth_token", r#"TWILIO_AUTH_TOKEN = "f126fd55e4f1bc959479ca2ffcde2318""#, Sensitive),
            ("algolia_search_key", r#"searchOnlyAPIKey: "9AJGLWkbkANPnswh8yyvnidYHWh335tY""#, Public),
            ("password_literal", r#"const db_password = "&vKWN92-@fFay";"#, Sensitive),
            ("password_literal", r#"config = { pass: 'J$VL1!n8^Ln10fiC3P' }"#, Sensitive),
            ("password_literal", r#"dbPassword: "Summer2024!x""#, Sensitive),
        ];
        for (kind, src, class) in positives {
            let got = kinds(src);
            assert!(got.iter().any(|(k, c)| k == kind && c == class), "{kind}: expected ({kind}, {class:?}) in {got:?} for {src}");
        }
        for src in [
            r#"passwordPlaceholder: "Enter1password!""#,
            r#"password: "password123""#,
            r#"password: "12345678""#,
            r#"password: "${DB_PASSWORD}""#,
            r#"newPassword: "Abcdef12!""#,
            r#"bypass: "Xy7#kLm9Qr""#,
            r#"autocomplete: "current-password""#,
            r#"password: "user@example.com""#,
            r#"passwordPattern: "^(?=.*[A-Z])(?=.*\d).{8,}$""#,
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
        let src = format!("{filler}\nconst k = \"AKIA2E0A8F3B244C9986\";\n{filler}apiKey: \"x9F2kLq8ZpR4vT7wB1nM\"\n");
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
        // values set in credential request headers are raised one level
        assert_eq!(got, [("generic_secret", 2, Low), ("generic_secret", 3, Medium), ("generic_secret", 4, Medium), ("url_secret_param", 5, Low)], "{found:?}");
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
