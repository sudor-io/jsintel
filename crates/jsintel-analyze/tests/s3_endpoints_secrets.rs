//! v0.2 S3: endpoint filters (callbacks, route objects, filesystem roots, HTML in JS) and secret
//! precision (password context, translations, CSS class names, digests, public provider IDs,
//! strongest-occurrence dedup). Synthetic values written for these tests only.

use jsintel_analyze::{Options, analyze};
use jsintel_core::{Confidence, Report, SecretClass};

fn run(src: &str) -> Report {
    analyze("t.js", src, &Options { show_secrets: true, ..Default::default() })
}

fn has_endpoint(r: &Report, url: &str) -> bool {
    r.endpoints.iter().any(|e| e.url == url)
}

fn kinds(r: &Report) -> Vec<(&str, &str, SecretClass, Confidence)> {
    r.secrets.iter().map(|s| (s.kind.as_str(), s.value.as_str(), s.class, s.confidence)).collect()
}

// ── endpoints ──────────────────────────────────────────────────────────────────────────

#[test]
fn strings_in_callbacks_of_recognised_calls_are_swept() {
    let r = run(r#"
        fetch("/api/orders").then(function (res) { var next = "/api/orders/archive"; return next; });
        $.get("/api/feed", (d) => { const more = "/api/feed/older"; load(more); });
        fetch(base + "/api/part");
    "#);
    for want in ["/api/orders", "/api/orders/archive", "/api/feed", "/api/feed/older"] {
        assert!(has_endpoint(&r, want), "{want}: {:#?}", r.endpoints);
    }
    // the URL argument itself stays one finding, not its fragments
    assert!(!has_endpoint(&r, "/api/part"), "{:#?}", r.endpoints);
}

#[test]
fn a_path_object_is_a_route_only_with_router_evidence() {
    let r = run(r#"
        upload({ path: "/files/exports", size: 12 });
        const opts = { path: "/api/session/refresh" };
        const appRoutes = [{ path: "/billing/invoices", component: Invoices }];
        new Router({ routes: [{ path: "/team/members" }] });
        const menu = [{ path: "/reports/daily" }, { path: "/reports/weekly" }];
    "#);
    for route in ["/billing/invoices", "/team/members", "/reports/daily", "/reports/weekly"] {
        assert!(r.routes.contains(&route.to_string()), "{route}: {:?}", r.routes);
    }
    for not_route in ["/files/exports", "/api/session/refresh"] {
        assert!(!r.routes.contains(&not_route.to_string()), "{not_route}: {:?}", r.routes);
        let e = r.endpoints.iter().find(|e| e.url == not_route).unwrap_or_else(|| panic!("{not_route}: {:#?}", r.endpoints));
        assert_eq!(e.confidence, Confidence::Low);
    }
}

#[test]
fn api_paths_under_filesystem_like_roots_are_kept() {
    let r = run(r#"
        client.get("/sys/policies/acl/" + name);
        const a = "/bin/api/v2/reports";
        const b = "/dev/projects/overview";
        const shell = "/bin/sh", nul = "/dev/null", self_ = "/proc/self/status";
    "#);
    for want in ["/sys/policies/acl/{name}", "/bin/api/v2/reports", "/dev/projects/overview"] {
        assert!(has_endpoint(&r, want), "{want}: {:#?}", r.endpoints);
    }
    for no in ["/bin/sh", "/dev/null", "/proc/self/status"] {
        assert!(!has_endpoint(&r, no), "{no}: {:#?}", r.endpoints);
    }
}

#[test]
fn html_written_in_javascript_passes_the_endpoint_filters() {
    let r = run(r#"
        el.innerHTML = '<img src="/img/hero-banner.png"><a href="/catalog/items">x</a><script src="/static/js/widget.js"></script>';
    "#);
    assert!(has_endpoint(&r, "/catalog/items"), "{:#?}", r.endpoints);
    assert!(!has_endpoint(&r, "/img/hero-banner.png"), "{:#?}", r.endpoints);
    assert!(!has_endpoint(&r, "/static/js/widget.js"), "{:#?}", r.endpoints);
}

// ── secrets: negatives ─────────────────────────────────────────────────────────────────

#[test]
fn translation_tables_never_give_passwords() {
    // labels in six languages (Latin and non-Latin scripts), locale-keyed and flat
    let r = run(r#"
        const messages = {
          en: { username: "User name", password: "Pass9word!", submit: "Sign in now" },
          de: { username: "Benutzername", password: "Passwort1!", submit: "Jetzt anmelden" },
        };
        const es = { usuario: "Nombre de usuario", password: "Contraseña1", enviar: "Iniciar sesión" };
        const ru = { login: "Имя пользователя", password: "Пароль123", hint: "Введите пароль" };
        const ja = { user: "ユーザー名", password: "パスワード1", help: "パスワードを入力" };
        const ar = { user: "اسم المستخدم", password: "كلمةالسر1", help: "أدخل كلمة السر" };
    "#);
    assert!(r.secrets.iter().all(|s| s.kind != "password_literal"), "{:?}", kinds(&r));
}

#[test]
fn enum_values_slugs_and_css_classes_are_not_passwords() {
    let r = run(r#"
        const errors = { password: "Auth/Wrong-Password", pwd: "INVALID_PASSWORD_2" };
        const styles = { password: "Login_password__x7Qm2", passwordField: "_password_k3j9a_12", pass: "css-1q2w3e4" };
        const sc = { password: "sc-bdVaJa" };
        const field = { password: "password-input-3" };
    "#);
    assert!(r.secrets.iter().all(|s| s.kind != "password_literal"), "{:?}", kinds(&r));
}

#[test]
fn digests_and_integrity_values_are_not_reported() {
    let hex = |n: usize| "9f3b6c1d2e8a7f40".repeat(8)[..n].to_string();
    let mut src = String::new();
    for n in [32, 40, 56, 64, 96, 128] {
        src.push_str(&format!("const contentKey{n} = \"{}\";\n", hex(n)));
        src.push_str(&format!("const fileHashKey{n} = \"{}\";\n", hex(n)));
    }
    // base64 digests and IVs under names that say so
    src.push_str("const integrityKey = \"q3Vb8Lx0Rk2Zt7Wm5Pn1Yc4Hj6Ds9Fa0Ge3Ku8Oi2Ql5=\";\n");
    src.push_str("const ivKey = \"fD6RpNJfCLbhyUp9PytegA==\";\n");
    src.push_str("const saltKey = \"Wp4sT3sdPmqMDytNboocPl97nRo8Xn+bLU9qjA4rTW8=\";\n");
    src.push_str("const sri = \"sha384-Mz8Qp1Rk5Wt9Yb3Nc7Hd2Jf6Lg0Ks4Ov8Ui2Ea5Tr1Ym9Pq3Zx7Cv6Bn0Al4Sd8\";\n");
    let r = run(&src);
    let noisy: Vec<_> = r.secrets.iter().filter(|s| matches!(s.kind.as_str(), "password_literal" | "high_entropy_string" | "generic_secret")).collect();
    assert!(noisy.is_empty(), "{noisy:?}");
}

// ── secrets: positives ─────────────────────────────────────────────────────────────────

#[test]
fn login_objects_give_passwords_with_context_based_confidence() {
    let r = run(r#"
        const loginForm = { username: "svc-ops", password: "Tq7#Lm2x" };
        const smtp = { user: "mailer", pass: "vR9!kq2Wz8@Lp" };
        const shortOne = { email: "ops@example.org", password: "k7#Qz" };
        const db_password = "Hw4$Nf8pLq2!Xs";
        const alone = { pwd: "j3K#" };
    "#);
    let k = kinds(&r);
    let pw = |v: &str| k.iter().find(|(kind, val, _, _)| *kind == "password_literal" && *val == v).copied();
    assert_eq!(pw("Tq7#Lm2x").map(|x| x.3), Some(Confidence::Medium), "{k:?}");
    assert_eq!(pw("vR9!kq2Wz8@Lp").map(|x| x.3), Some(Confidence::Medium), "{k:?}");
    // 5-7 characters: only with a login context, and then low
    assert_eq!(pw("k7#Qz").map(|x| x.3), Some(Confidence::Low), "{k:?}");
    // no login context: still reported, low
    assert_eq!(pw("Hw4$Nf8pLq2!Xs").map(|x| x.3), Some(Confidence::Low), "{k:?}");
    assert!(pw("j3K#").is_none(), "{k:?}");
}

#[test]
fn public_provider_identifiers_are_classified() {
    let r = run(r#"
        const conn = "InstrumentationKey=4f1c2a7e-9b3d-4e8f-a1c6-2d5b7e9f0a3c;IngestionEndpoint=https://westeurope-1.in.applicationinsights.azure.com/";
        const msalConfig = { auth: { clientId: "7a2e4c9f-1b3d-4f6a-8c2e-5d7b9f1a3c4e", authority: "https://login.microsoftonline.com/common" } };
        const captcha = { siteKey: "3e9c1a5f-7b2d-4c8e-9f1a-6d3b5e7c9a2f" };
        const RECAPTCHA_SITE_KEY = "6LdQ2kXpAAAAAJ7rTm4WnZ9cVb3Ls8Hq1Ye5Fg0K";
        const recaptchaKey = "6LfB7mNqAAAAAK2wPx9Rt4Yh6Jd1Sc8Vz3Gn5Ql0";
    "#);
    let k = kinds(&r);
    for (kind, value) in [
        ("azure_appinsights_key", "4f1c2a7e-9b3d-4e8f-a1c6-2d5b7e9f0a3c"),
        ("msal_client_id", "7a2e4c9f-1b3d-4f6a-8c2e-5d7b9f1a3c4e"),
        ("hcaptcha_site_key", "3e9c1a5f-7b2d-4c8e-9f1a-6d3b5e7c9a2f"),
        ("recaptcha_site_key", "6LdQ2kXpAAAAAJ7rTm4WnZ9cVb3Ls8Hq1Ye5Fg0K"),
        ("recaptcha_site_key", "6LfB7mNqAAAAAK2wPx9Rt4Yh6Jd1Sc8Vz3Gn5Ql0"),
    ] {
        assert!(k.iter().any(|(kk, v, c, _)| *kk == kind && *v == value && *c == SecretClass::Public), "{kind}: {k:?}");
    }
}

#[test]
fn a_documentation_example_does_not_mask_a_live_assignment() {
    let key = concat!("sk_l", "ive_51Qm7Zt2Xv9Rk4Wp8Yn3Hc6Jd");
    let src = format!(
        "/**\n * Example:\n * @example stripe.init(\"{key}\")\n */\nfunction init(k) {{}}\nconst stripeSecret = \"{key}\";\nuse(\"{key}\");\n"
    );
    let r = run(&src);
    let s = r.secrets.iter().find(|s| s.value == key).unwrap_or_else(|| panic!("{:?}", kinds(&r)));
    assert_eq!(s.class, SecretClass::Sensitive, "{s:?}");
    assert_eq!(s.location.line, 6, "{s:?}");
    assert!(s.also_at.iter().any(|l| l.line == 3) && s.also_at.iter().any(|l| l.line == 7), "{s:?}");
}
