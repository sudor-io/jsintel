//! Launch-fix step 3 (W3): endpoints named by the markup of an HTML document
//! (`source: "html-attribute"`). Synthetic saved page.

use jsintel_analyze::{Options, analyze};
use jsintel_core::Confidence;

const PAGE: &str = r##"<!doctype html>
<html><head>
<meta http-equiv="refresh" content="30; url=/session/keepalive">
<link rel="stylesheet" href="/static/site.css">
<script src="/static/app.js"></script>
<script>var inline = 1;</script>
<style>.x { background: url(/img/bg.png) }</style>
</head><body>
<a href="/account/orders?page=2">Orders</a>
<a href=/help/contact>Contact</a>
<a href="https://partner.example.test/landing">Partner</a>
<a href="https://partner.example.test/api/v1/status?x=1">Status</a>
<img src="https://cdn.example.test/img/hero.jpg?resize=1024">
<a href="/category/tools#wheels">Tools</a>
<a href="relative/page.html">Relative</a>
<a href="&#x2F;api&#x2F;v2&#x2F;export">Export</a>
<a href="/files%2Freport">Report</a>
<a href="mailto:team@example.test">Mail</a>
<a href="javascript:void(0)">Nothing</a>
<a href="#top">Top</a>
<img src="/img/logo.png" srcset="/img/logo@2x.png 2x, /img/logo@3x.png 3x">
<form action="/api/v1/subscribe" method="post"><button formaction="/api/v1/unsubscribe">x</button></form>
<div hx-delete="/api/items/42" data-endpoint="/api/v1/widgets"></div>
<!-- <a href="/hidden/in-comment">hidden</a> -->
</body></html>
"##;

fn endpoints() -> Vec<(Option<String>, String, String, Confidence)> {
    analyze("page.html", PAGE, &Options::default())
        .endpoints
        .into_iter()
        .map(|e| (e.method, e.url, e.source, e.confidence))
        .collect()
}

fn find(url: &str) -> Option<(Option<String>, String, Confidence)> {
    endpoints().into_iter().find(|(_, u, _, _)| u == url).map(|(m, _, s, c)| (m, s, c))
}

#[test]
fn links_forms_and_requests_in_markup_are_endpoints() {
    let all = endpoints();
    for url in ["/account/orders?page=2", "/help/contact", "/session/keepalive", "/api/v1/widgets"] {
        let (_, source, conf) = find(url).unwrap_or_else(|| panic!("{url} missing: {all:?}"));
        assert_eq!(source, "html-attribute", "{url}");
        assert_eq!(conf, Confidence::Medium, "{url}: a path on the page's own site");
    }
    assert_eq!(find("/api/v1/subscribe").map(|f| f.0), Some(Some("POST".to_string())), "{all:?}");
    assert!(find("/api/v1/unsubscribe").is_some(), "{all:?}");
    assert_eq!(find("/api/items/42").map(|f| f.0), Some(Some("DELETE".to_string())), "{all:?}");
}

#[test]
fn attribute_values_are_decoded() {
    let all = endpoints();
    assert!(find("/api/v2/export").is_some(), "character references: {all:?}");
    assert!(find("/files/report").is_some(), "%2F: {all:?}");
}

#[test]
fn absolute_links_are_kept_only_when_they_name_an_api() {
    let all = endpoints();
    assert!(find("https://partner.example.test/landing").is_none(), "another site's page: {all:?}");
    let (_, _, conf) = find("https://partner.example.test/api/v1/status?x=1").unwrap_or_else(|| panic!("{all:?}"));
    assert_eq!(conf, Confidence::Low);
}

#[test]
fn fragments_relative_strings_and_assets_with_queries_are_handled() {
    let all = endpoints();
    assert!(find("/category/tools").is_some(), "fragment stripped: {all:?}");
    assert!(!all.iter().any(|(_, u, _, _)| u.contains('#') || u.contains("relative/page") || u.contains("hero.jpg")), "{all:?}");
}

#[test]
fn assets_schemes_fragments_comments_and_styles_are_not_endpoints() {
    let all = endpoints();
    for (_, url, _, _) in &all {
        assert!(
            !(url.ends_with(".png") || url.ends_with(".css") || url.ends_with(".js") || url.starts_with("mailto:") || url.starts_with("javascript:") || url.starts_with('#') || url.contains("in-comment")),
            "{url} should not be an endpoint: {all:?}"
        );
    }
}
