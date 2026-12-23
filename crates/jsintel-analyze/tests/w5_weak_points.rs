//! Weak points found on real sites (round 3): client builds that state a version in ways the
//! library engine did not read, public identifiers reported as leads, credentials in JSON held
//! inside strings, and page links. All inputs are written for these tests; keys are generated.

use jsintel_analyze::{Options, analyze};
use jsintel_core::{Confidence, Library, Report, SecretClass};

fn run(name: &str, src: &str) -> Report {
    let mut o = Options::default();
    o.show_secrets = true;
    analyze(name, src, &o)
}

fn lib(src: &str, name: &str) -> Option<Library> {
    run("t.js", src).libraries.into_iter().find(|l| l.name == name)
}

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
const HEX: &str = "0123456789abcdef";

fn secret(name: &str, src: &str, value: &str) -> Option<(String, SecretClass, Confidence)> {
    run(name, src).secrets.into_iter().find(|s| s.value == value).map(|s| (s.kind, s.class, s.confidence))
}

#[test]
fn next_client_entry_states_its_version() {
    // app router: the version is a constant of the same module
    let l = lib("(()=>{const v=\"15.1.2\";window.next={version:v,appDir:!0};})();", "next").expect("next");
    assert_eq!((l.version.as_str(), l.identity_confidence.as_deref()), ("15.1.2", Some("medium")), "{l:?}");
    // pages router: read through another module, next to the entry's array helper
    let src = "var m={1:(e,t,r)=>{let H=\"14.2.9\",W=(0,S.default)(),z=e=>[].slice.call(e);},\
               2:(e,t,r)=>{var a=r(1);var other=\"3.2.1\";window.next={version:a.version,get router(){return a.router},emitter:a.emitter};}};";
    assert_eq!(lib(src, "next").expect("next").version, "14.2.9");
    // up to version 11 the entry publishes the whole module, and reads the page's data block
    let old = "var m={1:(e,t,r)=>{var n=r(2);window.next=n,n.default()},\
               2:(e,t)=>{var a=JSON.parse(document.getElementById(\"__NEXT_DATA__\").textContent),u=\"4.5.6\";\
               t.version=\"10.0.7\";var o=function(e){return[].slice.call(e)};}};";
    let l = lib(old, "next").expect("next");
    assert_eq!((l.version.as_str(), l.identity_confidence.as_deref()), ("10.0.7", Some("medium")), "{l:?}");
    assert!(lib(&old.replace("__NEXT_DATA__", "slides"), "next").is_none());
}

#[test]
fn next_without_a_readable_version_is_named_without_one() {
    let src = "var a=r(1),x=\"3.2.1\",y=\"4.5.6\";window.next={version:a.version,get router(){return a.router}};";
    let l = lib(src, "next").expect("next");
    assert_eq!(l.version, "unknown", "{l:?}");
    assert!(lib("window.next=function(){return 1};var v=\"1.2.3\";", "next").is_none());
    assert!(lib("carousel.next={version:\"1.2.3\"};", "next").is_none());
}

#[test]
fn react_dom_names_its_version_when_it_registers() {
    for v in ["18.3.1", "19.9.0-canary-0a1b2c3d-20200101"] {
        let src = format!("var c={{findFiberByHostInstance:f,bundleType:0,version:\"{v}\",rendererPackageName:\"react-dom\"}};");
        let l = lib(&src, "react-dom").expect("react-dom");
        assert_eq!((l.version.as_str(), l.version_status.as_deref()), (v, Some("exact")), "{l:?}");
    }
    // another renderer's registration does not name react-dom
    let src = "var c={bundleType:0,version:\"9.1.0\",rendererPackageName:\"@acme/renderer\"};";
    assert!(lib(src, "react-dom").is_none());
}

#[test]
fn ua_parser_is_read_from_its_static_api() {
    let api = "Z.BROWSER=q([b,c]),Z.CPU=q([a]),Z.DEVICE=q([m,d]),Z.ENGINE=Z.OS=q([b,c])";
    let l = lib(&format!("var Z=function(){{}};Z.VERSION=\"1.0.99\",{api};"), "ua-parser-js").expect("ua-parser-js");
    assert_eq!((l.version.as_str(), l.identity_confidence.as_deref()), ("1.0.99", Some("medium")), "{l:?}");
    // a version on another object, or without the whole API, says nothing
    assert!(lib(&format!("var Y={{}},Z={{}};Y.VERSION=\"1.0.99\",{api};"), "ua-parser-js").is_none());
    assert!(lib("var Z={};Z.VERSION=\"1.0.99\",Z.BROWSER=1,Z.OS=2;", "ua-parser-js").is_none());
}

#[test]
fn public_identifiers_are_public_not_leads() {
    let id = chars(1, 24, "abcdefghijklmnopqrstuvwxyz0123456789");
    let site = format!("6L{}", chars(2, 38, ALNUM));
    for (src, value) in [
        (format!("var c={{clientId:\"{id}\"}};"), &id),
        (format!("var c={{FB_APPID:\"{id}\"}};"), &id),
        (format!("var c={{SEGMENT_WRITE_KEY:\"{id}\"}};"), &id),
        (format!("var c={{RECAPTCHA_ENTERPRISE_SCORE_KEY:\"{site}\"}};"), &site),
        (format!("el.setAttribute('data-sitekey', '{site}');"), &site),
    ] {
        let found = secret("t.js", &src, value).unwrap_or_else(|| panic!("{src}"));
        assert_eq!(found.1, SecretClass::Public, "{src}: {found:?}");
    }
    // a name that says secret is never public
    let src = format!("var c={{clientIdSecret:\"{id}\",recaptchaServerKey:\"{}\"}};", chars(3, 32, ALNUM));
    assert!(run("t.js", &src).secrets.iter().all(|s| s.class != SecretClass::Public), "{:?}", run("t.js", &src).secrets);
}

#[test]
fn visit_tokens_and_object_keys_are_not_leads() {
    let uuid = format!("{}-{}-{}-{}-{}", chars(4, 8, HEX), chars(5, 4, HEX), chars(6, 4, HEX), chars(7, 4, HEX), chars(8, 12, HEX));
    let v = chars(9, 32, ALNUM);
    for src in [
        format!("var a={{acme_visitor_token:\"{uuid}\",acme_visit_token:\"{uuid}\"}};"),
        format!("var a={{_objectKey:\"{v}\"}};"),
        format!("self.push([1,\"{{\\\"_key\\\":\\\"{}\\\",\\\"_type\\\":\\\"block\\\"}}\"]);", chars(11, 22, ALNUM)),
    ] {
        assert!(run("t.js", &src).secrets.is_empty(), "{src}: {:?}", run("t.js", &src).secrets);
    }
}

#[test]
fn credentials_in_json_inside_a_string_are_read() {
    let key = chars(10, 32, HEX);
    // a page's state serialised twice in a data block, which no syntax tree holds
    let page = format!(
        "<!doctype html><html><body><script id=\"state\" type=\"application/json\">{{\"env\":\"{{\\\"ALGOLIA_API_KEY\\\":\\\"{key}\\\",\\\"title\\\":\\\"hello-world-page\\\"}}\"}}</script></body></html>"
    );
    let found = secret("p.html", &page, &key).unwrap_or_else(|| panic!("{:?}", run("p.html", &page).secrets));
    assert_eq!((found.0.as_str(), found.1), ("algolia_api_key", SecretClass::Unknown));
    assert_eq!(run("p.html", &page).secrets.len(), 1);
    // the name decides what an Algolia key is
    for (name, kind, class) in [("algoliaAdminKey", "algolia_admin_key", SecretClass::Sensitive), ("algoliaSearchKey", "algolia_search_key", SecretClass::Public)] {
        let found = secret("t.js", &format!("var c={{{name}:\"{key}\"}};"), &key).expect(name);
        assert_eq!((found.0.as_str(), found.1), (kind, class));
    }
}

#[test]
fn page_links_are_their_own_type() {
    let page = r##"<!doctype html><html><head>
<link rel="canonical" href="https://www.example.test/en/home">
<link rel="stylesheet" href="https://cdn.example.test/site.css">
</head><body>
<a href="https://other.example.test/pricing#plans">Pricing</a>
<a href="https://other.example.test/pricing">Pricing again</a>
<a href="guide/start?x=1&amp;y=2">Guide</a>
<a href="/account/orders">Orders</a>
<a href="mailto:a@example.test">Mail</a> <a href="javascript:void(0)">x</a> <a href="#top">Top</a>
<a href="{{ url }}">template</a> <a href="/files/logo.png">logo</a>
<iframe src="https://video.example.test/embed/1"></iframe>
<!-- <a href="https://hidden.example.test/x">hidden</a> -->
<script>var s = '<a href="https://script.example.test/x">';</script>
</body></html>"##;
    let r = run("p.html", page);
    let links: Vec<&str> = r.links.iter().map(|l| l.url.as_str()).collect();
    assert_eq!(
        links,
        ["https://www.example.test/en/home", "https://other.example.test/pricing", "guide/start?x=1&y=2", "https://video.example.test/embed/1"]
    );
    // what is an endpoint already is not repeated, and links add no endpoint
    assert!(r.endpoints.iter().any(|e| e.url == "/account/orders"));
    assert!(!r.endpoints.iter().any(|e| links.contains(&e.url.as_str())));
    assert_eq!(r.links[1].location.line, 5);
    assert!(run("t.js", "var a = '<a href=\"https://other.example.test/p\">';").links.is_empty());
}

#[test]
fn thousands_of_markup_comments_do_not_slow_a_page_down() {
    let filler = "var a=1;".repeat(20_000);
    let page = format!(
        "<!doctype html><html><body>{}<!-- <script>fetch('/api/v1/hidden')</script> --><script>{filler}fetch('/api/v1/first')</script>{}<script>fetch('/api/v1/second')</script></body></html>",
        "<!--[--><p>x</p><!--]-->".repeat(4_000),
        "<!---->".repeat(500)
    );
    let started = std::time::Instant::now();
    let r = run("p.html", &page);
    // under a second; it took minutes when every comment searched for the next script again
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    let urls: Vec<&str> = r.endpoints.iter().map(|e| e.url.as_str()).collect();
    assert_eq!(urls, ["/api/v1/first", "/api/v1/second"]);
}
