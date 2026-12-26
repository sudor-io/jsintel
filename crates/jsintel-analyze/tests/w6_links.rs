//! Links held as data (round 3): JSON blocks and attributes of a page, JSON inside JavaScript
//! strings, resource hints, link-named attributes, AngularJS templates, and addresses chosen by
//! environment. All inputs are written for these tests.

use jsintel_analyze::{Options, analyze};
use jsintel_core::{LinkSource, Report};

fn run(name: &str, src: &str) -> Report {
    analyze(name, src, &Options::default())
}

fn links(r: &Report, source: LinkSource) -> Vec<&str> {
    r.links.iter().filter(|l| l.source == source).map(|l| l.url.as_str()).collect()
}

#[test]
fn json_blocks_of_a_page_hold_links() {
    let page = r##"<!doctype html><html><head>
<script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization",
 "url":"https://www.example.test/about","sameAs":["https://social.example.test/acme","https://schema.org/InStock"]}</script>
<script id="d" type="application/json">{"nav":[{"path":"/seller/orders#new","label":"and/or"},{"path":"/seller/orders"}],
 "logo":"/img/logo.png","model":"/m/chair.glb","src":"/app/src/main.tsx","re":"/ab+c/gi","type":"text/html",
 "img":"/9j/4AAQSkZJRgABAQAAAQABAAD/2wBD","tpl":"/{{lang}}/home","api":"/api/v2/stock?sku=1","docs":"/docs/api/v2/stock",
 "nested":"{\"href\":\"\/help\/returns\",\"u\":\"https:\u002F\u002Fhelp.example.test\u002Fa\"}","jcr":"/content/x/jcr:content/root"}</script>
<!-- <script type="application/json">{"path":"/hidden/page"}</script> -->
<script type="importmap">{"imports":{"x":"/modules/x"}}</script>
</head><body><div data-page='{"next":"/team/list"}' data-cfg="{&quot;to&quot;:&quot;/plans/pro&quot;}"></div></body></html>"##;
    let r = run("p.html", page);
    assert_eq!(
        links(&r, LinkSource::Data),
        [
            "https://www.example.test/about",
            "https://social.example.test/acme",
            "/seller/orders",
            "/api/v2/stock?sku=1",
            "/docs/api/v2/stock",
            "/help/returns",
            "https://help.example.test/a",
            "/team/list",
            "/plans/pro",
        ]
    );
    // data is not code: nothing in it is an endpoint
    assert!(r.endpoints.is_empty(), "{:?}", r.endpoints);
    // the place is the document's own
    let l = r.links.iter().find(|l| l.url == "/seller/orders").unwrap();
    assert_eq!(l.location.line, 4);
}

#[test]
fn json_inside_javascript_strings_holds_links() {
    let src = r#"var a = JSON.parse('{"items":[{"label":"Shop","link":"https://shop.example.test/en"},{"link":"/support/contact"}]}');
self.stream.push([1, "7:[\"$\",\"$L1\",null,{\"href\":\"/guides/start?ref=1\",\"className\":\"a/b\"}]\n8:T4,it's \"odd\n9:{\"to\":\"/guides/next\"}"]);
var t = `{"path":"/status/history","x":1}`;
var plain = 'say "yes", or "/no"';"#;
    let r = run("t.js", src);
    assert_eq!(
        links(&r, LinkSource::Data),
        ["https://shop.example.test/en", "/support/contact", "/guides/start?ref=1", "/guides/next", "/status/history"]
    );
    assert_eq!(r.links[2].location.line, 2);
}

#[test]
fn what_is_reported_elsewhere_is_not_repeated() {
    let src = r#"fetch("/orders/list"); var s = '{"a":"/orders/list","b":"/orders/open"}';"#;
    let r = run("t.js", src);
    assert_eq!(links(&r, LinkSource::Data), ["/orders/open"]);
    assert_eq!(r.endpoints.iter().filter(|e| e.url == "/orders/list").count(), 1);
}

#[test]
fn hosts_a_page_connects_to_and_link_attributes() {
    let page = r#"<html><head><link rel="preconnect" href="https://cdn.example.test" crossorigin>
<link rel="dns-prefetch" href="//img.example.test"><link rel="stylesheet" href="https://css.example.test/a"></head>
<body><div data-href="https://buy.example.test/item/7">Buy</div><p data-link-count="//3"></p>
<div data-nodes-url="https://a.example.test,https://b.example.test"></div></body></html>"#;
    let r = run("p.html", page);
    assert_eq!(links(&r, LinkSource::ResourceHint), ["https://cdn.example.test", "//img.example.test"]);
    assert_eq!(links(&r, LinkSource::Markup), ["https://buy.example.test/item/7"]);
}

#[test]
fn angular_templates_are_listed_unless_bundled() {
    let src = r#"app.config(function(p){p.when("/a",{templateUrl:"views/a.html"}).when("/b",{templateUrl:"/views/b.html"})});
app.run(["$templateCache",function(c){c.put("views/b.html","<p>b</p>")}]);var o={templateUrl:"a b.html",other:"views/c.html"};"#;
    assert_eq!(links(&run("t.js", src), LinkSource::Template), ["views/a.html"]);
}

#[test]
fn addresses_chosen_by_environment_are_kept() {
    let src = r#"async function key(){const u={sandbox:"https://keys-test.example.test",production:"https://keys.example.test"}[env()?"sandbox":"production"]+"/pub/";
return client.request({baseURL:base,method:"get",url:u})}"#;
    let urls: Vec<String> = run("t.js", src).endpoints.into_iter().map(|e| e.url).collect();
    for host in ["https://keys-test.example.test", "https://keys.example.test"] {
        assert!(urls.iter().any(|u| u.starts_with(host)), "{host}: {urls:?}");
    }
    // when the call says which one it uses, the other choice is not reported
    let src = r#"const flag=false,root=flag?"https://live.example.test/beta":"https://live.example.test/main";new EventSource(root+"/feed");"#;
    let urls: Vec<String> = run("t.js", src).endpoints.into_iter().map(|e| e.url).collect();
    assert_eq!(urls, ["https://live.example.test/main/feed"]);
    // a constant a reported call contains is still reported once, inside the call
    let urls: Vec<String> = run("t.js", r#"const base="https://api.example.test";fetch(base+"/v1/users");"#).endpoints.into_iter().map(|e| e.url).collect();
    assert_eq!(urls, ["https://api.example.test/v1/users"]);
}

#[test]
fn large_and_broken_data_is_read_in_linear_time() {
    let block = format!("<html><script type=\"application/json\">{{\"a\":[{}\"/end/page\"]}}</script></html>", "\"/x/yy\",\"\\\"{\\\\\\\"b\",".repeat(60_000));
    let quotes = format!("var s='{}';", "\"a/b\":\\\\\"".repeat(100_000));
    let t = std::time::Instant::now();
    assert!(links(&run("p.html", &block), LinkSource::Data).contains(&"/end/page"));
    run("t.js", &quotes);
    assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
}
