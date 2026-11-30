use jsintel_analyze::{Options, analyze};
use jsintel_core::{Confidence, Endpoint, Report};

fn run(src: &str) -> Report {
    analyze("t.js", src, &Options::default())
}

fn find<'r>(r: &'r Report, method: &str, url: &str) -> &'r Endpoint {
    r.endpoints
        .iter()
        .find(|e| e.method.as_deref() == Some(method) && e.url == url)
        .unwrap_or_else(|| panic!("missing {method} {url}; got {:#?}", r.endpoints.iter().map(|e| (e.method.clone(), e.url.clone(), e.source.clone())).collect::<Vec<_>>()))
}

#[test]
fn request_helper_with_options() {
    let r = run(r#"
        const BASE = "https://api.example.com";
        function request(path, opts) { return fetch(BASE + path, opts); }
        request("/users", { method: "POST", body: JSON.stringify({ name, email }) });
        request("/users/" + id);
    "#);
    let e = find(&r, "POST", "https://api.example.com/users");
    assert_eq!(e.body_params, ["name", "email"]);
    assert_eq!(e.source, "fetch+wrapper");
    assert_eq!(e.confidence, Confidence::High);
    find(&r, "GET", "https://api.example.com/users/{id}");
    // The helper's own template is dropped once real calls exist.
    assert!(r.endpoints.iter().all(|e| !e.url.contains("{path}")), "{:?}", r.endpoints);
}

#[test]
fn wrappers_of_wrappers() {
    let r = run(r#"
        const http = (method, url, data) => fetch("/api" + url, { method, body: JSON.stringify(data) });
        const get = (url) => http("GET", url);
        const post = (url, data) => http("POST", url, data);
        get("/items");
        post("/items", { sku, qty });
    "#);
    find(&r, "GET", "/api/items");
    assert_eq!(find(&r, "POST", "/api/items").body_params, ["sku", "qty"]);
}

#[test]
fn minified_module_helpers() {
    let r = run(r#"
        (function(e,t,n){
            var i="https://x.example.com/v2";
            function o(e,t){return fetch(i+e,t)}
            t.getUser=function(e){return o("/users/"+e)};
            t.delUser=function(e){return o("/users/"+e,{method:"DELETE"})};
        })
    "#);
    find(&r, "GET", "https://x.example.com/v2/users/{e}");
    find(&r, "DELETE", "https://x.example.com/v2/users/{e}");
}

#[test]
fn object_of_methods_with_axios() {
    let r = run(r#"
        const base = "/svc";
        const api = {
            get(u, params) { return axios.get(base + u, { params }); },
            post: function (u, d) { return axios.post(base + u, d); },
        };
        api.get("/reports", { year, month });
        api.post("/orders", { sku });
    "#);
    assert_eq!(find(&r, "GET", "/svc/reports").query_params, ["year", "month"]);
    assert_eq!(find(&r, "POST", "/svc/orders").body_params, ["sku"]);
}

#[test]
fn xhr_helper_with_method_parameter() {
    let r = run(r#"
        function send(m, u) { var x = new XMLHttpRequest(); x.open(m, "/legacy" + u); x.send(); }
        send("PUT", "/profile");
    "#);
    find(&r, "PUT", "/legacy/profile");
}

#[test]
fn uncalled_wrapper_keeps_its_template() {
    let r = run(r#"export function call(p) { return fetch("/api/" + p); }"#);
    find(&r, "GET", "/api/{p}");
}

#[test]
fn recursion_and_self_reference_terminate() {
    let r = run(r#"
        function a(u) { return b(u); }
        function b(u) { return a(u) || fetch("/r" + u); }
        a("/x");
    "#);
    find(&r, "GET", "/r/x");
}

#[test]
fn destructured_options_with_defaults() {
    // Gitea's fetch helpers (minified): method comes from a destructured, defaulted option.
    let r = run(r#"
        function hn(e, {method: t = `GET`, data: n, ...i} = {}) { return fetch(e, {method: t, ...i}); }
        var gn = (e, t) => hn(e, {method: `GET`, ...t}), Z = (e, t) => hn(e, {method: `POST`, ...t});
        Z(`${base}/user/settings/update_preferences`, {data: {codeEditor: 1}});
        gn(`${base}/user/stopwatches`);
        hn(`${base}/notifications/new`);
        hn(`${base}/repo/delete`, {method: "DELETE"});
    "#);
    find(&r, "POST", "{base}/user/settings/update_preferences");
    find(&r, "GET", "{base}/user/stopwatches");
    find(&r, "GET", "{base}/notifications/new");
    find(&r, "DELETE", "{base}/repo/delete");
}
