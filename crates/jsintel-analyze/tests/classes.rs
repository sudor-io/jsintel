//! Classes: `this.request(…)`, instance calls and Angular services.

use jsintel_analyze::{Options, analyze};
use jsintel_core::{Confidence, Endpoint, Report};

fn run(src: &str) -> Report {
    analyze("t.js", src, &Options::default())
}

fn urls(r: &Report) -> Vec<(Option<String>, String, String)> {
    r.endpoints.iter().map(|e| (e.method.clone(), e.url.clone(), e.source.clone())).collect()
}

fn find<'r>(r: &'r Report, method: &str, url: &str) -> &'r Endpoint {
    r.endpoints
        .iter()
        .find(|e| e.method.as_deref() == Some(method) && e.url == url)
        .unwrap_or_else(|| panic!("missing {method} {url}; got {:#?}", urls(r)))
}

#[test]
fn api_class_with_request_method() {
    let r = run(r#"
        class Api {
            constructor() { this.base = "https://api.example.com/v1"; }
            request(path, opts) { return fetch(this.base + path, opts); }
            getUser(id) { return this.request("/users/" + id); }
            deleteUser(id) { return this.request("/users/" + id, { method: "DELETE" }); }
            static health() { return fetch("/healthz"); }
        }
        const api = new Api();
        api.getUser(me.id);
        api.deleteUser(7);
    "#);
    let e = find(&r, "GET", "https://api.example.com/v1/users/{me.id}");
    assert_eq!(e.source, "fetch+wrapper");
    assert_eq!(e.confidence, Confidence::High);
    find(&r, "DELETE", "https://api.example.com/v1/users/7");
    find(&r, "GET", "/healthz");
    // The method templates are dropped: they have real callers.
    assert!(r.endpoints.iter().all(|e| !e.url.contains("{path}")), "{:?}", urls(&r));
}

#[test]
fn axios_instance_on_this() {
    let r = run(r#"
        class Orders {
            constructor() { this.http = axios.create({ baseURL: "https://shop.example.com/api" }); }
            list = (page) => this.http.get("/orders", { params: { page } });
            cancel(id) { return this.http.post(`/orders/${id}/cancel`, { reason }); }
        }
    "#);
    let e = find(&r, "GET", "https://shop.example.com/api/orders");
    assert_eq!(e.confidence, Confidence::High);
    assert_eq!(e.query_params, ["page"]);
    let e = find(&r, "POST", "https://shop.example.com/api/orders/{id}/cancel");
    assert_eq!(e.body_params, ["reason"]);
}

#[test]
fn minified_angular_service() {
    // What Angular's compiler emits: HttpClient injected, property name kept.
    let r = run(r#"
        let s = (() => { class t { constructor(e) { this.http = e; this.base = "/api/v2"; }
            getProfile() { return this.http.get(this.base + "/profile"); }
            save(e) { return this.http.put(`${this.base}/profile`, e); } }
            return t; })();
    "#);
    let e = find(&r, "GET", "/api/v2/profile");
    assert_eq!(e.source, "angular-http");
    assert_eq!(e.confidence, Confidence::High);
    find(&r, "PUT", "/api/v2/profile");
}

#[test]
fn this_in_a_plain_function_is_not_the_class() {
    let r = run(r#"
        class A { constructor() { this.base = "https://a.example.com"; }
            run() { return [1].map(function () { return fetch(this.base + "/x"); }); } }
    "#);
    // `this` inside `function () {}` isn't the instance: no base URL.
    assert!(r.endpoints.iter().all(|e| !e.url.starts_with("https://a.example.com/x")), "{:?}", urls(&r));
}
