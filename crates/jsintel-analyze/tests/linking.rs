//! Cross-module linking for webpack bundles, within one file and across files.

use jsintel_analyze::{ModuleTable, Options, analyze, analyze_linked};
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
fn commonjs_client_exported_from_another_module() {
    // webpack 4: module 1 exports an axios instance, module 60 uses it.
    let r = run(r#"
        (self.webpackChunk = self.webpackChunk || []).push([[1], {
            1: function (e, t, n) {
                var a = n(9669), i = a.create({ baseURL: "https://api.example.com/v3" });
                t.client = i;
            },
            60: function (e, t, n) {
                t.invoices = function (y) { return n(1).client.get("/billing/invoices", { params: { year: y } }); };
            }
        }]);
    "#);
    let e = find(&r, "GET", "https://api.example.com/v3/billing/invoices");
    assert_eq!(e.confidence, Confidence::High);
    assert_eq!(e.source, "axios");
    assert_eq!(e.query_params, ["year"]);
}

#[test]
fn esm_exports_and_imported_wrapper() {
    // webpack 5: `n.d(t, {getUser: () => o})`, imported as `var r = n(12)`, called as `(0, r.getUser)(…)`.
    let r = run(r#"
        var __webpack_modules__ = {
            12: (e, t, n) => {
                n.d(t, { getUser: () => o, deleteUser: function () { return s; } });
                function o(id) { return fetch("/api/users/" + id); }
                function s(id) { return fetch("/api/users/" + id, { method: "DELETE" }); }
            },
            40: (e, t, n) => {
                var r = n(12);
                (0, r.getUser)(me.id);
                r.deleteUser(42);
            }
        };
    "#);
    let e = find(&r, "GET", "/api/users/{me.id}");
    assert_eq!(e.source, "fetch+wrapper");
    find(&r, "DELETE", "/api/users/42");
    // The wrapper's own template is dropped because it has real callers.
    assert!(r.endpoints.iter().all(|e| !e.url.contains("{id}")), "{:?}", urls(&r));
}

#[test]
fn module_exports_object() {
    let r = run(r#"
        var m = {
            7: function (e, t, n) { e.exports = { API: "https://api.example.com/v2" }; },
            8: function (e, t, n) { var c = n(7); fetch(c.API + "/orders", { method: "POST" }); }
        };
    "#);
    find(&r, "POST", "https://api.example.com/v2/orders");
}

#[test]
fn reassigned_exports_param_is_a_plain_variable() {
    let r = run(r#"
        var m = { 3: function (e, t, n) { var t = "/api/v2/search"; return fetch(t + "?q=1"); } };
    "#);
    find(&r, "GET", "/api/v2/search?q=1");
}

const LIB: &str = r#"
(self.webpackChunk = self.webpackChunk || []).push([[792], {
    1: function (e, t, n) {
        var a = n(9669), i = a().create({ baseURL: "https://api.example.com/v3" });
        t.client = i;
        t.BASE = "https://files.example.com";
        t.request = function (path, opts) { return fetch("/api" + path, opts); };
    }
}]);
"#;

const PAGE: &str = r#"
(self.webpackChunk = self.webpackChunk || []).push([[305], {
    60: function (e, t, n) {
        var h = n(1);
        t.invoices = function (y) { return h.client.get("/billing/invoices", { params: { year: y } }); };
        t.upload = function () { return h.request("/uploads", { method: "PUT", body: JSON.stringify({ name, size }) }); };
        t.icon = function (id) { return fetch(h.BASE + "/icons/" + id); };
    }
}]);
"#;

#[test]
fn across_files() {
    let opts = Options::default();
    let lib = analyze_linked("lib.js", LIB, &opts, &ModuleTable::default());
    assert!(lib.needs.contains(&"9669".to_string()));
    assert!(!lib.exports.is_empty());

    // Alone, the page can only guess.
    let alone = analyze_linked("page.js", PAGE, &opts, &ModuleTable::default());
    assert_eq!(alone.needs, ["1"]);
    assert!(lib.exports.provides(&alone.needs));
    let guess = alone.report.endpoints.iter().find(|e| e.url.ends_with("/billing/invoices")).unwrap();
    assert_eq!(guess.confidence, Confidence::Medium);

    // Linked with the library's exports, everything resolves.
    let linked = analyze_linked("page.js", PAGE, &opts, &lib.exports).report;
    let e = find(&linked, "GET", "https://api.example.com/v3/billing/invoices");
    assert_eq!(e.confidence, Confidence::High);
    let e = find(&linked, "PUT", "/api/uploads");
    assert_eq!(e.body_params, ["name", "size"]);
    assert_eq!(e.source, "fetch+wrapper");
    find(&linked, "GET", "https://files.example.com/icons/{id}");
    // A hole from the other file never picks up a value from this one.
    assert!(linked.endpoints.iter().all(|e| !e.url.contains('#')), "{:?}", urls(&linked));
}

/// Vite/Rollup ES modules: a client and a wrapper exported by one chunk, used by another.
#[test]
fn es_module_imports_across_files() {
    let opts = Options::default();
    let lib = r#"
        import axios from "./vendor-9c1d.js";
        const http = axios.create({ baseURL: "https://api.example.com/v2" });
        function getUser(id) { return http.get("/users/" + id); }
        export { http as h, getUser as g };
        export default http;
    "#;
    let main = r#"
        import { h as client, g as loadUser } from "./api-3f2a.js";
        import api from "/assets/api-3f2a.js?v=7";
        client.post("/orders", { sku: 1, qty: 2 });
        loadUser(5);
        api.delete("/sessions/current");
    "#;
    let a = analyze_linked("https://app.example.com/assets/api-3f2a.js", lib, &opts, &ModuleTable::default());
    let first = analyze_linked("https://app.example.com/assets/index-77aa.js", main, &opts, &ModuleTable::default());
    assert_eq!(first.needs, ["esm:api-3f2a_js"]);
    let mut table = ModuleTable::default();
    table.extend(a.exports);
    assert!(table.provides(&first.needs));
    let r = analyze_linked("https://app.example.com/assets/index-77aa.js", main, &opts, &table).report;
    let post = find(&r, "POST", "https://api.example.com/v2/orders");
    assert_eq!(post.body_params, ["sku", "qty"]);
    find(&r, "GET", "https://api.example.com/v2/users/5"); // the constant argument is substituted
    find(&r, "DELETE", "https://api.example.com/v2/sessions/current");
}
