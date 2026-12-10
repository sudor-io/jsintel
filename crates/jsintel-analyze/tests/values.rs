//! URL values that need evaluation (conditions, `join`, `new URL`, functions returning URLs),
//! methods, and recognisers for server routes, NestJS, AngularJS DI, GraphQL clients and JSX
//! routes. Synthetic snippets only.

use jsintel_analyze::{Options, analyze};
use jsintel_core::{Confidence, Report};

fn run(src: &str) -> Report {
    analyze("t.js", src, &Options::default())
}

fn run_as(name: &str, src: &str) -> Report {
    analyze(name, src, &Options::default())
}

/// (method, url, confidence) of every endpoint at medium confidence or above.
fn eps(r: &Report) -> Vec<(String, String, Confidence)> {
    let mut v: Vec<_> = r
        .endpoints
        .iter()
        .filter(|e| e.confidence >= Confidence::Medium)
        .map(|e| (e.method.clone().unwrap_or_default(), e.url.clone(), e.confidence))
        .collect();
    v.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    v
}

fn all_urls(r: &Report) -> Vec<String> {
    r.endpoints.iter().map(|e| e.url.clone()).collect()
}

#[test]
fn constant_conditions_pick_their_branch() {
    let r = run(r#"
        const useBeta = true;
        const base = useBeta ? "/api/beta" : "/v1/subscriptions";
        const envBase = "";
        const root = envBase || "/api/vendors";
        const cfg = null;
        const host = cfg ?? "/api/v3";
        const prod = !0;
        const api = prod && "/api/prod";
        fetch(base + "/" + id, { method: "DELETE" });
        fetch(root + "/x", { method: "POST" });
        fetch(host + "/y");
        fetch(api + "/z");
    "#);
    assert_eq!(
        eps(&r),
        [
            ("DELETE".into(), "/api/beta/{id}".into(), Confidence::High),
            ("GET".into(), "/api/prod/z".into(), Confidence::High),
            ("GET".into(), "/api/v3/y".into(), Confidence::High),
            ("POST".into(), "/api/vendors/x".into(), Confidence::High),
        ]
    );
    // the constants' literals were consumed by the calls: no low-confidence leftovers,
    // not even the branch that is never taken
    for u in ["/api/beta", "/v1/subscriptions", "/api/vendors"] {
        assert!(!all_urls(&r).contains(&u.to_string()), "{u} in {:?}", all_urls(&r));
    }
}

#[test]
fn undecided_conditions_report_every_branch_at_medium() {
    let r = run(r#"
        const base = process.env.NODE_ENV === "production" ? "https://api.example.com" : "/api";
        fetch(base + "/users");
    "#);
    assert_eq!(
        eps(&r),
        [
            ("GET".into(), "/api/users".into(), Confidence::Medium),
            ("GET".into(), "https://api.example.com/users".into(), Confidence::Medium),
        ]
    );
    // a comparison of constants is decided
    let r = run(r#"const env = "prod"; const b = env === "prod" ? "/p" : "/d"; fetch(b + "/x");"#);
    assert_eq!(eps(&r), [("GET".into(), "/p/x".into(), Confidence::High)]);
    // a variable written twice is not a constant
    let r = run(r#"let beta = false; function on() { beta = true } const b = beta ? "/b" : "/s"; fetch(b + "/x");"#);
    assert_eq!(eps(&r).len(), 2);
}

#[test]
fn join_url_constructor_and_functions_returning_urls() {
    let r = run(r#"
        function serviceRoot() { return "/api/v2"; }
        const apiUrl = (p) => "/rest" + p;
        const u = new URL("/files/" + id, "https://cdn.example.com/base/");
        fetch(["", "api", "public", "orders", sku, "items"].join("/"), { method: "PATCH" });
        fetch(new URL("/internal/q/" + t, "https://api.example.com").href, { method: "PUT" });
        fetch(serviceRoot() + "/messages/" + ref);
        fetch(apiUrl("/users/" + uid));
        fetch(u.href);
        fetch(new URL("export", "https://h.example.com/v1/jobs").toString());
    "#);
    assert_eq!(
        eps(&r),
        [
            ("PATCH".into(), "/api/public/orders/{sku}/items".into(), Confidence::High),
            ("GET".into(), "/api/v2/messages/{ref}".into(), Confidence::High),
            ("GET".into(), "/rest/users/{uid}".into(), Confidence::High),
            ("PUT".into(), "https://api.example.com/internal/q/{t}".into(), Confidence::High),
            ("GET".into(), "https://cdn.example.com/files/{id}".into(), Confidence::High),
            ("GET".into(), "https://h.example.com/v1/export".into(), Confidence::High),
        ]
    );
    assert!(!all_urls(&r).contains(&"/api/v2".to_string()));
}

#[test]
fn methods_from_defaults_and_unresolved_methods() {
    let r = run(r#"
        function save(url, method = "PUT") { return fetch(url, { method: method }); }
        save("/api/a");
        save("/api/b", "DELETE");
        function send(method = "post") { const x = new XMLHttpRequest(); x.open(method, "/api/c"); }
        fetch("/api/d", { method: pick() });
    "#);
    assert_eq!(
        eps(&r),
        [
            ("PUT".into(), "/api/a".into(), Confidence::High),
            ("DELETE".into(), "/api/b".into(), Confidence::High),
            ("POST".into(), "/api/c".into(), Confidence::High),
            // a method we cannot resolve is not reported as GET, and not at high confidence
            ("".into(), "/api/d".into(), Confidence::Medium),
        ]
    );
}

#[test]
fn generic_request_wrapper_template_is_low_confidence() {
    let r = run(r#"
        const API = "/internal/api";
        export function request(path, opts) { return fetch(API + path, opts); }
        export function getUser(id) { return fetch("/api/users/" + id); }
    "#);
    // `request(path)`: the path is the caller's; `getUser(id)`: a real endpoint template
    assert_eq!(eps(&r), [("GET".into(), "/api/users/{id}".into(), Confidence::High)]);
    assert!(r.endpoints.iter().any(|e| e.url == "/internal/api{path}" && e.confidence == Confidence::Low));
}

#[test]
fn server_routes_nestjs_and_fastify() {
    let r = run_as(
        "c.ts",
        r#"
        import { Controller, Get, Put } from "@nestjs/common";
        @Controller("shipments")
        export class ShipmentsController {
            @Put(":slug") archive(@Param("slug") slug: string) { return {}; }
            @Get() list() { return []; }
        }
        @Controller({ path: "/v1/users/" })
        class Users { @Get(":id/roles") roles() {} }
        "#,
    );
    let got: Vec<(String, String)> = eps(&r).into_iter().map(|(m, u, _)| (m, u)).collect();
    assert_eq!(
        got,
        [
            ("GET".into(), "/shipments".into()),
            ("PUT".into(), "/shipments/:slug".into()),
            ("GET".into(), "/v1/users/:id/roles".into()),
        ]
    );
    let r = run(r#"
        app.route({ method: "GET", url: "/api/pods/:id", handler: h });
        server.route({ method: ["PUT", "PATCH"], path: "/api/items/{id}", handler: h });
    "#);
    let got: Vec<(String, String)> = eps(&r).into_iter().map(|(m, u, _)| (m, u)).collect();
    assert_eq!(
        got,
        [("PATCH".into(), "/api/items/{id}".into()), ("PUT".into(), "/api/items/{id}".into()), ("GET".into(), "/api/pods/:id".into())]
    );
}

#[test]
fn angularjs_http_config_and_dependency_injection() {
    let r = run(r#"
        function Service($http) { return $http({ method: "POST", url: "/api/a/" + id, data: { name } }); }
        angular.module("app").factory("Service", ["$http", Service]);
        angular.module("app").factory("Min", ["$http", function (t) { return t.get("/api/b"); }]);
        function M(e) { return e({ url: "/api/c" }); }
        M.$inject = ["$http"];
    "#);
    let got: Vec<(String, String)> = eps(&r).into_iter().map(|(m, u, _)| (m, u)).collect();
    assert_eq!(got, [("POST".into(), "/api/a/{id}".into()), ("GET".into(), "/api/b".into()), ("GET".into(), "/api/c".into())]);
    assert_eq!(r.endpoints.iter().find(|e| e.url == "/api/a/{id}").unwrap().body_params, ["name"]);
}

#[test]
fn graphql_client_endpoints() {
    let r = run(r#"
        const client = new ApolloClient({ uri: "/graphql", cache: new InMemoryCache() });
        const link = createHttpLink({ uri: "https://api.example.com/gql" });
        const g = new GraphQLClient("/v1/graphql");
    "#);
    let got: Vec<(String, String)> = eps(&r).into_iter().map(|(m, u, _)| (m, u)).collect();
    assert_eq!(
        got,
        [("POST".into(), "/graphql".into()), ("POST".into(), "/v1/graphql".into()), ("POST".into(), "https://api.example.com/gql".into())]
    );
}

#[test]
fn react_router_jsx_routes() {
    let r = run_as(
        "routes.jsx",
        r#"
        export const App = () => (
          <Routes>
            <Route path="/account/leads/create" element={<Page />} />
            <Route path="/users" element={<Layout />}>
              <Route path=":id" element={<User />} />
              <Route index element={<List />} />
            </Route>
            <Route path="*" element={<NotFound />} />
          </Routes>
        );
        const Old = () => <Switch><Route exact path={["/a/:x", "/b"]} component={A} /></Switch>;
        "#,
    );
    let routes: Vec<&str> = r.routes.iter().map(String::as_str).collect();
    assert_eq!(routes, ["/a/:x", "/account/leads/create", "/b", "/users", "/users/:id"]);
}

#[test]
fn parameters_through_bound_objects_formdata_and_search_params() {
    let r = run(r#"
        const listRecords = (sku, parent, amount) => {
          const form = new FormData();
          form.append("parent", parent);
          form.append("amount", amount);
          return fetch("/api/records/" + sku, { method: "PATCH", body: form });
        };
        function save(name, email) {
          const payload = { name, email, role: "user" };
          return fetch("/api/users", { method: "POST", body: JSON.stringify(payload) });
        }
        function search(q, page) {
          const params = new URLSearchParams({ q, page });
          return fetch("/api/search?" + params.toString());
        }
    "#);
    let get = |u: &str| r.endpoints.iter().find(|e| e.url.starts_with(u)).unwrap_or_else(|| panic!("{u}: {:?}", r.endpoints));
    assert_eq!(get("/api/records/").body_params, ["parent", "amount"]);
    assert_eq!(get("/api/users").body_params, ["name", "email", "role"]);
    assert_eq!(get("/api/search").query_params, ["q", "page"]);
}

/// A fatal syntax error later in the file (truncation, corrupted bytes) used to leave no syntax
/// tree at all; the intact code before it is analysed now, and the report says so.
#[test]
fn code_before_a_fatal_syntax_error_is_salvaged() {
    let src = "function ping() {\n  return fetch(\"/api/health/ping\");\n}\nconst x = {;\n\u{1}\u{2}%%%% }}} ((( garbage\n";
    let r = run(src);
    assert!(r.endpoints.iter().any(|e| e.url == "/api/health/ping"), "{:?}", r.endpoints);
    assert!(r.parse_errors > 0);
    let info = r.input.as_ref().unwrap();
    assert!(info.diagnostics.iter().any(|d| d.code == "parse-salvage"), "{:?}", info.diagnostics);
}

/// Minified bundles: axios is recognised by its API members (property names survive
/// minification), jQuery's request API by its shape on any receiver.
#[test]
fn bundled_axios_and_jquery_without_their_names() {
    let r = run(r#"
        P.getAdapter = Ge.getAdapter; P.default = P;
        const { Axios: Fn, AxiosError: Ln, CancelToken: kn, isAxiosError: In } = P, rs = P.create({ baseURL: "https://media.example.com" });
        function hc(t) { return P.request({ method: "PUT", url: `/api/v2/messages/${t}` }).then(s => s.data) }
        function pc(t) { return rs.request({ method: "POST", url: "/api/v2/messages", data: { enabled: t } }) }
        var e = n(4692), t = n.n(e);
        t().ajax({ url: "/services/api/reservations", method: "PATCH", data: { state: 2 } });
        // an unrelated object with one axios-like member is not axios
        Q.isCancel = 1; Q.request({ url: "/not/axios" });
    "#);
    let got: Vec<(String, String)> = eps(&r).into_iter().map(|(m, u, _)| (m, u)).collect();
    assert!(got.contains(&("PUT".into(), "/api/v2/messages/{t}".into())), "{got:?}");
    assert!(got.contains(&("POST".into(), "https://media.example.com/api/v2/messages".into())), "{got:?}");
    assert!(got.contains(&("PATCH".into(), "/services/api/reservations".into())), "{got:?}");
    assert!(!got.iter().any(|(_, u)| u.starts_with("{baseUrl}/api/v2")), "{got:?}");
}

/// Where a string is used says what it is: navigation targets are client routes, an axios
/// instance's base is part of its calls, filesystem paths are not URLs.
#[test]
fn semantic_context_of_strings() {
    let r = run(r#"
        router.push("/badges"); this.$router.replace({ path: "/settings/profile" }); history.push("/orders");
        window.location.hash = "/workflows/shipments";
        const http = axios.create({ baseURL: "/api/quizzes" });
        http.get("/items");
        const label = "/usr/local/bin/node", log = "/var/log/syslog";
        const keep = "/api/v1/export";
    "#);
    let all: Vec<&str> = r.endpoints.iter().map(|e| e.url.as_str()).collect();
    for u in ["/badges", "/settings/profile", "/orders", "/workflows/shipments", "/api/quizzes", "/usr/local/bin/node", "/var/log/syslog"] {
        assert!(!all.contains(&u), "{u} reported as an endpoint: {all:?}");
    }
    assert!(all.contains(&"/api/quizzes/items") && all.contains(&"/api/v1/export"), "{all:?}");
    for route in ["/badges", "/settings/profile", "/orders", "/workflows/shipments"] {
        assert!(r.routes.iter().any(|x| x == route), "{route} not in routes {:?}", r.routes);
    }
}

/// Payloads that reach the request after it is created or through a condition: nested JSON
/// bodies as dotted leaf paths, a wrapper's optional payload, `xhr.send` and
/// `setRequestHeader`, beacons (also as a Blob), got/ky options, superagent chains.
#[test]
fn request_payloads_wherever_they_are_attached() {
    let r = run(r#"
        function request(method, url, data) {
          return fetch(url, { method: method, body: data ? JSON.stringify(data) : undefined });
        }
        request("POST", "/api/items", { name: n, price: p });
        fetch("/api/profile", { method: "PUT", body: JSON.stringify({ id: i, profile: { city: c, zip: z } }) });
        const x = new XMLHttpRequest();
        x.open("POST", "/api/log");
        x.setRequestHeader("X-Trace", t);
        x.send(JSON.stringify({ level: l, msg: m }));
        navigator.sendBeacon("/api/beacon", JSON.stringify({ event: e, ts: s }));
        navigator.sendBeacon("/api/beacon2", new Blob([JSON.stringify({ page: g })], { type: "application/json" }));
        got.post("/api/users", { json: { name: n, email: m }, searchParams: { dry: 1 } });
        request2.post("/api/orders").set("X-Key", k).query({ expand: 1 }).send({ sku: s, qty: q });
    "#);
    let get = |u: &str| r.endpoints.iter().find(|e| e.url == u).unwrap_or_else(|| panic!("{u}: {:?}", r.endpoints));
    assert_eq!(get("/api/items").body_params, ["name", "price"]);
    assert_eq!(get("/api/profile").body_params, ["id", "profile.city", "profile.zip"]);
    let log = get("/api/log");
    assert_eq!((log.body_params.as_slice(), log.headers.as_slice()), (&["level".to_string(), "msg".to_string()][..], &["X-Trace".to_string()][..]));
    assert_eq!(get("/api/beacon").body_params, ["event", "ts"]);
    assert_eq!(get("/api/beacon2").body_params, ["page"]);
    let users = get("/api/users");
    assert_eq!((users.body_params.as_slice(), users.query_params.as_slice()), (&["name".to_string(), "email".to_string()][..], &["dry".to_string()][..]));
    let orders = get("/api/orders");
    assert_eq!(orders.body_params, ["sku", "qty"]);
    assert_eq!(orders.query_params, ["expand"]);
    assert_eq!(orders.headers, ["X-Key"]);
}

/// Look-alikes of request APIs in bundled code: Node's `fs.open(file, flags)` is not
/// `xhr.open(method, url)`; superagent's `new Request("GET", url)` is method first; a path that
/// is only holes (`"/" + p`) names no endpoint.
#[test]
fn request_api_look_alikes() {
    let r = run(r#"
        function openFile(file, sonic) { fs.open(file, sonic.append ? "a" : "w", function () {}); }
        openFile(fd, this);
        var v = function (e, n) { return new t.Request("GET", e); };
        new t.Request("POST", "/api/superagent");
        function any(p) { return fetch("/" + p); }
        any(x);
        function getUrl(method, src, key) { var x = new XMLHttpRequest(); x.open(method, src + "?apiKey=" + key); x.send(); }
        getUrl("GET", "https://img.example.org/proxy", k);
    "#);
    let urls = all_urls(&r);
    assert!(!urls.iter().any(|u| u == "a" || u == "w" || u == "GET" || u.trim_matches(|c| c == '/' || c == '{' || c == '}').chars().all(char::is_alphanumeric) && u.starts_with("/{")), "{urls:?}");
    assert!(r.endpoints.iter().any(|e| e.url == "/api/superagent" && e.method.as_deref() == Some("POST")), "{:?}", r.endpoints);
    // a request wrapper whose method is a parameter still counts when its URL has URL syntax
    assert!(r.endpoints.iter().any(|e| e.url.starts_with("https://img.example.org/proxy?apiKey=") && e.method.as_deref() == Some("GET")), "{:?}", r.endpoints);
}
