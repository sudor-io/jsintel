use jsintel_analyze::{Options, analyze};
use jsintel_core::{Confidence, Report};

fn run(src: &str) -> Report {
    analyze("t.js", src, &Options::default())
}

fn find<'r>(r: &'r Report, method: &str, url: &str) -> &'r jsintel_core::Endpoint {
    r.endpoints
        .iter()
        .find(|e| e.method.as_deref() == Some(method) && e.url == url)
        .unwrap_or_else(|| panic!("missing {method} {url}; got {:#?}", r.endpoints))
}

#[test]
fn fetch_with_template_and_options() {
    let r = run(r#"
        const BASE = "https://api.example.com";
        fetch(`${BASE}/users/${id}?x=1`, { method: "post", headers: {"X-A": 1}, body: JSON.stringify({a, b: 2}) });
    "#);
    let e = find(&r, "POST", "https://api.example.com/users/{id}?x=1");
    assert_eq!(e.confidence, Confidence::High);
    assert_eq!(e.query_params, ["x"]);
    assert_eq!(e.headers, ["X-A"]);
    assert_eq!(e.body_params, ["a", "b"]);
    assert_eq!(r.hosts, ["api.example.com"]);
}

#[test]
fn generated_sdk_client_base_is_joined() {
    // A generated SDK: the default client comes from a factory with a base URL; operations use
    // `(opts.client ?? D).<verb>({url, …})`.
    let r = run(r#"
        const D = wrap(createClient({ baseUrl: "/api/v2", throwOnError: true }));
        const getProject = e => (e.client ?? D).get({ url: "/projects/{id}", ...e });
        const addLabel = e => (e?.client || D).put({ url: "/labels", ...e });
    "#);
    assert_eq!(find(&r, "GET", "/api/v2/projects/{id}").confidence, Confidence::High);
    find(&r, "PUT", "/api/v2/labels");
}

#[test]
fn generated_sdk_unknown_base_is_kept_open() {
    // The client is configured somewhere we cannot see: the path stays under an unknown base.
    let r = run(r#"
        const listUsers = e => (e.client ?? getClient()).get({ url: "/admin/users", ...e });
    "#);
    find(&r, "GET", "{baseUrl}/admin/users");
    // An absolute default from the spec is a placeholder the app replaces at run time.
    let r = run(r#"
        const c = createClient({ baseUrl: "https://demo.example.org" });
        const getBook = e => (e?.client ?? c).get({ url: "/api/v1/books/{bookId}", ...e });
    "#);
    find(&r, "GET", "{baseUrl}/api/v1/books/{bookId}");
}

#[test]
fn axios_client_base_url_is_joined() {
    let r = run(r#"
        const api = axios.create({ baseURL: "https://x.example.com/api/" });
        api.delete("/items/" + itemId);
        api.post("orders", { sku });
    "#);
    find(&r, "DELETE", "https://x.example.com/api/items/{itemId}");
    assert_eq!(find(&r, "POST", "https://x.example.com/api/orders").body_params, ["sku"]);
}

#[test]
fn object_paths_and_concat_method() {
    let r = run(r#"
        const P = { v: "/v3", acct: { me: "/account/me" } };
        http.get("".concat(P.v, P.acct.me));
    "#);
    find(&r, "GET", "/v3/account/me");
}

#[test]
fn ambiguous_names_stay_holes() {
    // `e` is a parameter in one function and a const elsewhere: never trust it.
    let r = run(r#"
        function a(e) { return fetch("/api/a/" + e); }
        const e = "SHOULD-NOT-APPEAR";
    "#);
    find(&r, "GET", "/api/a/{e}");
}

#[test]
fn reassigned_names_stay_holes() {
    let r = run(r#"
        let u = "/one"; u = "/two";
        fetch(u + "/x");
    "#);
    assert!(r.endpoints.iter().all(|e| !e.url.starts_with("/one/") && !e.url.starts_with("/two/")));
}

#[test]
fn xhr_jquery_websocket_beacon() {
    let r = run(r#"
        x.open("PUT", "/a/b");
        $.post("/c", { k: 1 });
        new WebSocket("wss://rt.example.com/s");
        navigator.sendBeacon("/t");
    "#);
    find(&r, "PUT", "/a/b");
    assert_eq!(find(&r, "POST", "/c").body_params, ["k"]);
    find(&r, "POST", "/t");
    assert!(r.endpoints.iter().any(|e| e.url == "wss://rt.example.com/s"));
}

#[test]
fn noise_is_not_reported() {
    let r = run(r#"
        m.get(key); cache.get("user:1");
        const a = "application/json", b = "/img/x.png", c = "http://www.w3.org/2000/svg", d = "/";
        fetch(e);
    "#);
    assert!(r.endpoints.is_empty(), "{:#?}", r.endpoints);
}

#[test]
fn string_sweep_is_low_and_deduped_against_calls() {
    let r = run(r#"
        const debugUrl = "/admin/debug";
        const routes = [{ path: "/settings" }];
        fetch("/api/ping");
    "#);
    let sweep = r.endpoints.iter().find(|e| e.url == "/admin/debug").unwrap();
    assert_eq!(sweep.confidence, Confidence::Low);
    assert_eq!(r.endpoints.iter().filter(|e| e.url == "/api/ping").count(), 1);
    // A router path is a client route, not a server endpoint.
    assert!(r.routes.contains(&"/settings".to_string()));
    assert!(r.endpoints.iter().all(|e| e.url != "/settings"));
}

#[test]
fn garbage_and_deeply_nested_input_does_not_crash() {
    // Run on a thread with the stack size the library recommends, like the CLI does.
    std::thread::Builder::new()
        .stack_size(jsintel_analyze::RECOMMENDED_STACK)
        .spawn(|| {
            let deep_plus = format!("{}a", "a+".repeat(100_000));
            let deep_brackets = "[".repeat(100_000);
            for src in ["(((((", "fetch(", "`${`", "\u{0}\u{1}", &deep_brackets, &deep_plus] {
                let _ = run(src);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn absurd_nesting_is_skipped_not_crashed() {
    // Runs on the default 2 MB test stack: the guard must reject before parsing.
    let r = run(&"[".repeat(1_000_000));
    assert!(r.skipped.as_deref().unwrap_or("").contains("nesting"));
    // Brackets inside strings and comments don't count.
    let ok = format!("const s = \"{}\"; /* {} */ fetch('/api/ok');", "(".repeat(50_000), "[".repeat(50_000));
    let r = run(&ok);
    assert!(r.skipped.is_none());
    assert_eq!(r.endpoints[0].url, "/api/ok");
}

#[test]
fn secrets_are_redacted_and_not_duplicated() {
    let r = run(r#"const k = {apiKey: "AIzaSyD3x4mPl3K3yN0tR3alButL00ksR3al1234"};"#);
    assert_eq!(r.secrets.len(), 1);
    assert_eq!(r.secrets[0].kind, "google_api_key");
    assert!(!r.secrets[0].value.contains("x4mPl3"));
}

#[test]
fn same_short_name_in_many_modules_resolves_per_scope() {
    // What webpack output looks like: every module reuses `i`, `t`, `e`.
    let r = run(r#"
        var m = {
            1: function (e, t, n) { var i = "https://a.example.com/v1"; t.x = function () { return e.get(i + "/alpha"); }; },
            2: function (e, t, n) { var i = "https://b.example.com/v2"; t.x = function () { return e.get(i + "/beta"); }; },
            3: function (e, t, n) { var t = "/api/v2/search"; return e.get(t + "?q=" + encodeURIComponent(e.q)); },
        };
    "#);
    find(&r, "GET", "https://a.example.com/v1/alpha");
    find(&r, "GET", "https://b.example.com/v2/beta");
    find(&r, "GET", "/api/v2/search?q={e.q}");
}

#[test]
fn axios_create_through_bundler_interop() {
    // webpack: `var r = n(9669), a = n.n(r), i = a().create({...})`
    let r = run(r#"var r=n(9669),a=n.n(r),i=a().create({baseURL:"https://api.example.com/v3"});i.get("/cart");"#);
    let e = find(&r, "GET", "https://api.example.com/v3/cart");
    assert_eq!(e.confidence, Confidence::High);
}

#[test]
fn minified_local_dollar_is_not_jquery() {
    // Minifiers name locals `$`; `$.get(k)` here is a Map lookup.
    let r = run(r#"
        function f(e) { const $ = new Map(); return $.get(e); }
        f("/config.editor.stablePeek");
        $.get("/api/real");
    "#);
    assert!(r.endpoints.iter().all(|e| e.source != "jquery+wrapper"), "{:?}", r.endpoints);
    let e = r.endpoints.iter().find(|e| e.url == "/api/real").expect("global $ still works");
    assert_eq!(e.source, "jquery");
}

#[test]
fn typescript_and_vue_sources_from_source_maps() {
    let ts = analyze(
        "app.js.map!webpack://app/./src/api/users.ts",
        r#"
        interface User { id: number }
        export async function getUser(id: number): Promise<User> {
            const res = await fetch(`/api/users/${id}` as string, { method: "GET" });
            return (await res.json()) as User;
        }
        export const del = (id: number) => fetch(`/api/users/${id}`, { method: "DELETE" });
        "#,
        &Options::default(),
    );
    assert_eq!(ts.parse_errors, 0);
    assert!(ts.endpoints.iter().any(|e| e.method.as_deref() == Some("DELETE") && e.url == "/api/users/{id}"), "{:?}", ts.endpoints);

    let vue = analyze(
        "app.js.map!webpack://app/./src/Profile.vue",
        r#"<template>
  <form @submit="save"><input v-model="name"></form>
</template>
<script setup lang="ts">
const name = ref<string>("");
async function save() { await fetch("/api/profile", { method: "PUT", body: JSON.stringify({ name: name.value }) }); }
</script>
<style>.x { color: red }</style>"#,
        &Options::default(),
    );
    assert_eq!(vue.parse_errors, 0);
    let e = vue.endpoints.iter().find(|e| e.url == "/api/profile").expect("PUT /api/profile");
    assert_eq!(e.method.as_deref(), Some("PUT"));
    assert_eq!(e.location.line, 6, "line numbers point into the original .vue file");
}

#[test]
fn router_wildcard_patterns_are_kept() {
    let r = run(r#"
        const a = useMatch("/:owner/:repo/pull/:pr_number/files/*");
        const glob = "/static/**/*.png";
    "#);
    assert!(r.endpoints.iter().any(|e| e.url == "/:owner/:repo/pull/:pr_number/files/*"), "{:?}", r.endpoints);
    assert!(r.endpoints.iter().all(|e| !e.url.contains("**")));
}

#[test]
fn urls_in_html_built_in_javascript() {
    let r = run(r#"
        el.innerHTML = '<form action="/api/v1/upload" method="post"><a href="/admin/users">x</a></form>';
        const row = `<a class="x" href="/projects/${p.id}/settings">edit</a>`;
        div.insertAdjacentHTML("beforeend", "<button hx-delete='/api/items/7'>x</button><a href='#top'>t</a>");
    "#);
    assert_eq!(find(&r, "POST", "/api/v1/upload").source, "html-attr");
    find(&r, "DELETE", "/api/items/7");
    assert!(r.endpoints.iter().any(|e| e.url == "/admin/users"));
    assert!(r.endpoints.iter().any(|e| e.url == "/projects/{p.id}/settings"));
    assert!(r.endpoints.iter().all(|e| !e.url.contains('<') && e.url != "#top"), "{:?}", r.endpoints);
}
