use jsintel_analyze::{Options, analyze};
use jsintel_core::{Report, ScriptSource};

fn run(src: &str) -> Report {
    analyze("t.js", src, &Options::default())
}

fn scripts(r: &Report, source: ScriptSource) -> Vec<&str> {
    r.scripts.iter().filter(|s| s.source == source).map(|s| s.url.as_str()).collect()
}

#[test]
fn webpack5_chunk_function_with_names() {
    let r = run(r#"
        (()=>{var r={};r.p="/static/";
        r.u=e=>"static/js/"+({179:"admin",305:"billing"}[e]||e)+"."+{179:"3f2a",305:"9b1c",412:"77aa"}[e]+".chunk.js";
        r.miniCssF=e=>"static/css/"+e+"."+{179:"aaaa"}[e]+".css";})();
    "#);
    assert_eq!(
        scripts(&r, ScriptSource::WebpackChunk),
        ["static/js/412.77aa.chunk.js", "static/js/admin.3f2a.chunk.js", "static/js/billing.9b1c.chunk.js"]
    );
    assert_eq!(r.public_path.as_deref(), Some("/static/"));
}

#[test]
fn webpack4_jsonp_script_src() {
    let r = run(r#"
        function c(e){return a.p+"static/js/"+({}[e]||e)+"."+{0:"a1",1:"b2"}[e]+".chunk.js"}
    "#);
    assert_eq!(scripts(&r, ScriptSource::WebpackChunk), ["static/js/0.a1.chunk.js", "static/js/1.b2.chunk.js"]);
}

#[test]
fn unrelated_lookup_functions_are_ignored() {
    let r = run(r#"var f=function(e){return {1:"one",2:"two"}[e]||"none"};"#);
    assert!(r.scripts.is_empty(), "{:?}", r.scripts);
}

#[test]
fn dynamic_imports_and_vite_preload() {
    let r = run(r#"
        const Admin = () => __vitePreload(() => import("./Admin-3f2a.js"), ["assets/Admin-3f2a.js","assets/Admin-x.css"]);
        import("./locale/" + lang + ".js");
        const lazy = "/assets/Reports-91be.js";
    "#);
    assert_eq!(scripts(&r, ScriptSource::DynamicImport), ["./Admin-3f2a.js"]);
    let refs = scripts(&r, ScriptSource::StringRef);
    assert!(refs.contains(&"assets/Admin-3f2a.js") && refs.contains(&"/assets/Reports-91be.js"), "{refs:?}");
    assert!(r.endpoints.iter().all(|e| !e.url.ends_with(".js")), "{:?}", r.endpoints);
}

#[test]
fn next_build_manifest() {
    let r = run(r#"self.__BUILD_MANIFEST=function(s,a){return{__rewrites:{afterFiles:[],beforeFiles:[],fallback:[]},
        "/":[s,"static/chunks/pages/index-11aa.js"],"/admin/users/[id]":[s,a,"static/chunks/pages/admin/users/[id]-22bb.js"],
        "/_error":["static/chunks/pages/_error-33cc.js"],sortedPages:["/","/_app","/_error","/admin/users/[id]","/internal/metrics"]}}
        ("static/chunks/shared-44dd.js","static/css/x.css"),self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();"#);
    assert_eq!(r.routes, ["/", "/admin/users/[id]", "/internal/metrics"]);
    let chunks = scripts(&r, ScriptSource::NextManifest);
    assert!(chunks.contains(&"static/chunks/pages/admin/users/[id]-22bb.js"), "{chunks:?}");
    assert!(chunks.contains(&"static/chunks/shared-44dd.js"), "{chunks:?}");
}

#[test]
fn router_config_paths() {
    let r = run(r#"
        const routes = [{ path: "/admin", component: A, children: [{ path: "/admin/audit-log" }] }, { path: "*" }];
    "#);
    assert_eq!(r.routes, ["/admin", "/admin/audit-log"]);
}

#[test]
fn nested_and_relative_routes() {
    let r = run(r#"
        // React Router v6 (compiled JSX objects) and data routers
        const router = createBrowserRouter([{ path: "/", element: Root, children: [
            { index: true, element: Home },
            { path: "admin", element: Admin, children: [{ path: "users/:id", element: User }, { path: "audit" }] },
            { path: "*", element: NotFound },
        ]}]);
        // Angular: relative top-level paths
        const routes = [{ path: 'settings', component: Settings }, { path: '', redirectTo: 'home', pathMatch: 'full' },
                        { path: 'reports', loadChildren: () => import('./reports.module') }];
        // Not a route: unrelated objects with a `path` key
        const file = { path: "tmp/upload.bin", size: 3 };
    "#);
    assert_eq!(r.routes, ["/", "/admin", "/admin/audit", "/admin/users/:id", "/reports", "/settings"]);
}

#[test]
fn backtick_router_config_and_page_links() {
    // esbuild / Rolldown output: plain strings as template literals.
    let r = analyze("t.js", r#"
        const routes = [{path: `about`, component: A}, {path: `score-board`, component: B, canActivate: [g]}];
        const links = [`routerLink`, `/score-board`];
        fetch(`/rest/user/whoami`);
    "#, &Options::default());
    assert!(r.routes.contains(&"/about".to_string()), "{:?}", r.routes);
    assert!(r.routes.contains(&"/score-board".to_string()), "{:?}", r.routes);
    assert!(r.endpoints.iter().all(|e| e.url != "/score-board"), "{:?}", r.endpoints);
    assert!(r.endpoints.iter().any(|e| e.url == "/rest/user/whoami"));
}

#[test]
fn sourcemap_url_only_from_comments() {
    let r = analyze("t.js", r#"
        var footer = "\n//# sourceMappingURL=" + e + ".map";
        var x = 1;
        //# sourceMappingURL=main.9f8e.js.map
    "#, &Options::default());
    assert_eq!(r.sourcemaps, ["main.9f8e.js.map"]);
}
