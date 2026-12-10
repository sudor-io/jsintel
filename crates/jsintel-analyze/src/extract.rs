//! Pure extractors for the crawler: source maps and HTML. No network here.

use std::sync::LazyLock;

use base64::Engine;
use regex::Regex;
use serde::Deserialize;

/// One original file recovered from a source map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginalSource {
    pub path: String,
    pub content: String,
}

#[derive(Deserialize)]
struct RawMap {
    #[serde(default)]
    sources: Vec<Option<String>>,
    #[serde(default, rename = "sourcesContent")]
    sources_content: Vec<Option<String>>,
    #[serde(default, rename = "sourceRoot")]
    source_root: Option<String>,
    /// Index maps (`sections`) nest whole maps; flattened recursively.
    #[serde(default)]
    sections: Vec<Section>,
}

#[derive(Deserialize)]
struct Section {
    map: Option<serde_json::Value>,
}

/// Paths that are bundler or third-party code, not the application.
pub fn is_vendor_source(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.contains("node_modules/")
        || p.starts_with("webpack/")
        || p.contains("webpack/bootstrap")
        || p.contains("webpack/runtime")
        || p.starts_with("(webpack)")
        || p.contains("/@vite/")
        || p.starts_with("\u{0}")
}

/// Every source of a map, vendor code included: (path with the source root, content if the map
/// embeds it).
pub fn sourcemap_entries(json: &str) -> Result<Vec<(String, Option<String>)>, String> {
    let raw: RawMap = serde_json::from_str(json).map_err(|e| format!("invalid source map: {e}"))?;
    let mut out = Vec::new();
    flatten_all(raw, &mut out, 0);
    Ok(out)
}

fn flatten_all(raw: RawMap, out: &mut Vec<(String, Option<String>)>, depth: u8) {
    if depth > 4 {
        return;
    }
    let root = raw.source_root.unwrap_or_default();
    for (i, src) in raw.sources.into_iter().enumerate() {
        if let Some(path) = src {
            out.push((format!("{root}{path}"), raw.sources_content.get(i).cloned().flatten()));
        }
    }
    for s in raw.sections {
        if let Some(Ok(m)) = s.map.map(serde_json::from_value::<RawMap>) {
            flatten_all(m, out, depth + 1);
        }
    }
}

/// Build tools whose runtime glue sits under `node_modules` in a map: not a dependency of the
/// application.
const BUILD_TOOLS: &[&str] = &["webpack", "vite", "rollup", "parcel", "esbuild", "@rollup", "@vitejs", "@parcel"];

fn npm_name_ok(n: &str) -> bool {
    let body = n.strip_prefix('@').map_or(n, |r| r.split_once('/').map_or("", |(s, p)| if s.is_empty() || p.is_empty() { "" } else { p }));
    !body.is_empty()
        && n.len() <= 214
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._~@/".contains(&b))
        && !body.starts_with(['.', '_'])
}

fn version_ok(v: &str) -> bool {
    let core = v.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The npm package a source-map path is a file of (`webpack:///./node_modules/axios/lib/x.js`
/// → axios; the innermost `node_modules` counts), and its version when the path states one: pnpm
/// and Bun stores (`node_modules/.pnpm/axios@1.6.2/node_modules/axios/…`, scopes written
/// `@scope+name@1.0.0`, peer suffixes `_react@18.2.0` / `(react@18.2.0)` ignored) and Yarn
/// caches (`.yarn/cache/axios-npm-1.6.2-<checksum>-<key>.zip/node_modules/axios/…`).
pub fn package_of(path: &str) -> Option<(String, Option<String>)> {
    let p = path.replace('\\', "/");
    let i = p.rfind("node_modules/")?;
    let rest = &p[i + "node_modules/".len()..];
    let mut segs = rest.split('/');
    let first = segs.next()?;
    let name = if first.starts_with('@') { format!("{first}/{}", segs.next()?) } else { first.to_string() };
    // a file must follow the package directory
    if !npm_name_ok(&name) || segs.next().is_none_or(str::is_empty) || BUILD_TOOLS.iter().any(|t| name == *t || name.starts_with(&format!("{t}/"))) {
        return None;
    }
    let store = p[..i].trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let enc = name.replace('/', "+");
    let version = if let Some(v) = store.strip_prefix(&format!("{enc}@")) {
        // pnpm / Bun: `<name>@<version>[_peers|(peers)]`
        Some(v.split(['_', '(']).next().unwrap_or(v).to_string())
    } else if let Some(v) = store.strip_suffix(".zip").and_then(|z| z.split_once("-npm-")).filter(|(n, _)| *n == name.trim_start_matches('@').replace('/', "-")) {
        // Yarn: `<ident>-npm-<version>-<checksum>-<key>.zip`
        let parts: Vec<&str> = v.1.rsplitn(3, '-').collect();
        parts.get(2).map(|s| s.to_string())
    } else {
        None
    };
    Some((name, version.filter(|v| version_ok(v))))
}

/// Recover original sources from a source map. Entries without `sourcesContent`
/// can't be recovered statically and are skipped.
pub fn sourcemap_sources(json: &str, include_vendor: bool) -> Result<Vec<OriginalSource>, String> {
    let raw: RawMap = serde_json::from_str(json).map_err(|e| format!("invalid source map: {e}"))?;
    let mut out = Vec::new();
    flatten(raw, include_vendor, &mut out, 0);
    Ok(out)
}

fn flatten(raw: RawMap, include_vendor: bool, out: &mut Vec<OriginalSource>, depth: u8) {
    if depth > 4 {
        return;
    }
    let root = raw.source_root.unwrap_or_default();
    for (i, src) in raw.sources.into_iter().enumerate() {
        let (Some(path), Some(Some(content))) = (src, raw.sources_content.get(i).cloned()) else {
            continue;
        };
        let path = format!("{root}{path}");
        if include_vendor || !is_vendor_source(&path) {
            out.push(OriginalSource { path, content });
        }
    }
    for s in raw.sections {
        if let Some(Ok(m)) = s.map.map(serde_json::from_value::<RawMap>) {
            flatten(m, include_vendor, out, depth + 1);
        }
    }
}

static INLINE_MAP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[#@]\s*sourceMappingURL\s*=\s*data:application/json[^,]*?(;base64)?,(\S+)").unwrap()
});

/// The JSON of an inline (`data:` URI) source map, if the script has one.
pub fn inline_sourcemap(src: &str) -> Option<String> {
    let caps = INLINE_MAP.captures_iter(src).last()?;
    let data = caps.get(2)?.as_str();
    if caps.get(1).is_some() {
        let bytes = base64::engine::general_purpose::STANDARD.decode(data).ok()?;
        String::from_utf8(bytes).ok()
    } else {
        Some(percent_decode(data))
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What an HTML page tells us about its JavaScript.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct HtmlScripts {
    /// `<script src>`, `<link rel=modulepreload|preload as=script href>`.
    pub external: Vec<String>,
    /// Bodies of inline `<script>` blocks that contain code (JSON blocks skipped).
    pub inline: Vec<String>,
    /// `<base href>`, which changes how relative URLs resolve.
    pub base_href: Option<String>,
}

static SCRIPT_TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script\s*>").unwrap());
static LINK_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<link\b([^>]*)>").unwrap());
static BASE_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<base\b([^>]*)>").unwrap());
static ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)([a-z_:][-a-z0-9_:.]*)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?"#).unwrap()
});

fn attrs(s: &str) -> Vec<(String, String)> {
    ATTR.captures_iter(s)
        .map(|c| {
            let v = c.get(2).or(c.get(3)).or(c.get(4)).map(|m| m.as_str()).unwrap_or("");
            (c[1].to_ascii_lowercase(), html_unescape(v))
        })
        .collect()
}

fn html_unescape(s: &str) -> String {
    s.replace("&amp;", "&").replace("&quot;", "\"").replace("&#39;", "'").replace("&#x2F;", "/")
}

/// Regex-based on purpose: robust against broken markup and good enough to find
/// script references. A full HTML parser can replace it later without API changes.
pub fn html_scripts(html: &str) -> HtmlScripts {
    let mut out = HtmlScripts::default();
    for c in SCRIPT_TAG.captures_iter(html) {
        let a = attrs(&c[1]);
        let get = |k: &str| a.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        if let Some(src) = get("src").filter(|s| !s.is_empty()) {
            out.external.push(src.to_string());
            continue;
        }
        let ty = get("type").unwrap_or("").to_ascii_lowercase();
        let is_code = ty.is_empty() || ty.contains("javascript") || ty == "module";
        let body = c[2].trim();
        if is_code && !body.is_empty() {
            out.inline.push(body.to_string());
        }
    }
    for c in LINK_TAG.captures_iter(html) {
        let a = attrs(&c[1]);
        let get = |k: &str| a.iter().find(|(n, _)| n == k).map(|(_, v)| v.to_ascii_lowercase());
        let rel = get("rel").unwrap_or_default();
        let as_script = get("as").is_some_and(|v| v == "script");
        if rel.contains("modulepreload") || (rel.contains("preload") && as_script) {
            if let Some((_, href)) = a.iter().find(|(n, _)| n == "href") {
                out.external.push(href.clone());
            }
        }
    }
    if let Some(c) = BASE_TAG.captures(html) {
        out.base_href = attrs(&c[1]).into_iter().find(|(n, _)| n == "href").map(|(_, v)| v);
    }
    out.external.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packages_from_map_paths() {
        assert_eq!(package_of("webpack:///./node_modules/axios/lib/core/Axios.js"), Some(("axios".into(), None)));
        assert_eq!(package_of("webpack://app/node_modules/@sentry/browser/esm/index.js"), Some(("@sentry/browser".into(), None)));
        assert_eq!(package_of("../node_modules/a/node_modules/b/index.js"), Some(("b".into(), None)));
        assert_eq!(
            package_of("node_modules/.pnpm/react-dom@18.2.0_react@18.2.0/node_modules/react-dom/cjs/react-dom.production.min.js"),
            Some(("react-dom".into(), Some("18.2.0".into())))
        );
        assert_eq!(
            package_of("node_modules/.pnpm/@vue+shared@3.4.21/node_modules/@vue/shared/dist/shared.esm-bundler.js"),
            Some(("@vue/shared".into(), Some("3.4.21".into())))
        );
        assert_eq!(
            package_of(".yarn/cache/lodash-npm-4.17.21-6382451519-eb835a2e51.zip/node_modules/lodash/lodash.js"),
            Some(("lodash".into(), Some("4.17.21".into())))
        );
        assert_eq!(package_of("node_modules/webpack/buildin/global.js"), None);
        assert_eq!(package_of("node_modules/.vite/deps/vue.js"), None);
        assert_eq!(package_of("src/node_modules_helper.js"), None);
        assert_eq!(package_of("node_modules/axios"), None);
    }

    #[test]
    fn sourcemap_recovers_app_sources_only() {
        let map = r#"{"version":3,"sourceRoot":"","sources":["webpack://app/./src/api.js","webpack://app/./node_modules/axios/index.js","webpack/bootstrap"],
                      "sourcesContent":["fetch('/api/x')","module.exports=1","..."],"mappings":""}"#;
        let got = sourcemap_sources(map, false).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].path, "webpack://app/./src/api.js");
        assert_eq!(sourcemap_sources(map, true).unwrap().len(), 3);
        assert!(sourcemap_sources("not json", false).is_err());
    }

    #[test]
    fn inline_maps_decode() {
        let json = r#"{"sources":["a.js"],"sourcesContent":["x"]}"#;
        let b64 = base64::engine::general_purpose::STANDARD.encode(json);
        let src = format!("x;\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{b64}");
        assert_eq!(inline_sourcemap(&src).as_deref(), Some(json));
        assert_eq!(inline_sourcemap("x; //# sourceMappingURL=app.js.map"), None);
    }

    #[test]
    fn html_finds_scripts() {
        let html = r#"<html><head><base href="/app/">
            <link rel="modulepreload" href="/assets/vendor-1.js"><link rel=stylesheet href=/a.css>
            <script type="application/json" id="__NEXT_DATA__">{"a":1}</script>
            <script defer src="/static/js/main.3f.js?v=1&amp;x=2"></script>
            <SCRIPT>window.API="/api/v1";</SCRIPT></head></html>"#;
        let s = html_scripts(html);
        assert_eq!(s.external, ["/static/js/main.3f.js?v=1&x=2", "/assets/vendor-1.js"]);
        assert_eq!(s.inline, [r#"window.API="/api/v1";"#]);
        assert_eq!(s.base_href.as_deref(), Some("/app/"));
    }
}
