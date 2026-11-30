# jsintel — JavaScript intelligence engine (design)

Status: draft v0.1 · 2026-11-19

## 1. Why this exists

Recon tools treat JavaScript as text and grep it (LinkFinder, xnLinkFinder). The best
current tool (jsluice, Go) uses a syntax tree but stops at extraction. Modern apps ship
most of their attack surface inside bundles: API routes, hidden admin pages, GraphQL
operations, feature flags, internal hosts and keys.

jsintel parses JavaScript into a real syntax tree (via `oxc`), *understands* what the
code does with URLs, and emits structured, ready-to-test requests that a scanner can
consume directly.

**Goals**

- Endpoints with method, resolved URL template, headers, body/query parameter names.
- Resolve URL building (`base + "/api/" + v`, template literals, `axios.create({baseURL})`).
- Find everything the bundle can load: lazy chunks, source maps, framework route tables.
- Secrets with redacted output; live-key validation only as an explicit opt-in.
- Fast enough for large-scale attack-surface monitoring. Measured on v0.1 (release
  build, one core): about 8 MB/s for a single 9 MB bundle including scope
  analysis. Files run in parallel across cores. Target for v1: 20+ MB/s per core.
- Output that feeds the target graph and the scanner (JSONL first, stable schema).

**Non-goals (v1)**

- Full JS execution or symbolic execution. A headless browser mode comes later as a
  separate *acquisition* source, not part of static analysis.
- Deobfuscating hostile obfuscators (javascript-obfuscator string arrays) — v2.

## 2. Pipeline

```
 acquire ──► normalize ──► parse ──► analysis passes ──► correlate ──► output
 (URLs,       (dedupe by    (oxc,     (bindings, calls,   (merge per   (JSONL, graph
  crawl,       hash, beautify  error-    strings, secrets,  endpoint,    events, diff)
  files,       optional,       tolerant) chunks, routes,    confidence)
  sourcemaps)  decode maps)              graphql, sinks)
       ▲                                        │
       └──────── newly discovered chunks / maps ┘   (feedback loop until fixpoint)
```

The feedback loop is the key part: a webpack runtime reveals 300 chunk names → we fetch
them → they reveal more routes and source maps → we fetch those. Stop at a fixpoint or a
budget.

## 3. Crate layout

| Crate | Responsibility |
|---|---|
| `jsintel-core` | Data model (`Report`, `Endpoint`, `Secret`, …), serde schema, confidence enum |
| `jsintel-analyze` | Parsing + all static analysis passes. Pure: `&str` in, `Report` out, no I/O |
| `jsintel-fetch` | Acquisition: HTTP client, scope, budget, rate limit, chunk/sourcemap follow loop (§4.10) |
| `jsintel-cli` | CLI: analyze files/dirs/URLs, JSONL output, diff mode |

Keeping `analyze` pure (no network) makes it trivially testable, fuzzable and embeddable
in other tools, or behind a WASM plugin boundary.

## 4. Analysis passes

Each pass reads the AST once. Passes are independent and cheap; all run by default.

### 4.1 Binding table (constant propagation, light)

Collect `const/let/var x = <expr>`, object literals (`const API = {base: "/v2"}` →
`API.base`), and `axios.create({baseURL})` instances.

Values are **URL templates**: a list of literal parts and holes. Unknown pieces become
named holes, e.g. `/api/users/{id}/orders`.

Bindings are keyed by **oxc_semantic symbol**, not by name. Minified bundles reuse
`e`, `t`, `i` in every module; a first prototype keyed by name and trusted only
names declared once per file. On a synthetic 9 MB webpack-style bundle that found
**18 of ~18,000 endpoints**. Keyed by symbol, it finds all of them.

A symbol is trusted while every write gives it the same value; a second value, a
re-assignment or a compound assignment (`+=`) makes it ambiguous and it stays a hole.
This is flow-insensitive on purpose: cheap, and wrong only in the safe direction.

### 4.2 HTTP call sites (high confidence)

| Pattern | Extracted |
|---|---|
| `fetch(url, {method, headers, body})` | method, url, header names, body keys |
| `axios(url|config)`, `axios.get/post/…(url, data, config)` | same; config `params` → query keys |
| `<client>.get/post/…` where client came from `axios.create` | baseURL + path |
| `<anything>.get/post/put/patch/delete(url)` where `url` looks like a path | medium confidence |
| `$.ajax({url, type/method, data})`, `$.get/$.post(url)` | method, url, data keys |
| `xhr.open(METHOD, url)` | method, url |
| `new WebSocket(url)`, `new EventSource(url)`, `new Request(url)`, `navigator.sendBeacon(url)` | url + kind |

Body keys come from object literals, including `JSON.stringify({...})` and
`new URLSearchParams({...})`.

### 4.2b Wrapper functions (v0.3, implemented)

Most apps don't call `fetch` directly; they call `request("/users", {...})`. When an
HTTP call inside a function builds its URL, method, options, body or query from that
function's **parameters**, the function gets a *summary* (the call in terms of
parameter indices). Every call to the function then substitutes its real arguments.

- Function identity comes from scope analysis: declarations, `const f = () => …`,
  object-literal methods (`api.get`), and member assignments (`t.getUser = function…`).
- Runs in rounds, so wrappers of wrappers resolve (`get → http → fetch`); another round
  runs only if the summary of a function that is actually called is new or changed, so
  files without wrappers pay nothing extra. At most 4 rounds; recursion terminates.
- Path-like strings inside a function don't give it a summary (only real calls do).
- A wrapper's own template (`/api/{path}`) is dropped once real call sites resolved it,
  and kept when the wrapper is never called in the file (exported helpers).
- Source is reported as `fetch+wrapper`, `axios+wrapper`, …

### 4.2c Webpack modules and cross-file linking (v0.4, implemented)

A pre-pass (`modules.rs`) finds module factories: objects whose values are all
functions with ≤ 3 parameters and whose keys look like module ids
(`{60: function(e, t, n) {…}}`, webpack 5 arrows, development path keys), and
webpack 4 array chunks. Inside a factory every reference gets a module key:

| Code | Key |
|---|---|
| `n(12)`, `var r = n(12)` then `r` | `@12` |
| `t.getUser = …` (exports param), `e.exports = …` | `@60.getUser`, `@60` |
| `n.d(t, {getUser: () => o})`, `n.d(t, "a", function(){return o})` | `@60.getUser` → `o` |

Aliases are followed (`@1.client` → the axios instance `i`), including prefixes
(`@88.Z.deleteToken` → `Api.deleteToken` when `Z` is `new Api()`). A factory
parameter that gets reassigned or redeclared (`var t = "…"`) stops being the exports
object.

Across files: each analysis returns an `Analysis { report, exports, needs }`. `exports`
is a `ModuleTable` of the file's modules: client base URLs, wrapper summaries and
string values, already expanded; remaining holes are renamed (`e#5` → `e#~5`) so they
can never match a variable of the file that uses them. `needs` lists modules the file
requires but doesn't define. The crawler holds back such scripts (source kept, at most
256 MB in total) and analyses them again with all exports once the crawl is done; the
CLI does the same for local directories. Module ids are global for one build, so one
table per crawl/run.

### 4.2d Classes (v0.4, implemented)

`this` inside a class method gets the class key (`Api#4`); `this` in a nested plain
`function` doesn't (it has its own `this`), arrows keep it. Methods and arrow-function
class fields are keyed `Api#4.getUser`; `const api = new Api()` makes `api` an alias of
the class, so `api.getUser(…)`, `this.getUser(…)` and static `Api.health()` all resolve
to the same summary. Constructor assignments (`this.base = "…"`,
`this.http = axios.create({…})`) bind `Api#4.base` / a client.
Angular: `this.http.get/post/…` (the `HttpClient` property name survives
minification) and AngularJS `$http.get` are reported as `angular-http`, high confidence.

### 4.3 String sweep (low confidence fallback)

Every string and template literal that resolves to something URL- or path-like and
isn't already covered by a call site. Filters drop MIME types, date formats, regex-like
text and similar noise.

### 4.4 Bundle structure (v0.2, implemented)

Implemented: webpack 4/5 chunk-filename functions (evaluated for every id in their
lookup tables; must yield `.js` for at least half the ids, so ordinary lookup helpers
don't match), `r.p` public path, `import()` with constant targets, `.js` string
references (covers Vite's `__vitePreload` dependency lists), Next.js build manifests,
source maps (referenced, `SourceMap` header, inline `data:`, or guessed `<file>.map`),
with node_modules/bundler-runtime sources skipped unless asked.

Original design notes:

- **webpack**: parse the runtime's chunk filename function
  (`__webpack_require__.u = e => "static/js/" + e + "." + {12:"ab3f",…}[e] + ".js"`) and
  evaluate it for every chunk id in the map → list of all chunks, including ones the UI
  never loads.
- **Vite/Rollup**: `import()` targets and `__vitePreload` dependency arrays.
- **Next.js**: `_buildManifest.js` and `_ssgManifest.js` → full page route list.
- **Source maps**: `//# sourceMappingURL=`, the `SourceMap` / `X-SourceMap` headers, and
  guessing `<file>.map`. Rebuild the original sources and run all passes on them (much
  higher quality).

### 4.5 Framework routes (v0.2 + v0.3)

Implemented: route objects with `path` (React Router incl. data routers and compiled
JSX, Vue Router, Angular), nested `children` joined to full paths
(`/admin` + `users/:id` → `/admin/users/:id`), relative top-level paths when the object
has route keys (`component`, `element`, `loadChildren`, `redirectTo`, …), Next.js
manifest pages and `sortedPages`. Wildcards (`*`, `**`) are skipped.
Not yet: Angular lazy-module mount prefixes (`forChild` routes are reported relative to
the root), string-only route tables.

### 4.10 Crawler (`jsintel-fetch`, v0.2)

```
seed URL ─► page? ─► <script src>, modulepreload, inline <script> ─┐
                                                                   ▼
             ┌──────────── script ◄── candidates (public path, root, script dir, /_next/)
             │  analyse ─► chunks / imports / manifests ─► more script jobs
             │          ─► source maps (comment, header, inline, guessed .map)
             ▼
          source map ─► original sources (vendor skipped) ─► analyse (not followed)
```

- **One coordinator, many fetch tasks.** All crawl state (queue, claimed URLs, seen
  bodies, budget) lives in the coordinating loop; tasks only fetch and analyse, so
  there are no locks and nothing is ever requested twice (verified in tests against
  the server's request log).
- **Candidate lists.** A chunk name like `static/js/12.ab.chunk.js` is relative to a
  public path we may not know. Each reference becomes an ordered candidate list; the
  first real hit wins.
- **SPA fallback.** Most single-page apps answer *every* unknown path with `index.html`
  and status 200. A script or map candidate that returns HTML is a miss, never a hit.
- **Scope.** Default scope is the seeds' sites (`app.example.com` → `*.example.com`),
  plus `--scope`. Out-of-scope URLs are counted, never contacted. Redirects can't leave
  the scope, so `-H` credentials never follow a redirect to another site.
- **Budget and politeness.** `--max-requests` is a hard cap (fallback candidates count),
  `--concurrency`, `--delay-ms`, per-request timeout, 20 MB body cap.
- **Dedupe by content.** The same vendor chunk served at many URLs is reported once.
- **Analysis off the async runtime.** Parsing runs in `spawn_blocking` on threads with
  the large stack from §7.

Known gaps: no robots.txt handling (it's a targeted security tool, but a polite mode
should exist); no HTML crawling beyond the seed pages; no HTTP caching between runs.

### 4.6 GraphQL (v0.3, implemented)

- Document text in tagged templates, recognised by content (minifiers rename `gql`),
  and in plain strings such as `JSON.stringify({query: "…"})`. The document is kept
  (up to 8 KB) so it can be replayed.
- Precompiled documents (`{kind:"OperationDefinition", operation, name:{value},
  variableDefinitions}`), which is what production Apollo/graphql-tag builds contain.
- Persisted-query hashes (`sha256Hash: "<64 hex>"`).
- Anonymous shorthand queries (`{ me { id } }`) are ignored: too generic in arbitrary strings.

### 4.7 Secrets

Regex detectors for well-known formats (AWS, Google, Stripe, GitHub, Slack, JWT, private
keys, …) plus entropy scoring for generic `apiKey: "…"` assignments.
Values are **redacted in output by default**. Validation of live keys is opt-in,
rate-limited, and limited to read-only "whoami" calls.

### 4.8 DOM XSS hints (v0.3, implemented)

Two passes, intra-file, flow-insensitive. Output is labelled `dom-xss?`: places to
review, not confirmed bugs.

1. **Taint.** A variable is tainted if any assignment gives it a value containing a
   source or another tainted variable (iterated, so `p = new URLSearchParams(location.search);
   q = p.get("q")` is followed). Sources: `location.{hash,search,href,pathname}`, bare
   global `location`, `document.{URL,documentURI,baseURI,referrer}`, `window.name`, and
   the event parameter of `message` handlers (`addEventListener("message", …)` with an
   inline or named handler, `onmessage =`), annotated with whether the handler checks
   `.origin`.
   **Parameters (v0.4):** a call that passes attacker data to a function of this file
   (`render(location.hash)`) taints that function's parameter, with the note
   `via render()`; chains add up (`via step(); via render()`). Functions are found the
   same way as wrappers (declarations, `const f =`, object methods, member assignments,
   class methods through instance aliases).
2. **Sinks.** `innerHTML`/`outerHTML`/`srcdoc`, `href`/`src`/`action` (javascript:
   URLs), `location =` / `location.href =` / `assign` / `replace` / `open`,
   `document.write(ln)`, `eval`, `Function`, string `setTimeout/setInterval`,
   `insertAdjacentHTML`, `createContextualFragment`, `$.parseHTML`, `$(x)`, jQuery
   `.html/.append/.after/…` (only on jQuery objects, since DOM `Node.append` is safe),
   React `dangerouslySetInnerHTML`.

Precision rules (each has a test): values passing through sanitisers (`DOMPurify.sanitize`,
`encodeURIComponent`, `parseInt`, …) don't count; comparisons and `.length` don't count;
`location.hostname/origin/protocol` aren't sources; local variables that shadow globals
(`const location = useLocation()`) aren't sources.
Not yet: taint into callbacks (`arr.forEach(x => el.innerHTML = x)`), across files, and
React Router's `location.search`.

### 4.9 Library versions (v0.3, implemented)

- Banner comments from the parser's comment list (minifiers keep `/*!` and `@license`):
  jQuery, jQuery UI, React, Vue, Bootstrap, lodash, moment, Handlebars, DOMPurify, …
- Version constants in minified code: jQuery's `jquery:` property, AngularJS's
  `{full, codeName}` object.
- A small built-in advisory table (jQuery, jQuery UI, lodash, moment, Bootstrap,
  Handlebars, DOMPurify; AngularJS end-of-life). **Not a vulnerability database.**
- **OSV (v0.4, opt-in `--osv`):** one `querybatch` call with every detected
  (npm package, version), then one `/v1/vulns/{id}` call per vulnerability (at most
  200) for its summary and CVE aliases. Only package names and versions are sent. On
  success OSV's list replaces the built-in one (`advisories_from: "osv.dev"`; an empty
  list then means "no known vulnerabilities"); on failure the built-in list is kept and
  an error line says so. AngularJS keeps its end-of-life note, which OSV can't express.
  While crawling, files with libraries are held back until the lookup is done.

### 4.11 Diff / monitor mode (v0.4, implemented)

`jsintel --diff OLD.jsonl <inputs>` compares this run's attack surface with an earlier
`-f jsonl` run and prints only the changes; `.jsonl` inputs are read back as reports,
so two saved runs can be compared offline. Items are compared by what they are, not
where they were found (bundle names change on every deploy): endpoints by
`METHOD url` (new query/body/header parameters on a known endpoint are a "changed"
item), routes, GraphQL operations, DOM flows by source/sink/note, libraries by name
(version changes), secrets, hosts. Text or JSONL output; exit code 3 when something
changed, so it fits cron jobs and CI.

## 5. Data model (summary)

```jsonc
{
  "file": "main.3f9a.js",
  "sha256": "…",
  "endpoints": [{
    "method": "POST",            // null when unknown
    "url": "https://api.example.com/v2/users/{id}/orders",
    "kind": "http",              // http | websocket | eventsource | beacon
    "source": "axios",           // fetch | axios | jquery | xhr | angular-http | wrapper | string, "+wrapper" when resolved through a helper
    "confidence": "high",        // high | medium | low
    "query_params": ["page"],
    "body_params": ["sku", "qty"],
    "headers": ["Authorization", "X-Tenant"],
    "location": {"line": 1, "column": 48211}
  }],
  "secrets":   [{"kind": "aws_access_key_id", "redacted": "AKIA…F3Q2", "location": {…}}],
  "sourcemaps": ["main.3f9a.js.map"],
  "hosts": ["api.example.com"],
  "parse_errors": 0
}
```

Endpoint identity for dedupe and diffing: `(method, normalized url template)`.

## 6. Performance

- `oxc` parses with an arena allocator; one `Allocator` per file, reset and reused.
- Parse once, run all passes over the same AST.
- Profile before optimising: the semantic pass roughly halves throughput, and a cheaper
  scope pass that only tracks string-valued symbols is the first candidate.
- Content-hash cache: identical bundles across hosts (CDN, vendor chunks) are analyzed
  once.
- Parallelism: `rayon` across files; the analysis crate is synchronous by design.
- Hard limits: max file size (default 20 MB), max resolution depth, max template parts.

## 7. Safety

- The engine never executes target JavaScript in static mode.
- Hostile input: parsing and walking recurse once per nesting level, and a stack
  overflow **aborts the whole process** (it can't be caught). Found in testing:
  `a+a+…` 100k deep crashed the default stack. Defences in v0.1:
  - analysis threads get a 512 MB stack (`RECOMMENDED_STACK`; lazily committed on Linux),
  - files with bracket nesting above 10,000 are skipped with a reason, before parsing.
  - Remaining gap: a 1M-long binary chain with no brackets still relies on the big stack.
    For a long-running service, analyse each file in a **worker subprocess** so one hostile
    file can only kill its worker (v0.5).
- The parser is error-tolerant and must never panic on garbage → fuzzed with `cargo-fuzz`.
- Secrets are redacted in all output and logs unless `--show-secrets` is passed.

## 8. Roadmap

| Version | Scope |
|---|---|
| **v0.1** (this prototype) | Parse, scope-aware binding table, HTTP call sites, string sweep, secrets, sourcemap refs, nesting guard, JSONL CLI |
| **v0.2** (done) | `jsintel-fetch` crawler (URL input, follow chunks/imports/manifests/maps to a fixpoint, scope, budget), webpack/Vite/Next enumeration, source map recovery, router paths, crawl summary |
| **v0.3** (done) | Wrapper-function summaries, GraphQL operations, DOM XSS hints, library versions + advisory seed table, nested/relative routes |
| **v0.4** (done) | Cross-module/cross-file linking for webpack, class methods and Angular `HttpClient`, DOM taint through parameters, OSV lookups, diff/monitor mode |
| **v0.4.1** (done) | Fixes from the real-app benchmark: global-only jQuery, destructured/defaulted options, template-literal router paths, TypeScript/Vue/Svelte sources from maps, `sourceMappingURL` from comments only, wildcard routes; from the live GitHub run: `--exact-hosts`, `--save`, connection errors with their cause, router `/*` patterns |
| v0.5 | Real-world corpus and golden tests, Vite/Rollup ESM module linking (`import {x} from "./a.js"` across chunks), target-graph export for scanners, headless acquisition (`chromiumoxide`), subprocess isolation |
| v1.0 | Stable schema, scanner integration, fuzzing in CI, benchmark suite |

## 9. Testing

- Unit tests per pattern (tiny JS snippets → expected endpoints).
- Corpus tests: real-world bundles (React CRA, Next.js, Angular, Vue, jQuery sites) with
  golden JSON outputs.
- Compare results with jsluice and LinkFinder on the same corpus (recall/precision).
- `cargo-fuzz` on the analyzer entry point.

## 10. Toolchain note

The machine currently has Rust 1.85 (Debian package), which limits `oxc` to 0.75.x.
Installing the toolchain via `rustup` allows current `oxc` releases; the API changes
between versions are mostly renames.
