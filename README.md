# JSIntel

Static JavaScript analysis for attack-surface discovery, written in Rust on top of the
[oxc](https://oxc.rs) parser. It reads bundles the way a developer would: it resolves how
URLs are built, recognises HTTP call sites, finds every lazy chunk and source map a
bundle can load, and outputs ready-to-test endpoints.

Design: [docs/DESIGN.md](docs/DESIGN.md)

## Install

Requires Rust 1.85 or newer ([rustup](https://rustup.rs)).

```bash
git clone https://github.com/sudor-io/jsintel && cd jsintel
cargo build --release --locked        # binary: ./target/release/jsintel
# or install it on your PATH:
cargo install --path crates/jsintel-cli --locked
```

## Analyse local files

```bash
./target/release/jsintel samples/                      # human-readable summary
./target/release/jsintel -f jsonl -c medium dist/      # JSONL, medium+ confidence only
```

## Crawl a site (only targets you're authorised to test)

```bash
./target/release/jsintel https://app.example.com/
./target/release/jsintel -f jsonl --max-requests 300 --delay-ms 100 https://app.example.com/
./target/release/jsintel -H "Cookie: session=…" --scope cdn.example-static.net https://app.example.com/dashboard
```

From each seed page it fetches `<script src>`, module preloads and inline scripts, then
follows everything the bundles can load: webpack chunks (enumerated from the runtime,
including pages the UI never links to), `import()` targets, Vite preload lists, Next.js
build manifests and source maps (referenced, inline, header, or guessed `<file>.map`).
Original sources recovered from maps are analysed too; they often contain code that
minification removed.

| Flag | Default | Meaning |
|---|---|---|
| `--max-requests` | 1000 | Hard cap on HTTP requests |
| `--concurrency` | 8 | Parallel requests |
| `--delay-ms` | 0 | Minimum gap between request starts |
| `--timeout` | 20 | Per-request timeout (seconds) |
| `--scope HOST` | seeds' sites | Extra host/site allowed (repeatable) |
| `--any-host` | off | Follow scripts on any host |
| `--exact-hosts` | off | Only the seeds' hosts and `--scope` hosts exactly (for bug-bounty scopes that list hosts, not `*.example.com`) |
| `--save DIR` | | Keep every fetched page, script and source map (`DIR/<host>/<path>`; `DIR/index.jsonl` maps files to URLs) |
| `--scope-file FILE` | | Program scope as JSON: `roots`, `include_exact/suffixes/globs`, `exclude_exact/suffixes/globs`, `require_include`; exclusions win, redirects included |
| `-H "Name: value"` | | Extra request header (repeatable) |
| `--no-guess-maps` | | Don't try `<script>.map` |
| `--include-vendor` | | Also analyse node_modules sources from maps |
| `--osv` | off | Look library versions up in [OSV](https://osv.dev) (sends package names and versions to api.osv.dev) |
| `--osv-db PATH` | | Offline advisory lookup in an OSV export on disk (nothing is sent anywhere) |
| `--lib-db PATH` | | Offline library release database built with `tools/libfp/releases.py` (see Known issues) |

Webpack chunks often call code from other chunks (`n(1).client.get(…)`). Each chunk's
module exports are collected during the crawl, and chunks that use modules from
elsewhere are analysed again at the end with those exports, so those calls resolve too.

## Monitor for changes

```bash
./target/release/jsintel -f jsonl https://app.example.com/ > monday.jsonl
./target/release/jsintel --diff monday.jsonl https://app.example.com/
```

```
== attack-surface changes: 1 added, 1 removed, 2 changed
  ~ [endpoint] POST https://api.shop-example.test/v3/checkout   (+body=giftCard)
  + [endpoint] POST https://api.shop-example.test/v3/orders/{e}/refund   (high)
  - [endpoint] GET https://api.shop-example.test/v3/cart
  ~ [library] jquery 3.4.1 -> 3.5.0   (0 known advisories)
```

File names and line numbers are ignored, since bundle names change on every deploy.
`.jsonl` inputs are read back as saved runs, so `jsintel --diff old.jsonl new.jsonl`
works offline. `-f jsonl` prints one change per line. Exit code 3 means something
changed.

Scope: by default only the seeds' sites are contacted (`app.example.com` allows
`*.example.com`). Out-of-scope URLs are counted in the stats line, never fetched, and
redirects can't leave the scope.

## What it finds

| Pattern | Example |
|---|---|
| fetch / Request | `fetch(\`${BASE}/users/${id}\`, {method, headers, body})` |
| axios + instances | `axios.create({baseURL})`, also bundler interop `a().create(…)` |
| Wrapper clients | `e.http.delete("/api/v2/sessions/" + id)` (medium confidence) |
| jQuery | `$.ajax({url, type, data})`, `$.get`, `$.post` |
| XHR, WebSocket, EventSource, sendBeacon | `xhr.open("DELETE", url)` |
| Wrapper functions | `request("/users", {method: "POST", body})` resolved through `request → fetch`, also wrappers of wrappers |
| Webpack modules | `n(1).client.get(…)`, `(0, r.getUser)(id)` with `n.d(t, {getUser: …})` exports, also across chunk files |
| Classes | `this.request(…)`, `api.getUser(…)` after `api = new Api()`, `this.http = axios.create(…)`, Angular `this.http.get(…)` |
| Client routes | Router configs incl. nested `children` (`/admin/users/:id`), Next.js pages |
| GraphQL | Operations and variables from `gql` templates, query strings, precompiled Apollo documents, persisted-query hashes |
| DOM XSS hints | `location.*`, `document.referrer`, `window.name`, postMessage data → `innerHTML`, `eval`, `document.write`, jQuery `.html()`, `location =`, `dangerouslySetInnerHTML` …, also through function parameters (`via render()`) (for review, not confirmed bugs) |
| Libraries | Versions from banners and constants; advisories from a small built-in table, or from OSV with `--osv` |
| String sweep | Other path-like strings (low confidence) |
| Secrets | AWS, Google, GitHub, Slack, Stripe, SendGrid, JWT, private keys (with key material), credential-named variables/properties/headers (`apiKey`, `X-…-DeveloperKey`, `Ocp-Apim-Subscription-Key`), credentials in URLs (`?api_key=…`); one finding per value per file, notes for public-by-design keys, JWT claims decoded (Supabase `anon` vs `service_role`); redacted unless `--show-secrets` |

URL building is resolved through constants, object paths, template literals, `+`,
`.concat()` and `encodeURIComponent`, with scope-aware variable resolution. Anything
unknown is kept as a named hole: `/api/users/{id}`.

## Evaluation

JSIntel was evaluated in a pre-registered benchmark against open-source tools on identical
inputs (results and full method will be published with the accompanying paper):

- **Routes and endpoints:** on six self-hosted applications not used during development, macro
  F1 0.41 against 0.06–0.08 for jsluice, LinkFinder and xnLinkFinder (six apps only; one app
  favoured jsluice, two defeated every tool).
- **Secrets:** on two held-out synthetic corpora, the highest sensitive recall (0.994) of nine
  tools with no false positive, against Gitleaks, Nosey Parker, Kingfisher, TruffleHog,
  detect-secrets, Nuclei, SecretFinder and jsluice. The corpora were written by JSIntel's
  author; no independent secrets corpus has been used yet. On real production bundles JSIntel
  also reported no false positive.
- **Libraries:** more library instances identified than Retire.js and Lighthouse's
  library detector; Retire.js is more exact on the versions it does report.

No comparison with commercial tools was made.

## Known issues (v0.1.0)

- `--lib-db` can replace a version stated in the file with a wrong database match on real,
  re-bundled builds. Without `--lib-db` the version shown is the one the file states.
- Library identity can be wrong in large bundles for a few libraries with generic markers
  (d3, tippy.js, zepto, jszip); treat those as hints.
- No rule for hard-coded password literals (`password: "…"`); only credential formats and
  credential-named keys are detected.
- Files over 20 MB and nesting deeper than 10,000 levels are skipped (reported in `skipped`).
- UTF-16 files, HTML saved with a `.js` extension and TypeScript syntax in `.js` files are not
  analysed.
- A missing input path prints an error but exits with code 0.

## Layout

```
crates/jsintel-core      data model (serde)
crates/jsintel-analyze   parsing + analysis passes (pure, no I/O)
crates/jsintel-fetch     crawler (tokio + reqwest/rustls)
crates/jsintel-cli       command-line tool
samples/                 example inputs; samples/site is a fixture web app
tools/libfp/             builders for the library fingerprints and the --lib-db database
```

## Tests

```bash
cargo test
```

The crawler tests serve `samples/site` from an in-process server that behaves like a
single-page app (unknown paths return `index.html`), and check that nothing is
requested twice and nothing out of scope is contacted.

## Toolchain

Minimum supported Rust version: 1.85 (which pins `oxc` to 0.75.x). Tested with 1.85 and current stable.

## Responsible use

Crawl only applications you own or are authorised to test. See
[RESPONSIBLE-USE.md](RESPONSIBLE-USE.md).

## Licence

JSIntel is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE.md):
free for noncommercial use (personal, research, education, nonprofit and public-sector use as
the licence defines it). Commercial use needs a separate licence — see
[COMMERCIAL-LICENSING.md](COMMERCIAL-LICENSING.md). Citation: [CITATION.cff](CITATION.cff).
