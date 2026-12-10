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

## Sample output

`jsintel samples/` in a terminal (colours not shown here):

```text
   _         _           _            _
  (_)  ___  (_)  _ __   | |_    ___  | |
  | | / __| | | | '_ \  | __|  / _ \ | |
  | | \__ \ | | | | | | | |_  |  __/ | |
 _/ | |___/ |_| |_| |_|  \__|  \___| |_|
|__/   static JavaScript attack-surface analysis v0.1.0
       use only on targets you are authorised to test

== samples/app.js  (1722 bytes, 0 parse errors)
  [low ] ?       https://api.shop-example.com   (string @2:17)
  [low ] ?       /users   (string @4:27)
  [low ] ?       /orders   (string @4:53)
  [low ] ?       /orders/export   (string @4:72)
  [low ] ?       https://api.shop-example.com/v2   (string @6:36)
  [high] GET     https://api.shop-example.com/v2/users/{id}?expand=roles   (fetch @9:20) query=expand headers=Authorization,X-Tenant
  [high] POST    https://api.shop-example.com/v2/orders   (axios @17:9) body=sku,qty,coupon headers=X-Idempotency-Key
  [high] GET     https://api.shop-example.com/v2/orders/export   (axios @21:9) query=from,to,format
  [high] PUT     /internal/feature-flags   (axios @24:0) body=flag,enabled
  [high] POST    /legacy/report.php   (jquery @26:0) body=reportId,debug
  [high] GET     /legacy/search.php   (jquery @27:0) query=q
  [high] DELETE  /admin/users/{userId}   (xhr @30:0)
  [high] ?       wss://realtime.shop-example.com/socket?token={t}   (websocket @32:11) query=token
  [high] POST    /telemetry/collect   (beacon @33:0)
  [secret] google_api_key AIza…l123 [public, High] @44:23  (Google API key. Keys used in browser code (Maps, Firebase) are public by design: report only if it is unrestricted (no HTTP-referrer / API restrictions) or enables a billable API)
  [route] /admin/debug
  [route] /settings/billing
  [sourcemap] app.js.map
  [hosts] api.shop-example.com, realtime.shop-example.com
…  (9 more files)
== samples/site/static/js/vendor.1c2d.js  (628 bytes, 0 parse errors)
  [high] POST    /api/v3/profile/email   (fetch+wrapper @5:0) body=email,otp
  [graphql] mutation UpdateEmail vars=email
  [dom-xss?] postMessage data -> innerHTML @6:89 (no origin check in handler)
  [library] jquery 3.4.1 (banner comment) — 1 advisory (built-in):
      CVE-2020-11022 / CVE-2020-11023 (XSS in htmlPrefilter)

== 11 files: 36 endpoints, 3 secrets, 7 routes, 1 GraphQL operation, 2 DOM XSS hints, 1 library
```

The logo banner goes to stderr and only when it is a terminal; colours are used only when
writing to a terminal. Piped or saved output is plain text, and `-f jsonl` is unchanged.
`--no-banner`, `--color never` (or the `NO_COLOR` environment variable) turn them off.
The v0.1.0-alpha binaries print the same findings without the banner, colours and the final
totals line.

## Analyse local files

```bash
./target/release/jsintel samples/                      # human-readable summary
./target/release/jsintel -f jsonl -c medium dist/      # JSONL, medium+ confidence only
```

Source maps next to local files are read: the `.map` a file references (a relative path or
`file:`; nothing is fetched), an inline map, `<file>.map` when the file references none, or a
`.map` given by name. The npm packages its paths name (`node_modules/<name>/…`) join the
file's libraries, with exact versions from pnpm/Bun/Yarn store paths or an embedded
`package.json`; the application's original sources are analysed as `<map>!<path>`
(`--include-vendor` adds the vendor sources, `--no-sourcemaps` reads no map).

Obfuscated files are decoded before analysis: javascript-obfuscator string arrays (base64 or
RC4, rotated, behind aliases and wrapper functions; the rotation is verified with the
obfuscator's own checksum, so a wrong decoding is never used) and Dean Edwards' packer
(`eval(function(p,a,c,k,e,d){…})`). Findings come from the decoded text, locations from the
original; the report's `input.diagnostics` says what was decoded (`deobfuscated`).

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
| `--include-vendor` | | Also analyse node_modules sources from maps (crawl and local maps) |
| `--osv` | off | Look library versions up in [OSV](https://osv.dev) (sends package names and versions to api.osv.dev) |
| `--osv-db PATH` | | Offline advisory lookup in an OSV export on disk (nothing is sent anywhere) |
| `--lib-db PATH` | `$JSINTEL_LIB_DB` | Offline version database: built with `tools/libfp/versions_db.py` (function and string features of every selected release; releases that fit equally stay candidates; a stated version the code contradicts becomes a conflict), or the older `tools/libfp/releases.py` JSON. It never silently replaces a version the file states |

Webpack chunks often call code from other chunks (`n(1).client.get(…)`). Each chunk's
module exports are collected during the crawl, and chunks that use modules from
elsewhere are analysed again at the end with those exports, so those calls resolve too.

## Inputs, limits and exit codes

Files and stdin of any extension are analysed; directories are walked for `.js`, `.mjs`,
`.cjs` and `.jsx` files.

| Flag | Default | Meaning |
|---|---|---|
| `--max-file-size SIZE` | `20MiB` (20 971 520 bytes) | Skip larger inputs (raw and decoded size). Units `B`, `KB`/`MB`/`GB` (10³, 10⁶, 10⁹), `KiB`/`MiB`/`GiB` (2¹⁰, 2²⁰, 2³⁰). At most `128MiB`. Also caps crawl responses after decompression. |
| `--max-nesting-depth N` | 10 000 | Skip inputs nested deeper (brackets outside strings and comments, template expressions included). At most 100 000. |
| `--encoding` | `auto` | `auto`, `utf-8`, `utf-16le`, `utf-16be`. Auto: UTF-8 (with or without BOM), UTF-16 with a BOM, BOM-less UTF-16 by its byte pattern. |
| `--language` | `auto` | `auto`, `javascript`, `typescript`, `jsx`, `tsx`. Auto: by file name; HTML documents (by name or leading content) are analysed by their executable inline scripts; a JavaScript-named file with parse errors and TypeScript-only syntax is retried once as TypeScript. A chosen language is used as is. |

**Limits.** Peak memory measured at about 50 bytes per input byte (1.1 GB for a 20 MB bundle,
4.8 GB for 100 MB), which is why the size limit has a ceiling. The nesting ceiling is half
of the depth at which every construct tested still analysed safely (200 000 levels); deeper
input could overflow the stack, which aborts the process instead of failing cleanly.

**Status.** Every JSON report has an `input` object: `status` (`complete`, `partial`,
`skipped`, `failed`), `encoding`, `language`, the limits, the measured nesting and
`diagnostics` (`size-limit`, `nesting-limit`, `lossy-decoding`, `encoding-guessed`,
`html-content`, `language-fallback`, `nul-recovered`, `parse-errors`, `read-error`,
`deobfuscated`). `partial`
means findings are usable but something may be missing (parse errors, undecodable bytes, a
stray NUL replaced by a space to parse). Columns are UTF-8 byte offsets in the decoded text;
for UTF-16 input line numbers match the file, columns do not.

**Exit codes.** `0` every input complete (or no changes in diff mode), `1` failure (for
example the only input could not be read), `2` invalid invocation, `3` changes in diff mode,
`4` partial: some input was skipped, failed or only partially analysed. 1, 2 and 4 take
precedence over 3.

## Library versions

**Identity.** String fingerprints for 49 hand-picked libraries (`tools/libfp/build.py`) and
for about 3 200 npm packages chosen by a fixed rule from public popularity data
(`tools/libfp/coverage.py`, `popular.py`: jsDelivr's top 2 000; npm's high-impact packages
that declare a browser build, or only a bundler `module` entry; and dependencies that many of
them pull in); literals taken from the syntax tree of four releases' CDN file and bundle,
unique as substrings across all packages' files, plus function fingerprints (the order of
property operations per function) unique to a package. Banner comments name any package.

**Relations.** A package found inside or next to a detected package that includes it — a
dependency its releases declare (npm metadata), or code its own published builds carry
(select2's AMD loader, Chart.js's colour package) — is reported under it, in `includes`, with
its own version and advisories, not as a separate library. Packages released in lockstep with
an umbrella (`@vue/runtime-core` with `vue`) are reported as the umbrella. A banner naming a
package whose code is not in the file, directly before another library's code, is noted on
that library instead. Each finding states what identified it (`identity_basis`) and a
measured confidence level for that kind of evidence (`identity_confidence`: high, medium,
low).

Each detector (banner comment, AST version constant, three.js revision, version phrase,
learned version assignment, nearest version literal, optional release database) reports
what it sees; the same version literal seen by several detectors counts once. The default
`--lib-version-policy conservative` takes library-specific explicit evidence first and never
lets weaker evidence (or the release database) override it. Disagreement is reported as
`version_status: conflict` and a release-database tie as `ambiguous`, both with
`version: "unknown"` and `version_candidates`. Advisories are given only for exact versions;
`possible_advisories` lists what would apply to each candidate. Every observation is kept
in `version_evidence`.

`majority` and `weighted` (with a versioned `--lib-weights` file) are experimental and not
calibrated: their `support_permille` is normalized evidence support, not a probability.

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
| Libraries | ~3 300 packages by fingerprint, any by banner or source-map path; bundled dependencies reported under the package that includes them; versions from banners, header comments, constants (also through minified variables: `t.VERSION=e`); advisories from a small built-in table, or from OSV with `--osv` / `--osv-db` |
| Obfuscated code | javascript-obfuscator string arrays and Dean Edwards' packer decoded before analysis |
| String sweep | Other path-like strings (low confidence) |
| Secrets | AWS, Google, GitHub, Slack, Stripe, SendGrid, JWT, private keys (with key material), credential-named variables/properties/headers (`apiKey`, `X-…-DeveloperKey`, `Ocp-Apim-Subscription-Key`), credentials in URLs (`?api_key=…`); one finding per value per file, notes for public-by-design keys, JWT claims decoded (Supabase `anon` vs `service_role`); confidence raised for a value sent in a credential header (`Authorization`, `X-Api-Key`, also `"Bearer " + token`), lowered for test/example names and files, with the reason in the note; redacted unless `--show-secrets` |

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

## Known issues

- Library identity can be wrong in large bundles for a few libraries with generic markers
  (d3, tippy.js, zepto, jszip); treat those as hints. Version fusion cannot repair a wrong
  identity.
- A release-database fit that is unique but has foreign strings is still taken as the
  version when nothing in the file states one; versions written in template literals
  (`` `19.2.7` ``) are not read. Thresholds await calibration.
- No rule for hard-coded password literals (`password: "…"`); only credential formats and
  credential-named keys are detected.
- Very long member chains (`a.b.b.b…`, tens of thousands of links) make the DOM-flow
  analysis slow (minutes for 20 000 links); they are not limited by the nesting guard.
- Inputs above `--max-file-size` (at most 128 MiB) and nesting above 100 000 are skipped.

In v0.1.0-alpha (fixed on `main`): `--lib-db` could replace a version stated in the file;
UTF-16, HTML-as-`.js`, TypeScript in `.js` and NUL characters were not handled; a missing
input path exited with 0.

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
