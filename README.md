<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.png">
    <img src="docs/assets/logo-light.png" alt="JSIntel" width="480">
  </picture>
</p>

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

**Optional version database.** Each release from v0.2.0 also ships `jsintel-versions-v2.vdb.xz` (19 MB, 30 MB
unpacked). It holds features of the releases of several thousand npm packages, and with it JSIntel identifies library
versions more often. JSIntel works without it.

```bash
sha256sum -c jsintel-versions-v2.vdb.xz.sha256   # from the release page
xz -d jsintel-versions-v2.vdb.xz
export JSINTEL_LIB_DB=$PWD/jsintel-versions-v2.vdb   # or pass --lib-db PATH
```

## Sample output

`jsintel samples/` in a terminal (colours not shown here):

```text
   ▗▟███▌      ▐███▙▖
  ▗███▀▀▘      ▝▀▀███▖         ▄▄▄   ▄▄▄▄▄▄▄▄ ▄▄▄                          ▗▄▄
  ▐██▌       ▟██▙ ▐██▌         ███ ▟█████████ ███           ▄▄▄            ▐██
  ▐██▌    ▄█▀▝▀▀▘ ▐██▌         ███ ███▖       ███ ▄▄▄▄▄▄▄  ▄███▄▄  ▗▄▄▄▄▄  ▐██
▄▄██▛▄███▄▘   ▗▄▄▖ ▜██▄▄       ███ ▜████▙▄▖   ███ ████████▖██████▗████████▙▐██
███▙▖█████▀▀▀▀▜██▛ ▗▟███       ███   ▀▀█████▄ ███ ███  ▐██▌ ███  ▐██▌   ███▐██
  ▜██▖▀▀▀ ▙▄      ▗██▛         ███       ▝███ ███ ███  ▐██▌ ███  ▐█████████▐██
  ▐██▌     ▀▀▟██▙ ▐██▌    ▄▄▄▄▟███ ▄▄▄▄▄▄▄███ ███ ███  ▐██▌ ███▄▄▐██▙▄▄▄▄▄▖▐██
  ▐██▙       ▝▀▀▘ ▟██▌    ██████▛▘ ████████▀▘ ███ ███  ▐██▌ ▝▜███ ▀▜██████▌▐██
   ▜████▌      ▐████▛
    ▝▀▀▀▘      ▝▀▀▀▘

  static JavaScript attack-surface analysis v0.2.0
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
  [library] jquery 3.4.1 (banner comment) — low identity, possible advisories:
      possible: if this is jquery 3.4.1 (weak identity): CVE-2020-11022 / CVE-2020-11023 (XSS in htmlPrefilter)

== 11 files: 36 endpoints, 3 secrets, 7 routes, 1 GraphQL operation, 2 DOM XSS hints, 1 library
```

The logo banner goes to stderr and only when it is a terminal; colours are used only when
writing to a terminal. Piped or saved output is plain text.
`--no-banner`, `--color never` (or the `NO_COLOR` environment variable) turn them off.
The v0.1.0-alpha binaries print the same findings without the banner, colours and the final
totals line.

## Analyse local files

```bash
./target/release/jsintel samples/                      # human-readable summary
./target/release/jsintel -f jsonl -c medium dist/      # JSONL, medium+ confidence only (endpoints and secrets)
./target/release/jsintel -f sarif dist/ > jsintel.sarif # SARIF 2.1.0 for code-scanning tools
```

**Output formats.** `text` for people; the machine formats follow the schema `jsintel-report/1`
([`docs/schema/jsintel-report-1.schema.json`](docs/schema/jsintel-report-1.schema.json)):

| `-f` | Content |
|---|---|
| `jsonl` | One `"type": "report"` record per input (the 0.1 report fields, plus `schema` and `type`), then one `"type": "summary"` record (inputs by status, files skipped by extension, partly analysed map sources, finding counts, run-level notes such as a failed OSV lookup) |
| `json` | One document: `tool`, `inputs` (status, diagnostics), `findings` (endpoints, routes, secrets, libraries, scripts, page links, GraphQL, DOM flows, hosts, source maps; each item names its `file`), `summary` |
| `sarif` | SARIF 2.1.0 results for problems only: sensitive secrets, confirmed advisories, DOM XSS hints (as notes). Endpoints, routes and libraries are inventory and stay in JSON. Columns are byte offsets within the line (equal to characters for ASCII code) |

Adding fields keeps `jsintel-report/1`; removing or changing one moves to `jsintel-report/2`.
Earlier `jsonl` runs (with or without the summary record) can be read back as inputs and for `--diff`.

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

Files and stdin of any extension are analysed. Directories are walked for `.js`, `.mjs`, `.cjs`,
`.jsx`, `.ts`, `.tsx`, `.mts`, `.cts`, `.vue`, `.svelte`, `.html` and `.htm` (`--ext` to change;
`.d.ts` skipped). A directory written by `--save` is read completely (its `index.jsonl`, and
older save names such as `a.js__v_1.2`); any other file left out is counted on stderr.

| Flag | Default | Meaning |
|---|---|---|
| `--max-file-size SIZE` | `20MiB` (20 971 520 bytes) | Skip larger inputs (raw and decoded size). Units `B`, `KB`/`MB`/`GB` (10³, 10⁶, 10⁹), `KiB`/`MiB`/`GiB` (2¹⁰, 2²⁰, 2³⁰). At most `128MiB`. Also caps crawl responses after decompression. |
| `--max-nesting-depth N` | 10 000 | Skip inputs nested deeper (brackets outside strings and comments, template expressions included). At most 100 000. |
| `--encoding` | `auto` | `auto`, `utf-8`, `utf-16le`, `utf-16be`. Auto: UTF-8 (with or without BOM), UTF-16 or UTF-32 with a BOM, BOM-less UTF-16 by its byte pattern. |
| `--language` | `auto` | `auto`, `javascript`, `typescript`, `jsx`, `tsx`. Auto: by file name; HTML documents (by name or leading content) are analysed by their executable inline scripts, each checked on its own (a block that does not parse is left out and reported; scripts inside markup comments are ignored), while the secret rules read the whole markup (attributes, data blocks); crawled pages are analysed the same way; a JavaScript-named file with parse errors and TypeScript-only syntax is retried once as TypeScript. A chosen language is used as is. |

**Limits.** Peak memory measured at about 50 bytes per input byte (1.1 GB for a 20 MB bundle,
4.8 GB for 100 MB), which is why the size limit has a ceiling. The nesting ceiling is half
of the depth at which every construct tested still analysed safely (200 000 levels); deeper
input could overflow the stack, which aborts the process instead of failing cleanly.

**Status.** Every JSON report has an `input` object: `status` (`complete`, `partial`,
`skipped`, `failed`), `encoding`, `language`, the limits, the measured nesting and
`diagnostics` (`size-limit`, `nesting-limit`, `lossy-decoding`, `encoding-guessed`,
`html-content`, `inline-block-skipped`, `html-like-comments`, `language-fallback`, `nul-recovered`,
`parse-salvage`, `parse-errors`, `read-error`, `deobfuscated`). `partial`
means findings are usable but something may be missing (parse errors, undecodable bytes, a
stray NUL replaced by a space to parse). Columns are UTF-8 byte offsets in the decoded text;
for UTF-16 input line numbers match the file, columns do not.

**Exit codes.** `0` every input complete (or no changes in diff mode), `1` failure (for
example the only input could not be read), `2` invalid invocation, `3` changes in diff mode,
`4` partial: some input was skipped, failed or only partially analysed. 1, 2 and 4 take
precedence over 3. Original sources rebuilt from source maps (`<map>!<path>`) report their own
status but do not change the exit code.

**Redaction.** Unless `--show-secrets` is given, every detected secret value is masked wherever it
appears in a report (`secrets`, script URLs with keys in their query, endpoints, routes), in every
output format.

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
`version: "unknown"` and `version_candidates`. A finding with a weak identity
(`identity_confidence: low`) keeps its name, but only evidence that names the library itself (a
banner, its own code constant, a version set on an object named after it, the version
database's fit) can give it a version; versions near its code or under a learned name are kept
in `version_evidence` without voting. A version npm never published for the package is set
aside whenever the release list is known (pre-releases are never set aside: the list holds
stable releases). Confirmed `advisories` need an exact version **and** an identity of medium or
high confidence; a weak identity's advisories and each candidate's are listed in
`possible_advisories` instead (from OSV with `--osv` / `--osv-db`, else the built-in table).
Every observation is kept in `version_evidence`.

`majority` and `weighted` (with a versioned `--lib-weights` file) are experimental: their
`support_permille` is normalized evidence support, not a probability. In a pre-registered
comparison on the development benchmark (v0.2), neither beat `conservative` (majority decided
the same; reliability weights fitted on development data lost precision without a recall gain),
so `conservative` stays the default and no weights ship.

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
works offline. `-f jsonl` prints one change per line, `-f json` one `"type": "diff"` document. Exit code 3 means something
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
| Libraries | ~6 500 packages by fingerprint, any by banner or source-map path; bundled dependencies reported under the package that includes them; versions from banners, header comments, constants (also through minified variables: `t.VERSION=e`); advisories from a small built-in table, or from OSV with `--osv` / `--osv-db` |
| Obfuscated code | javascript-obfuscator string arrays and Dean Edwards' packer decoded before analysis |
| String sweep | Other path-like strings (low confidence) |
| Secrets | AWS, Google, GitHub, Slack, Stripe, SendGrid, JWT, private keys (with key material), credential-named variables/properties/headers (`apiKey`, `X-…-DeveloperKey`, `Ocp-Apim-Subscription-Key`), credentials in URLs (`?api_key=…`); password literals in password-named slots (medium only beside a user/login key or sign-in call; 5–7 characters only then; never in translation tables, slugs or generated CSS class names), public-by-design IDs (reCAPTCHA and hCaptcha site keys, Azure Application Insights keys, MSAL client IDs); digests, IVs and salts under names that say so are not reported; one finding per value per file from its strongest occurrence (a live assignment over a documentation example; other places in `also_at`), notes for public-by-design keys, JWT claims decoded (Supabase `anon` vs `service_role`); confidence raised for a value sent in a credential header (`Authorization`, `X-Api-Key`, also `"Bearer " + token`), lowered for test/example names and files, with the reason in the note; redacted unless `--show-secrets`; every rule in [`docs/secret-rules.md`](docs/secret-rules.md) |

URL building is resolved through constants, object paths, template literals, `+`,
`.concat()` and `encodeURIComponent`, with scope-aware variable resolution. Anything
unknown is kept as a named hole: `/api/users/{id}`.

## AI-assisted review (experimental, opt-in)

`--ai-scan PROVIDER:MODEL[:KEY]` sends redacted first-party code from **local** files to any OpenAI-compatible model
and reports its observations separately from the findings. Supported providers: NVIDIA, OpenRouter, Groq, Gemini,
Mistral, Cerebras, SambaNova, Hugging Face, DeepSeek, Together, Fireworks, OpenAI, a local Ollama or llama.cpp
server, or any `custom` URL. It is off by default. Before anything is sent, JSIntel redacts secrets, shows what it
will send and asks for consent (`--ai-yes` gives it in scripts). `--ai-dry-run` prints the exact requests and sends
nothing. Only observations whose quoted code is found at the reported location are kept. Everything the model says
beyond that is unverified inference, so this is not a vulnerability scanner. If the review fails, the findings are
unchanged and the run exits 4. In the release evaluation (one free model, synthetic apps, AI raters), every quote was real and no planted secret was sent, but only about half of the observations were rated useful. Expect noise, especially at `info` relevance. Details: [`docs/ai-review.md`](docs/ai-review.md).

```bash
export OPENROUTER_API_KEY=…
jsintel ./dist --ai-scan openrouter:meta-llama/llama-3.3-70b-instruct:free
```

## Evaluation

v0.2.0 was evaluated once on a sealed set of real-world sites, set aside before development started and never
used for tuning. The set holds 297 hosts in 13 organisations, with code saved from public bug-bounty programmes.

- **Labels:** from two blind passes of one AI model, **not verified by a person**. Treat the numbers as estimates.
- **Sample:** a stratified sample of everything that JSIntel, its earlier release candidate and eight other
  open-source tools reported on that code.

| What | v0.2.0 | rc1 | Other tools |
|---|---|---|---|
| Endpoint precision (sample n=45) | 0.82–0.85 | 0.82–0.85 | jsluice 0.41, xnLinkFinder 0.25, LinkFinder 0.16 |
| Library name correct (n=85) | 0.81–0.83 | 0.81–0.83 | retire.js 1.0 (41 claims vs 1 580) |
| Secret records that are any key, private or public (n=38) | 0.40 | 0.40 | gitleaks 0.50, detect-secrets 0.003 |

- The sample held **no real credential**, so it cannot measure credential detection.
- Two or more other tools found 36 208 strings in JavaScript that JSIntel did not report, with no known reason for
  the difference. In a sample of 120 of them, none was an endpoint: they were translation keys, module IDs and code
  fragments.
- The real misses are:
  - URLs in HTML attributes, which are out of scope;
  - client routes, which are reported under `routes`;
  - a few hundred templated paths and base prefixes.
- The evaluation also found one regression: a library version read from a release identifier (see Known issues).

Full results, intervals and limitations are published with the release.
The v0.1 comparison against open-source tools (pre-registered; endpoints, secrets, libraries) will be published with
the accompanying paper. No comparison with commercial tools was made.

## Known issues

- A release identifier next to a library's code can be read as that library's version. The release evaluation
  found this with maplibre-gl, reported as `5.2.23-uos51.26` instead of 4.7.1.
- Some library release lists in the optional version database are out of date. The database was kept as
  evaluated.
- Library identity can be wrong in large bundles for a few libraries with generic markers
  (d3, tippy.js, zepto, jszip); treat those as hints. Version fusion cannot repair a wrong
  identity.
- Some indexed libraries are missed in some builds: a chunk holding only part of a library (quill),
  a build whose strings differ from the indexed ones (highlight.js), or fewer whole-literal
  anchors than the threshold (dompurify). yui is not covered. Next.js is recognised by its client
  entry (`window.next`); its other chunks do not name it.
- Learned version names are matched in their exact case; a library whose name changed case
  between releases and whose fingerprint data learned only one form (axios `version` →
  `VERSION`) gets that version from other evidence only.
- A release-database fit that is unique but has foreign strings is still taken as the
  version when nothing in the file states one; versions written in template literals
  (`` `19.2.7` ``) are not read. The database thresholds were not tuned on a calibration split.
- Endpoint recall: some real API paths built in ways the analyser does not follow are missed;
  low-confidence string endpoints include path fragments (`/posts` appended to a user path).
- Password literals are found only in password-named slots with a password-shaped value (a digit
  or symbol); passwords made of letters only, or held under other names, are missed.
- A `{path: "/x"}` object counts as a client route only inside a router table (router keys such
  as `component`, a `routes`-named variable or property, a router call, or a list of path
  objects); elsewhere the path is a low-confidence endpoint.
- In HTML markup only root-relative links, form actions, `hx-*` requests and absolute URLs whose path
  says API are endpoints. Links to pages are listed apart, in `links`.
- Inputs above `--max-file-size` (at most 128 MiB) and nesting above 100 000 are skipped.

In v0.1.0-alpha (fixed in v0.2.0): `--lib-db` could replace a version stated in the file;
UTF-16, HTML-as-`.js`, TypeScript in `.js` and NUL characters were not handled; a missing
input path exited with 0.

## Layout

```
crates/jsintel-core      data model (serde)
crates/jsintel-analyze   parsing + analysis passes (pure, no I/O)
crates/jsintel-fetch     crawler (tokio + reqwest/rustls)
crates/jsintel-review    opt-in AI review (--ai-scan): planner, redaction, client, quote validation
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
