# Changelog

## Unreleased (0.3.0 development)

**Licence:** JSIntel is now under the MIT License, so commercial use is free too. Earlier versions were released under
the PolyForm Noncommercial License 1.0.0.

Upgrading from 0.2.0:
- **Secret kind renamed:** `high_entropy_string` is now `generic_api_key` (same role: a random-looking value under a
  key-like name, unknown class, low confidence). It also covers `…token`/`…secret` names the credential-name rule
  does not take and client/application ids. Consumers that match the old name should match both.
- **Text output:** an unknown, low-confidence secret is labelled `[unknown, low confidence: verify]`. It is still
  shown; JSON/JSONL are unchanged. Low-confidence libraries without a version or advisory are named on one line.
- **New report field `links`:** addresses a page or script names without calling them; `source` says where each was found
  (see Endpoints).
- **Secret class:** client and application ids, CAPTCHA site keys and analytics write keys are `public`, no longer
  `unknown`.
- **Version database v5** (`versions-v5.vdb`): adds whole-file build hashes (33 319 releases) under a reserved index
  entry, and an `ember-source` shard. 0.2 engines read it and ignore the hashes.

Libraries:
- A file that is a published release build byte for byte (as served, or normalised: BOM, CRLF, jsDelivr header,
  source-map comment) gets that exact version (`build_hash`, identity `high`); builds several releases share stay a
  tie.
- Version patterns learned from each library's own published builds (`data/libver.json`, 365 libraries; a pattern
  never misreads any recorded release and no other library uses it), and a
  file name or URL naming the library and its version (`jquery-3.5.1.min.js`, `/npm/x@1.2.3/`): `learned_pattern`.
- An application release identifier (`SENTRY_RELEASE`, `release`, `buildId`, `appVersion`), a commit hash or an
  unusual pre-release tag is never taken as a library version from nearby code (fixes S8-1).
- The fingerprint index grew from about 3 300 to 6 453 npm packages (3 639 of jsDelivr's 5 000 most requested are in
  it), covers every recorded release of a library, not only the strings most releases share, and reads each release's
  browser build (`tools/libfp/extend_index.py`). ECharts refreshed, Ember (`ember-source`) added.
- Weak matches need two kinds of evidence. Fewer than ten strings of a package with few recorded functions name it only
  when three of them are strings most releases share, or three of its functions match too. Functions name a package when
  four of those most releases share (and 30 % of them) match, when three match beside one of its strings, or when five
  match and it has under eight strings (`function-fingerprint`).
- Relations cover the larger index, so a bundled dependency is reported under the package that includes it. A package is
  no longer renamed to a less used one that pins it (`lexical` to `@lexical/yjs`, `ag-grid-community` to
  `ag-grid-enterprise`), and a republished copy (`jquery-slim`) is not a library of its own. Each package's relations are
  read only when it is found.
- Next.js is recognised by its client entry (`window.next`), with its version. react-dom's version is read from what it
  registers with the developer tools, and ua-parser-js's from its static API in minified builds.
- Pre-release versions with hyphens are read (`19.3.0-canary-<hash>-<date>`).
- A weak fingerprint match is `medium` when a second kind of evidence agrees: a published version stated in the code
  (right in 96 of 102 on dev+cal), or a good fit to a recorded release (143 of 158).
- A library keeps its own version constant inside the code of a package that bundles it.
- When the code states one version and its features fit that release, a banner that says another no longer wins; when the
  code fits other releases and states nothing, the result is a conflict instead of the banner's version.
- Two ties that share releases are a tie of the shared ones (exact when one is left), not a conflict.

Secrets:
- New provider formats, each written from the provider's documentation (linked in `docs/secret-rules.md`): Doppler,
  Dynatrace, New Relic user and ingest keys, LaunchDarkly SDK and mobile keys, Grafana service-account tokens,
  Akamai mPulse API keys (public).
- A provider rule wins over a name-only rule for the same value in either layer (raw text and syntax tree).
- More provider formats from the providers' documentation: Sentry user/org/service tokens, HashiCorp Vault tokens,
  Contentful CMA tokens, Mailchimp API keys, Databricks tokens, Docker Hub tokens, Heroku OAuth tokens, PlanetScale
  tokens and passwords, Square access tokens, Flutterwave secret keys, Replicate, Pulumi and Groq API keys; public:
  Square application IDs, Flutterwave public keys, Razorpay key IDs, Adyen client keys, Braintree tokenization keys.
- Names of build-time configuration are read without the build tool's prefix (`REACT_APP_`, `NEXT_PUBLIC_`, `VITE_`, …):
  `REACT_APP_CLIENT_ID` was taken for a React list key and `NEXT_PUBLIC_MAPS_KEY` for a public key's name.
- Class fields compiled to a helper call (`_defineProperty(this, "clientId", "…")`) name their value; the token an SDK is
  started with (`sdk.init({token: "<uuid>"})`) is a lead; an id under `row.token` is not (the object is no provider).
- A 5–7 character password beside a user name may repeat a character. RSA public keys are reported as public.
- Values in JSON held inside a string (`\"apiKey\":\"…\"`) are read like any other named value, also in data blocks.
- Algolia keys under Algolia's name: `algolia_admin_key`, and `algolia_api_key` when the name does not say which it is.
- reCAPTCHA Enterprise, v2 and v3 key names, and site keys set with `setAttribute`, are site keys.
- `generic_api_key` leaves per-visit values alone (visit and visitor tokens, form/post keys, anti-forgery and verification tokens, paging and
  feedback tokens).

Endpoints:
- HTML documents: URLs in the markup (`href`, `src`, `action`/`formaction` with the form's method, `hx-*` verbs,
  `srcset`, URL-named `data-*` attributes, meta refresh) are endpoints (`source: "html-attribute"`), on by default.
  Character references and `%2F` are decoded; script/style bodies and comments are not markup; static assets,
  `mailto:`, `javascript:` and fragments are left out (asset extensions are checked without the query string). Without
  a method, only root-relative paths (medium) and absolute URLs whose path says API (`/api/`, `/graphql`, `/v2/`, …;
  low) are kept: on the real-world corpus, relative strings and links to other sites were not endpoints.
- Page links of an HTML document (`<a>`, `<area>`, frames, canonical/alternate pages) that are not endpoints are listed
  in `links`. The text output gives their number and main hosts.
- `links` also has the addresses a page or script holds as data (`source: "data"`): JSON blocks (`application/json`,
  `ld+json`, speculation rules) and JSON attributes of a page, and JSON inside JavaScript strings (`JSON.parse("…")`,
  streamed page data), JSON within JSON included. Vocabulary names, static and source files, encoded data and patterns
  are left out. Data is not code: none of these addresses becomes an endpoint.
- `links` also has the hosts a page connects to early (`preconnect`, `dns-prefetch`; `source: "resource-hint"`), addresses
  in link-named `data-*` attributes of any tag, and the templates an AngularJS application loads (`source: "template"`).
- An absolute address chosen by environment (`{sandbox: "https://…", production: "https://…"}[env] + "/x"`) is no longer
  dropped when the call that uses it is reported without it.
- An HTML page with thousands of markup comments (Svelte) no longer takes seconds: a 227 KB page went from 14 s to 0.2 s.

## 0.2.0 — release candidate (not yet tagged)

Upgrading from 0.1.0:
- **jsonl consumers:** every report record now carries `"schema": "jsintel-report/1"` and `"type": "report"`. The
  output ends with a `"type": "summary"` record, and with `--ai-scan` there are also `"type": "ai_observation"`
  records. Skip any record whose `type` is not `report`. All 0.1 fields are unchanged.
- **New formats:** `-f json` and `-f sarif` (schema in `docs/schema/`).
- **Exit codes:** an AI review that is incomplete or skipped exits 4 (partial). Without `--ai-scan`, nothing changes.
- **Version database:** this is now an optional release asset (`jsintel-versions-v2.vdb.xz`, with sha256), loaded
  with `--lib-db` or `JSINTEL_LIB_DB`. The binary works without it.
- **Notices:** `THIRD_PARTY.md` lists bundled data and Rust crate licences, and is included in every release
  archive.
- CI uses `actions/checkout` v7.0.1, pinned by commit.


- AI-assisted review (v0.2 S7, experimental, off by default): `--ai-scan PROVIDER:MODEL[:KEY]` with presets for
  NVIDIA, OpenRouter, Groq, Gemini, Mistral, Cerebras, SambaNova, Hugging Face, DeepSeek, Together, Fireworks,
  OpenAI, Ollama and llama.cpp, plus `custom` with `JSINTEL_AI_BASE_URL`. The key comes from the provider's variable,
  `JSINTEL_AI_API_KEY`, `:env:NAME`, or the spec itself (accepted with a warning). Only local inputs are reviewed;
  `--ai-scan` is refused with URLs. First-party code only (vendor files and identified library code are skipped).
  Detected secrets and key-like literals are redacted. A consent prompt (or `--ai-yes`) comes first, and
  `--ai-dry-run` shows the exact requests. Only observations whose quote is found at the reported location are kept.
  Output: jsonl `type: "ai_observation"` records plus `ai_review` in the summary; `-f json` `ai_review` with `items`;
  a second SARIF run `jsintel-ai` (level `note`); a text appendix. A failed or cancelled review is reported as
  `incomplete`, and the run exits 4, without changing any finding. Replies are cached under `~/.cache/jsintel/ai`
  (`JSINTEL_AI_CACHE=off`). New crate `jsintel-review`. The only new third-party crates come from tokio's `signal` feature
  (`signal-hook-registry`, `errno`). Schema `jsintel-report/1` gains the `ai_observation` record and the `ai_review` section (additive). See
  `docs/ai-review.md`.
- Output formats (v0.2 S6): schema `jsintel-report/1` (JSON Schema 2020-12 in `docs/schema/`). `-f json` (one
  document: inputs, findings with their file, summary) and `-f sarif` (SARIF 2.1.0: sensitive secrets, confirmed
  advisories, DOM XSS hints). **Migration (jsonl):** every report record gains `"schema": "jsintel-report/1"` and
  `"type": "report"` (all 0.1 fields unchanged), and the output ends with one `"type": "summary"` record (status
  counts, files skipped by extension, partly analysed map sources, finding counts, run-level notes); consumers that
  read every line as a report should skip records whose `type` is not `report`. Earlier runs are still read back
  (`--diff`, `.jsonl` inputs). `--diff` with `-f json` prints one `"type": "diff"` document. Text totals name partial,
  skipped and failed inputs. `docs/secret-rules.md` is generated from the rule table (a test keeps it in sync);
  `docs/DESIGN.md` rewritten for the shipped architecture; README evaluation section points to the v0.2.0 release
  evaluation.

- Version fusion evaluation (v0.2 S5): an offline replayer reproduces the engine's conservative and majority
  decisions on all 6 842 development-benchmark library instances; under a decision rule registered before the
  calibration results, neither majority, reliability-weighted (weights fitted on development data) nor an
  identity-gated variant beat `conservative`, which stays the default; no weights file ships. The development
  evidence dump also records whether npm published each observed version.

- Endpoints and secrets (v0.2 S3): a file's findings no longer depend on which other files are
  in the run (client routes were matched against string hits run-wide; now per file, as in
  crawl mode). Strings inside callbacks passed to a recognised request call are swept (they were
  all suppressed). A `{path: "/x"}` object is a route only inside a router table (router keys,
  a `routes`-named variable or property, a router call, a list of path objects); otherwise a
  low-confidence endpoint. API paths under filesystem-like roots (`/sys/…`, `/bin/api/…`,
  `/dev/…`, `/library/…`) are kept; only filesystem shapes below them (`/dev/null`,
  `/proc/self`, `/bin/sh`, `/Library/Caches`) are dropped. HTML attribute URLs written in
  JavaScript pass the same shape and static-asset filters as other strings. Passwords: a symbol
  is ASCII punctuation other than `_ - : .`; slugs in any case, generated CSS class names and
  values in translation tables (prose siblings, locale-keyed objects) are not passwords; common
  reject filters (placeholders, templates) apply; medium only with a login context (a
  user/login/e-mail key beside it, a sign-in call), else low; 5–7 character values only with
  that context. Digests, IVs and salts under names that say so (hex of digest lengths incl.
  56/96, base64 of 16–64 bytes) are not reported. New public-by-design rules: hCaptcha site
  keys, Azure Application Insights instrumentation keys / connection strings, MSAL client IDs
  next to a Microsoft authority; reCAPTCHA site-key names unified (`recaptchaKey`,
  `RECAPTCHA_SITE_KEY`). One finding per value from its strongest occurrence (a documentation
  example no longer masks a later live assignment); other occurrences in `also_at` (at most
  20). `--min-confidence` filters secrets too.
- Libraries (v0.2 S4): learned version names are matched in their exact case (`VERSION` is
  lodash's, `version` core-js's). A finding with a weak identity (`identity_confidence: low`)
  takes no version from nearby literals, phrases or learned names (spec: reject weak identity
  before voting); its banner, own code constant, self-named assignment or database fit still
  count. A licence banner without any code evidence is `banner-only` (low). Unpublished
  versions are set aside whenever the release list is known, also without a database fit;
  pre-releases are never set aside (the lists hold stable releases). A stated version older
  than every indexed release, or never published, against a clear single-release database fit
  of 20+ features is a `conflict`. Nesting uses the held library's code span. Confirmed
  advisories need an exact version and an identity of at least medium confidence; otherwise
  they are `possible_advisories`, which `--osv`/`--osv-db` now fill for weak identities and
  for each candidate of an undecided version. Text output prints a weak identity's possible
  advisories. Development: `JSINTEL_LIB_EVIDENCE_DUMP=<file>` appends every library decision's
  full evidence (incl. unused observations and the database fit) as JSON lines.

- Input, HTML and output safety (v0.2 S2): HTML documents are analysed by their inline scripts
  checked one by one (a block that does not parse is left out and reported as
  `inline-block-skipped` instead of cutting off later blocks; a trailing `//` comment no longer
  swallows the next block; `<script>` inside markup comments is ignored), while the secret rules
  read the whole markup again (keys in attributes such as `<script src="…?key=…">` were missed
  since 0.1); a value matched only by its name in markup (`data-…-token`, verification meta tags)
  is reported as `unknown`/low, not `sensitive` (server-rendered per-page values). Crawled pages are analysed as one HTML document like saved copies (their inline
  scripts were blanked when the page URL ended in `.html`). HTML-like comments (`<!--`, `-->` at
  a line start) are read as comments, in pages and in classic scripts. One redaction pass masks
  every detected secret value in every report field and format unless `--show-secrets` (keys in
  script URLs were printed in full). `--save` puts the query before the extension
  (`a__v_1.2.js`); directory runs read `--save` directories completely (`index.jsonl`, older
  names) and count skipped files on stderr. UTF-32 input with a BOM is decoded. Original sources
  from source maps no longer turn a clean run into exit code 4. Tests: per-block HTML,
  redaction across formats, saved directories, input-order independence, seeded mutation stress.

- Library relations and coverage (2026-12-10, phase 5): `Library.includes` holds the packages
  a detected package includes (dependencies its releases declare, in the declaring release
  range; code its own builds carry), found inside or next to its code; lockstep components are
  reported as their umbrella; foreign banners (a header naming a package whose code the file
  lacks) are noted on the library they head; `identity_basis` and a measured
  `identity_confidence`. Versions: a version constant or phrase that npm never published for
  the package is set aside when the database fits the code; a stated release the database did
  not index is judged by its neighbours; no contradiction when the file states two versions.
  Banners: scoped names (`@popperjs/core`), `@license React` above a build file name. Coverage
  rule v2 (`tools/libfp/coverage.py`): jsDelivr top 2 000, npm high-impact packages with a
  browser build or a bundler entry, their common dependencies; 3 275 indexed packages; the
  version database records every release from the same build kinds (`repair --all`). Relations
  are built by `tools/libfp/relations.py` and read lazily (`data/librel.json`).

- Version database (2026-12-09, phase 4): function-level fingerprints (order of property
  operations per function) and string features of every selected npm release, in a compact
  per-package container (`tools/libfp/versions_db.py`; `--lib-db` reads it or the older JSON
  database; default `JSINTEL_LIB_DB`). Only the index is read at start-up; a package's shard when
  it is identified. Releases that fit equally are all candidates (`ambiguous`), widened to
  published releases the database has no features for; a stated version whose release clearly
  fits the code worse becomes a `conflict`. Identity: function anchors and 359 commonly bundled
  npm dependencies; libraries inside a detected bundler's code are part of it; forks and aliases
  are told apart by which releases fit. Deobfuscation: `eval`/`Function` of computable strings,
  escaped literals.

- Libraries at scale (2026-12-05, phase 3): string fingerprints for the most-used npm packages
  (`tools/libfp/popular.py`: jsDelivr's top 1 000 over a year; four releases per package,
  each as its CDN file and its bundled form; literals taken from the syntax tree; uniqueness
  tested as substrings across every package's files; aliases grouped; bundling recorded, and a
  library found inside a detected container's code is reported as part of it). The embedded
  table grows from 49 to 647 entries; whole-literal anchors are looked up in a hash set, so
  start-up stays near the previous cost. Versions: getters named by Babel
  (`get: function get()`), `Version:` lines inside a naming banner, header-comment versions
  for libraries whose builds state them that way (learned), `build:x.y.z` banner labels,
  jQuery custom-build strings, distances in pretty-printed code, learned version names through
  minified variables (`t.VERSION=e`) and compared case-insensitively.
- Obfuscation: javascript-obfuscator string arrays (base64/RC4, checksum or fixed-count
  rotation, aliases, wrapper functions; verified by the obfuscator's own checksum) and Dean
  Edwards' packer are decoded before analysis; locations map back to the original;
  `deobfuscated` diagnostic.
- Source maps in local scans: referenced, sibling, inline and named `.map` files; packages from
  `node_modules` paths (exact versions from pnpm/Bun/Yarn store paths or an embedded
  `package.json`); original application sources analysed as `<map>!<path>`; `--no-sourcemaps`.
  The crawler reports a map's packages too.
- Secrets: values built as `"Bearer " + token` (and Basic/Token schemes) are evaluated; confidence
  is raised one level for a value sent in a credential request header and lowered one level for
  test/example names and for test, fixture, mock, example and demo files, with the reason in
  the note.

- Input handling (issue 4): `--max-file-size` (units, default 20MiB, at most 128MiB),
  `--max-nesting-depth` (at most 100000, from a stack-safety probe), `--encoding`
  (UTF-8/UTF-16, BOM-less UTF-16 detection), `--language` (HTML documents by their inline
  scripts, one TypeScript retry for `.js` files with TypeScript syntax), recovery from stray
  NUL characters, `input` status and diagnostics in every report, exit codes 1/2/4 (missing
  input no longer exits 0). Decompressed crawl responses are size-checked; fetched bodies use
  the same decoding.
- Library versions (issue 2, JSINTEL-LIB-001): evidence fusion. Detectors emit observations,
  the same source fact counts once, and the default `conservative` policy never lets weaker
  evidence or the release database override a version the file states; conflicts and
  database ties are reported as candidate sets, not exact versions. Experimental `majority`
  and `weighted` policies (uncalibrated; weights only from an explicit file). New library
  fields `version_status`, `version_candidates`, `version_evidence`, `version_abstained`,
  `possible_advisories`; advisories and OSV lookups only for exact versions.
- Text output: logo banner (stderr, terminals only), colours by confidence, HTTP method and
  finding type, and a totals line after local files. New flags `--color auto|always|never`
  and `--no-banner`; `NO_COLOR` is respected. Piped text and JSON output are unchanged.
- Fixes from an independent evaluation (2026-12-04):
  - URL values are evaluated, not only concatenated: constant conditions (`?:`, `||`, `??`,
    `&&`, `===`, `!0`) pick their branch; undecided ones report every branch at medium
    confidence; `[…].join(sep)`, `new URL(path, base)` (and `.href`, `.toString()`, URL-bound
    variables) and functions that return a URL (`serviceRoot() + "/x"`, `api(path)`) are
    resolved. String literals a reported call was built from are no longer reported again as
    low-confidence strings.
  - Methods: parameter defaults (`method = "PUT"`, also for `xhr.open`) are used; a method
    expression that cannot be resolved is reported as no method at medium, never as `GET`.
  - Recognisers: Fastify/Hapi `route({method, url})`, NestJS `@Controller`/`@Get`…, AngularJS
    `$http(config)` and dependency injection (`["$http", fn]`, `$inject`), Apollo/graphql-request
    clients, React Router `<Route path>` in JSX (nested), persisted GraphQL queries with their
    operation name and variables. A generic `request(path)` wrapper's own template is low
    confidence. Body and query parameters through objects bound to names, `FormData` /
    `URLSearchParams` filled with `append`/`set`.
  - Secrets: an AST value layer (escapes decoded, concatenations/joins/reversals folded,
    `atob`/`Buffer.from`/`String.fromCharCode`/`decodeURIComponent` decoded) with context
    names (enclosing object, `process.env.X || …`, arrays, class fields, default parameters,
    `NAME=value` comment notes) and paired rules (AWS key id + secret, Twilio SID + token).
    New rules: Stripe `whsec_`, Supabase `sb_secret_`/`sb_publishable_`, Datadog, Discord and
    Telegram bot tokens, OpenAI keys by name, Algolia search-only keys by name, passwords in
    password-named slots, raw `Authorization` values. New class `example` for provider
    documentation values and credentials in documentation comments or on reserved example
    hosts. Rule patterns compile on first use (faster start for small files).
  - Libraries: two copies of one library in one bundle (each with its own banner) are two
    instances, not a conflict; a licence banner without a version identifies its library.
  - `--diff` reports parameter removals and renames (`-query=…`, `+body=…`).
  - Robustness: the pre-parse scan also bounds unbracketed chains (`a + a + …`, `?:`, `=>`,
    `new`, member and call chains, `if` chains) and skips them past a measured safe bound
    (new `input.expression_depth`) instead of overflowing the stack; it recognises regular
    expression literals (no more false nesting skips); member paths are capped, removing a
    cubic slowdown on long property chains.
  - Directories are walked for every input type the analyser parses (`.ts`, `.tsx`, `.mts`,
    `.cts`, `.vue`, `.svelte`, `.html`, `.htm` besides `.js`/`.mjs`/`.cjs`/`.jsx`; `.d.ts`
    skipped); `--ext LIST` replaces the list.
- Engine development (2026-12-05):
  - Bundles: axios instances recognised by their member profile when minified; `X.ajax(…)` on
    any receiver; navigation calls (router/history `push`/`replace`/`navigate`,
    AngularJS `$location.path`) and `location.hash = …` and route tables reported as client
    routes, not endpoints (`location.assign`/`href`/`window.open` are not navigation sinks). Strings in positions
    that are not requests (messages, filesystem paths, file names) are not endpoints.
  - Parameters: nested JSON bodies as dotted leaf paths (`profile.city`); payloads behind a
    condition (`data ? JSON.stringify(data) : undefined`) and through wrappers; `xhr.send(…)`
    and `setRequestHeader`; `navigator.sendBeacon` data (also as a `Blob`); got/ky options
    (`json`, `form`, `searchParams`); superagent chains (`.set`, `.query`, `.send`).
  - Libraries: banners of any package by format (`/*! name v1.2.3`), with
    `name_source: "banner-unverified"` when the name is not a known package (no advisory
    lookups for those); banner spellings of known packages map to them (`Lo-Dash`,
    `UAParser.js`); versions in bracketed keys (`vjs['VERSION']`) and versions set on an
    object named after the library (`Sortable.version = …`, also under a version-less banner).
  - Secrets: configuration files given as input (`.env`, `.env.*`, YAML, JSON, TOML,
    `.properties`, `.ini`) are read as configuration and their named values checked, including
    commented-out assignments; comment notes after a label (`// temporary: password=…`) are
    read; values are named where they flow (`setRequestHeader`, `headers.set`,
    `localStorage.setItem`, `Cookies.set`, `document.cookie`, a local function's or
    constructor's parameter); a bounded evaluator decodes common runtime obfuscation (XOR and
    shifts in `map`/`reduce`/`Array.from` callbacks, `charCodeAt`, `slice`/`substring`,
    `replace`, hex pairs via `match` + `parseInt`, `TextDecoder`, `fromCharCode.apply`);
    collection names name their elements (`tokens[]`); carrier suffixes (`apiKeyValue`).
    Randomness is judged against what a random string of the same length and alphabet shows
    (a fixed 3.5-bit threshold rejected about one in five random 32-character hex keys), on
    the token's random part. New `high_entropy_string` (unknown, low confidence) for random
    values under a generic `key` name, filtered by a letter-bigram model of English words
    (built from SCOWL; see `crates/jsintel-analyze/data/gen_bigram.py`). New public
    `vapid_public_key` (Web Push application server key). Name-derived findings with a
    secret/password/private-type name are medium confidence.

## 0.1.0 — 2026-11-30

First public, source-available release (PolyForm Noncommercial 1.0.0).

- Static analysis: HTTP call sites (fetch, axios, jQuery, XHR, WebSocket, EventSource,
  sendBeacon), wrapper functions and clients, webpack cross-module and cross-chunk linking,
  classes and Angular `HttpClient`, URL building through constants and templates, router
  configurations, GraphQL operations, DOM-XSS hints.
- Secrets: provider formats and credential-named keys, public-by-design classification
  (e.g. Supabase anon keys, Sentry DSNs, reCAPTCHA site keys), redacted by default.
- Libraries: identification from fingerprints of npm releases, versions from banners and
  constants, advisories from a built-in table, OSV online (`--osv`) or offline (`--osv-db`),
  optional offline release database (`--lib-db`).
- Crawler: chunk, import, manifest and source-map following; scope (sites, exact hosts, scope
  files), request cap, rate limit, timeouts; `--save`.
- Diff/monitor mode (`--diff`, exit code 3 on changes).

Known issues are listed in the README.
