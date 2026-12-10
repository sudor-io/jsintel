# Changelog

## Unreleased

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
    any receiver; navigation sinks (`location.assign/replace/href`, `window.open`, router
    `push`) and route tables reported as client routes, not endpoints. Strings in positions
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
