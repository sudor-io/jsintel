# JSIntel — design (as shipped in v0.2)

This describes the code as it is. The original v0.1 design draft is in the git history.

## Purpose and boundaries

JSIntel reads client-side JavaScript (bundles, chunks, source maps, HTML pages, Vue/Svelte components) and reports
what it reveals: endpoints with methods and parameters, client routes, GraphQL operations, scripts it can load,
secrets, libraries with versions and advisories, and DOM XSS hints for review. It is static: no code from an input is
executed. Crawling is optional and bounded (scope rules, request budget). Nothing leaves the machine unless the
caller asks for it (`--osv`, crawling URLs).

## Crates

| Crate | Responsibility |
|---|---|
| `jsintel-core` | Data model (`Report`, `Endpoint`, `Secret`, `Library`, `InputInfo`, …); serde only |
| `jsintel-analyze` | All analysis. Pure: bytes or text in, `Report` out; no network, no filesystem |
| `jsintel-fetch` | Crawler (scope, budget, chunk/source-map follow loop, `--save`), OSV lookups (API, offline export) |
| `jsintel-review` | Opt-in AI review: planner (first-party chunks), redaction, OpenAI-compatible client, quote validation, cache. Off unless `--ai-scan` |
| `jsintel-cli` | Inputs (files, directories, `--save` directories, stdin, URLs, earlier JSONL), linking across files, output formats, `--diff`, exit codes |

## Pipeline of one input (`jsintel-analyze`)

1. **Read and decode** (`input.rs`): size limit before decoding; UTF-8/16/32 by BOM or detection, lossy decoding
   reported; NUL recovery; language plan (JavaScript, JSX, TypeScript, TSX; HTML and single-file components keep
   only their script text at the original offsets).
2. **HTML**: each inline script is parse-checked on its own; a block the parser gives up on is left out and reported
   (`inline-block-skipped`); HTML-like comments are read as comments. Secret rules read the whole document.
3. **Parse** with `oxc` (error-tolerant), scopes and bindings; nesting and expression-depth bounds skip inputs that
   would exhaust the stack; deobfuscation (string arrays, packer, `eval` of computable strings) before analysis,
   locations mapped back.
4. **Passes**: value resolution through constants, objects, templates, concatenation and modules (`bindings.rs`,
   `tpl.rs`); request calls, wrappers, clients and the string sweep (`calls.rs`, `filter.rs`); routes, chunk maps
   and manifests (`structure.rs`); GraphQL; DOM flows; libraries (`libs.rs`); secrets (`secrets.rs`: provider
   formats, then credential-name rules, on the raw text and on syntax-tree candidates).
5. **Merge and redact**: one finding per endpoint key and per secret value (strongest occurrence, `also_at`); client
   routes are matched against string hits within the same file only; one redaction pass masks every detected secret
   value in every field unless `--show-secrets`.

Across files (CLI and crawler), webpack modules defined in one chunk and used in another are linked by re-analysing
the user with the provider's exports. The result for a file never depends on the order of the inputs.

## Libraries

Identity: string anchors and function fingerprints for ~6 500 npm packages (`data/libfp.json`, built by
`tools/libfp/`), banners, source-map paths; relations (`data/librel.json`) put bundled dependencies under the package
that includes them. Each identity has a measured confidence tier (`identity_confidence`).

Versions: detectors (banner, code constants, revision constant, version phrases, learned version names, nearest
literal, the optional version database `--lib-db`) report observations; observations of one source fact count once.
The default `conservative` policy takes the strongest tier with evidence and reports disagreement as `conflict`
and database ties as `ambiguous`; weak identities take no version from nearby code unless npm published it.
`majority` and `weighted` exist for experiments; a pre-registered comparison kept `conservative` as default.
Confirmed advisories need an exact version and an identity of medium or high confidence; everything weaker is a
possible advisory.

## Outputs

`text` (people), `jsonl` (one `report` record per input, then a `summary` record), `json` (one document), `sarif`
(2.1.0; problems only). All machine formats follow `jsintel-report/1` (`docs/schema/jsintel-report-1.schema.json`);
additive changes keep the version, breaking ones move to `/2`. Secret rules are listed in `docs/secret-rules.md`
(generated from the rule table). Exit codes: 0 clean, 1 nothing analysed, 2 invalid invocation, 3 changes
(`--diff`), 4 some inputs partial or skipped.

## AI review (opt-in)

`--ai-scan` runs after the deterministic results are written and never changes them. The inputs are local files
only (D-011). The planner first drops vendor files and identified library extents, then splits the rest into
chunks of original bytes at statement ends. Before sending, every detected secret value (and the literal pieces of
joined values), JWT-shaped strings, URL credentials and key-like literals become `«R:secret:N»`. A consent gate
comes next. Requests use one wire protocol (OpenAI-compatible `/chat/completions`, temperature 0), sent
sequentially with pacing, retries and Ctrl-C cancellation. A validator then checks each reply: the JSON must parse
(one repair retry), fields must be in their enums, and the quote must occur in the text that was sent. The location
comes from that match, and observations without a match are dropped. Prompt `review-v1` treats all code as
untrusted data inside nonce markers. The model has no tools. The design freeze and evaluation plan are kept with the
release records (S7-DESIGN). User documentation: `docs/ai-review.md`.

## Quality controls

Unit and integration tests on synthetic inputs (`cargo test`), including order independence, redaction across all
formats, schema validation, a seeded mutation stress test, and secret-rule documentation sync. Accuracy is measured
outside this repository on an independent benchmark with development, calibration and sealed evaluation splits; no
benchmark data is copied into tests.
