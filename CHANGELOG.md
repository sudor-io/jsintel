# Changelog

## Unreleased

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
