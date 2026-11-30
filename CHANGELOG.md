# Changelog

## Unreleased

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
