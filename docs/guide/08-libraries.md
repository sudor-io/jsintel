# Libraries and Advisories

JSIntel identifies third-party libraries inside bundles and reports their versions and known vulnerabilities.

## How libraries are identified

- Code fingerprints for thousands of popular npm packages
- Banner comments (`/*! jQuery v3.4.1 */`)
- Version constants in the code
- Package paths in source maps (`node_modules/<name>/…`)

Bundled dependencies are reported under the package that includes them.

## Example

```text
[library] jquery 3.4.1 (banner comment)
    CVE-2020-11022 / CVE-2020-11023 (XSS in htmlPrefilter)
```

## Advisory lookup

| Option | Source | Network |
|---|---|---|
| *(default)* | Built-in advisory table | None |
| `--osv` | [OSV](https://osv.dev) online | Sends package names and versions to api.osv.dev |
| `--osv-db PATH` | OSV export on disk | None |

```bash
jsintel --osv ./dist
jsintel --osv-db ./osv-npm ./dist
```

## Better version detection

Use the optional version database (see [Installation](02-installation.md#optional-version-database)):

```bash
jsintel --lib-db ./jsintel-versions-v2.vdb ./dist
```

From database v3, a file that is byte for byte a published release build (as jsDelivr or npm serve it,
or with only its source-map comment removed) is reported with that exact version (`build_hash` in
`version_evidence`). Without the database, JSIntel still reads a version from a banner, the library's own
version constant, a version pattern learned from the library's published builds (`learned_pattern`), or a
file name such as `jquery-3.5.1.min.js`.

A library is identified by strings and functions that no other indexed package has. Weak matches need two kinds of
evidence: a few strings seen only in single releases count only beside some of the package's functions, and a few such
functions only beside one of its strings, unless the package has hardly any strings. When the version a banner states
does not fit the code, the version stated in the code wins if the code fits it; otherwise the result is `conflict`.

An application's release identifier (`SENTRY_RELEASE`, `release`, `buildId`, `appVersion`) is never taken as
a library version, and neither is a version with a commit hash or an unusual pre-release tag that only nearby
code ties to the library.

## Reading the results (JSON)

| Field | Meaning |
|---|---|
| `version` | Detected version, or `unknown` |
| `version_status` | `conflict` when evidence disagrees, `ambiguous` when several releases match |
| `version_candidates` | Possible versions when no single version is certain |
| `identity_confidence` | `high`, `medium` or `low` |
| `advisories` | Known advisories for a confirmed version |
| `possible_advisories` | Advisories that apply if a weaker match or candidate is correct |
| `includes` | Bundled dependencies |

A few matching strings alone are `low`. They become `medium` when a second kind of evidence agrees: the code states a
version npm published for that package, or its code fits a recorded release (needs the version database). The text output
names `low` matches without a version on one line, `[libraries, low confidence: verify]`; the JSON formats list each in full.

Treat `low` identity matches and `possible_advisories` as leads to verify.
