# Command Reference

```bash
jsintel [OPTIONS] <INPUTS>...
```

`INPUTS` are files, directories, `-` for standard input, `http(s)://` URLs to crawl, or `.jsonl` files from an earlier run.

## General

| Option | Default | Description |
|---|---|---|
| `-f, --format` | `text` | `text`, `jsonl`, `json`, `sarif` |
| `-c, --min-confidence` | `low` | Drop endpoints and secrets below `low`, `medium` or `high` |
| `--show-secrets` | off | Print secret values in full |
| `--diff OLD.jsonl` | | Print only changes since an earlier run |
| `--color` | `auto` | `auto`, `always`, `never` |
| `--no-banner` | off | Hide the logo banner |
| `-h, --help` | | Show help |
| `-V, --version` | | Show version |

## Input

| Option | Default | Description |
|---|---|---|
| `--ext LIST` | see [Analyze Local Files](04-analyze-local-files.md) | Extensions read from directories |
| `--max-file-size SIZE` | `20MiB` | Skip larger inputs (max `128MiB`) |
| `--max-nesting-depth N` | `10000` | Skip deeper nesting (max `100000`) |
| `--encoding` | `auto` | `auto`, `utf-8`, `utf-16le`, `utf-16be` |
| `--language` | `auto` | `auto`, `javascript`, `typescript`, `jsx`, `tsx` |
| `--no-sourcemaps` | off | Do not read local source maps |
| `--include-vendor` | off | Analyze `node_modules` sources from source maps |

## Crawling

| Option | Default | Description |
|---|---|---|
| `-H, --header "Name: value"` | | Extra request header (repeatable) |
| `--max-requests` | `1000` | Maximum total requests |
| `--concurrency` | `8` | Parallel requests |
| `--delay-ms` | `0` | Minimum gap between requests |
| `--timeout` | `20` | Request timeout in seconds |
| `--scope HOST` | | Extra host in scope (repeatable) |
| `--exact-hosts` | off | Only the exact seed and `--scope` hosts |
| `--scope-file FILE` | | Program scope as JSON |
| `--any-host` | off | Follow scripts on any host |
| `--save DIR` | | Keep every downloaded file |
| `--no-guess-maps` | off | Do not request `<script>.map` |

## Libraries

| Option | Default | Description |
|---|---|---|
| `--osv` | off | Look up advisories online at osv.dev |
| `--osv-db PATH` | | Look up advisories in a local OSV export |
| `--lib-db PATH` | `$JSINTEL_LIB_DB` | Offline version database |
| `--lib-version-policy` | `conservative` | `conservative`; `majority` and `weighted` are experimental |
| `--lib-weights FILE` | | Weights file for `weighted` |

## AI review

| Option | Default | Description |
|---|---|---|
| `--ai-scan PROVIDER:MODEL[:KEY]` | off | Enable AI-assisted review of local files |
| `--ai-dry-run` | off | Print requests; send nothing |
| `--ai-yes` | off | Consent without a prompt |
| `--ai-max-tokens N` | `200000` | Input-token budget |

## Environment variables

| Variable | Description |
|---|---|
| `JSINTEL_LIB_DB` | Default path for `--lib-db` |
| `NO_COLOR` | Disable colors |
| `JSINTEL_AI_API_KEY` | API key for any AI provider |
| `JSINTEL_AI_BASE_URL` | Custom AI endpoint |
| `JSINTEL_AI_CACHE` | `off`, or a cache directory |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, or no changes with `--diff` |
| `1` | Failure |
| `2` | Invalid usage |
| `3` | Changes found with `--diff` |
| `4` | Partial: some input was skipped, failed or partly analyzed |
