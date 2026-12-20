# Output Formats

Select a format with `-f` / `--format`.

| Format | Best for |
|---|---|
| `text` (default) | Reading in a terminal |
| `jsonl` | Scripting, saving runs, [change monitoring](07-monitor-changes.md) |
| `json` | A single structured report |
| `sarif` | GitHub code scanning and other SARIF tools |

```bash
jsintel ./dist                          # text
jsintel -f jsonl ./dist > run.jsonl
jsintel -f json ./dist > report.json
jsintel -f sarif ./dist > jsintel.sarif
```

## JSONL

One `"type": "report"` record per input file, followed by one `"type": "summary"` record.

```bash
jsintel -f jsonl ./dist | jq -c 'select(.type=="report") | .endpoints[] | {method, url}'
```

## JSON

One document with `tool`, `inputs`, `findings` and `summary`. Every finding names its `file`.

```bash
jsintel -f json ./dist | jq '.findings.endpoints[] | .url'
```

## SARIF

SARIF 2.1.0 output contains problems only: sensitive secrets, confirmed library advisories and DOM XSS hints. Endpoints, routes and libraries are inventory and appear in JSON/JSONL only.

## Schema

JSON and JSONL follow the `jsintel-report/1` schema: [`docs/schema/jsintel-report-1.schema.json`](../schema/jsintel-report-1.schema.json).

## Filtering

```bash
jsintel -c high ./dist         # only high-confidence endpoints and secrets
```

## Terminal options

| Option | Description |
|---|---|
| `--color auto\|always\|never` | Colored text output (`NO_COLOR` is respected) |
| `--no-banner` | Hide the logo banner |

Colors and the banner are only used when writing to a terminal.
