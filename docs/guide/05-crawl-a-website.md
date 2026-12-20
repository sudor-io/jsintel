# Crawl a Website

Give JSIntel a URL and it downloads the page, its scripts, every chunk those scripts can load, and their source maps, then analyzes all of them.

> Crawl only applications you own or are authorized to test.

## Usage

```bash
jsintel https://app.example.com/
```

## What is collected

- `<script src>` files, module preloads and inline scripts
- Webpack chunks, including chunks for pages the UI never links to
- Dynamic `import()` targets and Vite preload lists
- Next.js build manifests
- Source maps and the original sources they contain

## Authenticated crawling

```bash
jsintel -H "Cookie: session=abc123" https://app.example.com/dashboard
jsintel -H "Authorization: Bearer <token>" https://app.example.com/
```

## Scope

By default JSIntel only contacts the seed URL's site (`app.example.com` allows `*.example.com`). Out-of-scope URLs are counted but never fetched, and redirects cannot leave the scope.

```bash
jsintel --scope cdn.example-static.net https://app.example.com/   # allow an extra host
jsintel --exact-hosts https://app.example.com/                     # only the exact seed host
jsintel --scope-file scope.json https://app.example.com/           # use a program scope file
```

### Scope file

```json
{
  "roots": ["example.com"],
  "include_exact": ["app.example.com"],
  "include_suffixes": ["example.com"],
  "include_globs": ["api-*.example.com"],
  "exclude_exact": ["blog.example.com"],
  "exclude_suffixes": ["corp.example.com"],
  "exclude_globs": [],
  "require_include": true
}
```

All fields are optional. Exclusions always win.

## Rate limiting

```bash
jsintel --max-requests 300 --concurrency 4 --delay-ms 200 https://app.example.com/
```

| Option | Default | Description |
|---|---|---|
| `--max-requests` | `1000` | Maximum total requests |
| `--concurrency` | `8` | Parallel requests |
| `--delay-ms` | `0` | Minimum gap between requests |
| `--timeout` | `20` | Request timeout in seconds |

## Save what was downloaded

```bash
jsintel --save ./crawl https://app.example.com/
jsintel ./crawl          # analyze the saved copy again, offline
```

Files are stored as `DIR/<host>/<path>`, with `DIR/index.jsonl` mapping each file to its URL.

## Other options

| Option | Description |
|---|---|
| `--any-host` | Follow scripts on any host |
| `--no-guess-maps` | Do not request `<script>.map` when no map is referenced |
| `--include-vendor` | Also analyze `node_modules` sources from source maps |
