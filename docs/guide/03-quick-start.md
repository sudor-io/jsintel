# Quick Start

## Scan a file or directory

```bash
jsintel app.js
jsintel ./dist
```

## Crawl a website

```bash
jsintel https://app.example.com/
```

## Example output

```text
== app.js  (1722 bytes, 0 parse errors)
  [high] GET     https://api.example.com/v2/users/{id}?expand=roles   (fetch @9:20) query=expand headers=Authorization
  [high] POST    https://api.example.com/v2/orders   (axios @17:9) body=sku,qty,coupon
  [high] DELETE  /admin/users/{userId}   (xhr @30:0)
  [secret] google_api_key AIza…l123 [public, High] @44:23
  [route] /admin/debug
  [sourcemap] app.js.map
  [hosts] api.example.com

== 1 file: 3 endpoints, 1 secret, 1 route
```

## Reading the output

| Element | Meaning |
|---|---|
| `[high]`, `[medium]`, `[low]` | Confidence of the endpoint |
| `GET`, `POST`, `?` | HTTP method (`?` when unknown) |
| `{id}` | A value built at runtime |
| `(fetch @9:20)` | How the call was made, and its line and column |
| `query=`, `body=`, `headers=` | Parameters sent with the request |

## Save results as JSON

```bash
jsintel -f json ./dist > report.json
```

## Show only reliable results

```bash
jsintel -c medium ./dist
```

## Next steps

- [Analyze local files](04-analyze-local-files.md)
- [Crawl a website](05-crawl-a-website.md)
- [Output formats](06-output-formats.md)
