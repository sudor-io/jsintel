# CI Integration

## GitHub code scanning

```yaml
name: jsintel
on: [push]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - name: Build the app
        run: npm ci && npm run build
      - name: Install JSIntel
        run: cargo install --git https://github.com/sudor-io/jsintel jsintel-cli --locked
      - name: Scan
        run: jsintel -f sarif --no-banner ./dist > jsintel.sarif || [ $? -eq 4 ]
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: jsintel.sarif
```

## Fail on new endpoints

```bash
jsintel --diff baseline.jsonl ./dist
if [ $? -eq 3 ]; then echo "New attack surface detected"; exit 1; fi
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Failure (for example, the input could not be read) |
| `2` | Invalid command-line usage |
| `3` | Changes found (`--diff` only) |
| `4` | Partial: some input was skipped, failed or only partly analyzed |
