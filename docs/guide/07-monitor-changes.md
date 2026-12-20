# Monitor Changes

Save a run, then compare later runs against it to see which endpoints, secrets and libraries were added, removed or changed.

## Usage

```bash
jsintel -f jsonl https://app.example.com/ > baseline.jsonl
jsintel --diff baseline.jsonl https://app.example.com/
```

## Example output

```text
== attack-surface changes: 1 added, 1 removed, 2 changed
  ~ [endpoint] POST https://api.example.com/v3/checkout   (+body=giftCard)
  + [endpoint] POST https://api.example.com/v3/orders/{e}/refund   (high)
  - [endpoint] GET https://api.example.com/v3/cart
  ~ [library] jquery 3.4.1 -> 3.5.0   (0 known advisories)
```

| Symbol | Meaning |
|---|---|
| `+` | Added |
| `-` | Removed |
| `~` | Changed |

## Compare two saved runs offline

```bash
jsintel --diff old.jsonl new.jsonl
```

## Notes

- File names and line numbers are ignored, since bundle names change on every deploy.
- Use `-f jsonl` for one change per line, or `-f json` for a single document.
- Exit code `3` means something changed, which makes it easy to alert from a scheduled job:

```bash
jsintel --diff baseline.jsonl https://app.example.com/ > changes.txt
[ $? -eq 3 ] && echo "Attack surface changed"
```
