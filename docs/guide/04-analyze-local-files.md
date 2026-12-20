# Analyze Local Files

## Usage

```bash
jsintel <file|directory|-> [more inputs...]
```

## Examples

```bash
jsintel main.js                      # one file
jsintel ./dist                       # a directory, recursively
jsintel main.js vendor.js ./chunks   # several inputs
cat bundle.js | jsintel -            # standard input
```

## Files read from a directory

By default: `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`, `.mts`, `.cts`, `.vue`, `.svelte`, `.html`, `.htm`. Type declaration files (`.d.ts`) are skipped. Files named explicitly are always analyzed.

```bash
jsintel --ext js,html ./build
```

## Source maps

When a source map is available (referenced, inline, or `<file>.map` next to the file), JSIntel reads it to:

- analyze the original application sources, reported as `<map>!<path>`;
- identify bundled npm packages and their exact versions.

```bash
jsintel --include-vendor ./dist   # also analyze node_modules sources from maps
jsintel --no-sourcemaps ./dist    # ignore source maps
```

## Obfuscated code

Code packed with javascript-obfuscator or Dean Edwards' packer is decoded automatically before analysis. Locations refer to the original file.

## Large or unusual files

| Option | Default | Use |
|---|---|---|
| `--max-file-size SIZE` | `20MiB` | Skip larger files (maximum `128MiB`) |
| `--max-nesting-depth N` | `10000` | Skip deeply nested files (maximum `100000`) |
| `--encoding` | `auto` | Force `utf-8`, `utf-16le` or `utf-16be` |
| `--language` | `auto` | Force `javascript`, `typescript`, `jsx` or `tsx` |

```bash
jsintel --max-file-size 64MiB --language typescript ./src
```
