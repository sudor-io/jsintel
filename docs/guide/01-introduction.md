# Introduction

JSIntel performs static analysis of JavaScript to map the attack surface of a web application. It reads production bundles the way a developer would: it follows how URLs are built, recognizes HTTP calls, and finds every lazy-loaded chunk and source map a bundle can load.

## What it finds

| Finding | Example |
|---|---|
| Endpoints | `POST https://api.example.com/v2/orders` with method, query parameters, body fields and headers |
| Client routes | `/admin/users/:id` from router configurations |
| Secrets | API keys, tokens, private keys and credentials in code |
| GraphQL | Operations and their variables |
| Libraries | Package names, versions and known advisories |
| DOM XSS hints | Untrusted sources that reach `innerHTML`, `eval`, `document.write` and similar sinks |
| Source maps | Referenced and discoverable `.map` files |
| Hosts | Every host the code talks to |

## Supported inputs

- JavaScript and TypeScript (`.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`, `.mts`, `.cts`)
- Vue and Svelte files
- HTML pages (inline scripts and markup)
- Minified, bundled and obfuscated code
- Live websites, crawled through a URL

## Common uses

- **Penetration testing and bug bounty:** list every API endpoint and parameter before testing.
- **Application security reviews:** find exposed secrets and outdated libraries in shipped code.
- **Change monitoring:** detect new endpoints after each deployment.
- **CI pipelines:** publish findings to code-scanning tools in SARIF format.

## Next steps

- [Install JSIntel](02-installation.md)
- [Run your first scan](03-quick-start.md)
