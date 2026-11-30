# Responsible use

JSIntel finds endpoints, routes, secrets and other attack-surface details in JavaScript. Use
it only where you are authorised to do so:

- **Crawling**: only on applications you own or have written permission to test (for example
  a bug-bounty programme whose scope includes the host). Respect programme rules, rate limits
  and exclusions; use `--scope-file`, `--exact-hosts`, `--max-requests` and `--delay-ms` to
  stay inside them. JSIntel does not read `robots.txt`.
- **Secrets**: findings are candidates, redacted by default. Never use a found credential;
  report it to its owner. JSIntel never validates credentials against providers.
- **Findings are hints**, not confirmed vulnerabilities: DOM-XSS flows, advisory matches and
  secret detections need manual verification and say nothing about exploitability.
- **`--osv`** sends package names and versions (not your target) to api.osv.dev. `--osv-db`
  and `--lib-db` work fully offline.
- **`--save`** keeps third-party code and source maps on disk; handle them under the target's
  terms and delete them when done.
