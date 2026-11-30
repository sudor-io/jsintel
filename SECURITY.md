# Security policy

JSIntel 0.1.0 is maintained on a best-effort basis; fixes go to the latest version only.

**Reporting a vulnerability in JSIntel itself** (for example a crash or hang on crafted
JavaScript, a crawler scope bypass, or secret values appearing in output despite redaction):
use GitHub's private vulnerability reporting on this repository (Security tab → "Report a
vulnerability"). Do not open a public issue for it. Include the JSIntel version, the exact
command and a minimal input.

**Not in scope here:** findings JSIntel reports about other people's applications. Report
those to the affected organisation through its own disclosure process.

Hardening already in place is described in `docs/DESIGN.md` (nesting guard, large analysis
stacks, error-tolerant parsing, secrets redacted unless `--show-secrets`).
