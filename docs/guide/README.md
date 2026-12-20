# JSIntel Documentation

JSIntel is a command-line tool that reads JavaScript and reports the attack surface of a web application: API endpoints, client routes, exposed secrets, GraphQL operations, third-party libraries and DOM XSS hints.

## Contents

| Page | Description |
|---|---|
| [Introduction](01-introduction.md) | What JSIntel is and what it is used for |
| [Installation](02-installation.md) | Install a release binary or build from source |
| [Quick Start](03-quick-start.md) | Your first scan in a minute |
| [Analyze Local Files](04-analyze-local-files.md) | Scan files, directories and stdin |
| [Crawl a Website](05-crawl-a-website.md) | Discover and analyze every script a site loads |
| [Output Formats](06-output-formats.md) | Text, JSONL, JSON and SARIF |
| [Monitor Changes](07-monitor-changes.md) | Compare two runs and track new endpoints |
| [Libraries and Advisories](08-libraries.md) | Library detection, versions and known vulnerabilities |
| [Secrets](09-secrets.md) | Secret detection and redaction |
| [AI-Assisted Review](10-ai-review.md) | Optional model-based code review |
| [CI Integration](11-ci-integration.md) | Use JSIntel in pipelines |
| [Command Reference](12-command-reference.md) | Every option and exit code |

> Use JSIntel only on applications you own or are authorized to test.
