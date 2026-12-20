# Secrets

JSIntel detects credentials and keys shipped in client-side code.

## What is detected

- Cloud and SaaS keys: AWS, Google, GitHub, Slack, Stripe, SendGrid and more
- JSON Web Tokens (claims are decoded)
- Private keys
- Credentials in URLs (`?api_key=…`)
- Values in credential-named variables, properties and headers (`apiKey`, `X-Api-Key`, `Authorization`)
- Passwords in password-named fields

The full rule list is in [Secret Rules](../secret-rules.md).

## Example

```text
[secret] google_api_key AIza…l123 [public, High] @44:23  (Google API key. Keys used in browser code are public by design: report only if it is unrestricted or enables a billable API)
```

Each secret is marked as **sensitive** or **public** (keys that are meant to be in browser code, such as reCAPTCHA site keys), with a note explaining how to assess it.

## Redaction

Secret values are masked in every output format by default. To print them in full:

```bash
jsintel --show-secrets ./dist
```

> Handle reports created with `--show-secrets` as sensitive data.

## Only high-confidence secrets

```bash
jsintel -c high -f json ./dist | jq '.findings.secrets'
```
