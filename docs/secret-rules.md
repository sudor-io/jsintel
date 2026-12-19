# Secret rules

Generated from the engine's rule table (`secret_rule_table`); `cargo test` fails when this file and the
code disagree. Class: `sensitive` (a credential), `public` (meant to be visible in browsers), `unknown`; rules marked
*by evidence* decide the class from the name and the value (credential-named variables, JWT claims).

| Kind | Class | Note |
|---|---|---|
| `aws_access_key_id` | sensitive |  |
| `aws_secret_access_key` | sensitive |  |
| `github_token` | sensitive |  |
| `github_fine_grained_pat` | sensitive |  |
| `gitlab_token` | sensitive |  |
| `digitalocean_token` | sensitive |  |
| `azure_storage_key` | sensitive |  |
| `google_oauth_client_secret` | sensitive |  |
| `slack_token` | sensitive |  |
| `slack_app_token` | sensitive |  |
| `slack_webhook` | sensitive |  |
| `discord_webhook` | sensitive |  |
| `telegram_bot_token` | sensitive |  |
| `sendgrid_api_key` | sensitive |  |
| `mailgun_api_key` | sensitive |  |
| `twilio_api_key` | sensitive |  |
| `twilio_auth_token` | sensitive |  |
| `stripe_secret_key` | sensitive |  |
| `stripe_test_secret_key` | sensitive | Stripe test-mode secret key: no access to live data, but should not ship in client code |
| `shopify_token` | sensitive |  |
| `square_token` | sensitive |  |
| `npm_token` | sensitive |  |
| `openai_api_key` | sensitive |  |
| `anthropic_api_key` | sensitive |  |
| `huggingface_token` | sensitive |  |
| `postman_api_key` | sensitive |  |
| `linear_api_key` | sensitive |  |
| `notion_token` | sensitive |  |
| `mapbox_secret_token` | sensitive |  |
| `stripe_webhook_secret` | sensitive |  |
| `supabase_secret_key` | sensitive |  |
| `discord_bot_token` | sensitive |  |
| `datadog_api_key` | sensitive |  |
| `datadog_app_key` | sensitive |  |
| `private_key` | sensitive |  |
| `jwt` | by evidence |  |
| `basic_auth` | sensitive |  |
| `bearer_token` | sensitive |  |
| `credential_url` | sensitive |  |
| `google_api_key` | public | Google API key. Keys used in browser code (Maps, Firebase) are public by design: report only if it is unrestricted (no HTTP-referrer / API restrictions) or enables a billable API |
| `stripe_publishable_key` | public | Stripe publishable key: public by design |
| `mapbox_public_token` | public | Mapbox public token: public by design; check its URL restrictions |
| `sentry_dsn` | public | Sentry DSN: public by design (lets clients send events only) |
| `recaptcha_secret_key` | sensitive |  |
| `recaptcha_site_key` | public | reCAPTCHA site key: public by design |
| `hcaptcha_site_key` | public | hCaptcha site key: public by design |
| `azure_appinsights_key` | public | Azure Application Insights instrumentation key / connection string: public by design (lets clients send telemetry only) |
| `msal_client_id` | public | Microsoft Entra (MSAL) application client ID: a public identifier |
| `google_oauth_client_id` | public | Google OAuth client ID: public by design |
| `algolia_search_key` | public | Algolia search-only key: public by design (an admin key would be critical) |
| `vapid_public_key` | public | VAPID public key (Web Push application server key): public by design |
| `posthog_project_key` | public | PostHog project key: public by design |
| `supabase_publishable_key` | public | Supabase publishable key: public by design (with Row Level Security) |
| `datadog_client_token` | public | Datadog browser client token: public by design |
| `google_analytics_id` | public | Google Analytics measurement ID: a public identifier |
| `segment_write_key` | public | Segment write key: public by design for browser sources |
| `jwplayer_key` | public | JW Player licence key: public by design |
| `password_literal` | by evidence |  |
| `generic_secret` | by evidence |  |
| `high_entropy_string` | by evidence | random-looking value under a generic `key` name: verify whether it is a credential |
| `url_secret_param` | by evidence |  |
