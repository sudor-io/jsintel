# Secret rules

Generated from the engine's rule table (`secret_rule_table`); `cargo test` fails when this file and the
code disagree. Class: `sensitive` (a credential), `public` (meant to be visible in browsers), `unknown`; rules marked
*by evidence* decide the class from the name and the value (credential-named variables, JWT claims).

Source: the provider documentation a format was written from (formats added from v0.3 on).

| Kind | Class | Note | Source |
|---|---|---|---|
| `aws_access_key_id` | sensitive |  |  |
| `aws_secret_access_key` | sensitive |  |  |
| `github_token` | sensitive |  |  |
| `github_fine_grained_pat` | sensitive |  |  |
| `gitlab_token` | sensitive |  |  |
| `digitalocean_token` | sensitive |  |  |
| `azure_storage_key` | sensitive |  |  |
| `google_oauth_client_secret` | sensitive |  |  |
| `slack_token` | sensitive |  |  |
| `slack_app_token` | sensitive |  |  |
| `slack_webhook` | sensitive |  |  |
| `discord_webhook` | sensitive |  |  |
| `telegram_bot_token` | sensitive |  |  |
| `sendgrid_api_key` | sensitive |  |  |
| `mailgun_api_key` | sensitive |  |  |
| `twilio_api_key` | sensitive |  |  |
| `twilio_auth_token` | sensitive |  |  |
| `stripe_secret_key` | sensitive |  |  |
| `stripe_test_secret_key` | sensitive | Stripe test-mode secret key: no access to live data, but should not ship in client code |  |
| `shopify_token` | sensitive |  |  |
| `square_token` | sensitive |  |  |
| `npm_token` | sensitive |  |  |
| `openai_api_key` | sensitive |  |  |
| `anthropic_api_key` | sensitive |  |  |
| `huggingface_token` | sensitive |  |  |
| `postman_api_key` | sensitive |  |  |
| `linear_api_key` | sensitive |  |  |
| `notion_token` | sensitive |  |  |
| `mapbox_secret_token` | sensitive |  |  |
| `stripe_webhook_secret` | sensitive |  |  |
| `supabase_secret_key` | sensitive |  |  |
| `discord_bot_token` | sensitive |  |  |
| `datadog_api_key` | sensitive |  |  |
| `datadog_app_key` | sensitive |  |  |
| `doppler_token` | sensitive |  | <https://docs.doppler.com/reference/auth-token-formats> |
| `dynatrace_token` | sensitive |  | <https://docs.dynatrace.com/docs/manage/identity-access-management/access-tokens-and-oauth-clients/access-tokens> |
| `newrelic_user_key` | sensitive |  | <https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/> |
| `newrelic_license_key` | sensitive |  | <https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/> |
| `launchdarkly_sdk_key` | sensitive |  | <https://launchdarkly.com/docs/home/account/environment/keys> |
| `launchdarkly_mobile_key` | unknown | LaunchDarkly mobile key: meant for mobile apps; in web code check which environment it opens | <https://launchdarkly.com/docs/home/account/environment/keys> |
| `grafana_service_account_token` | sensitive |  | <https://grafana.com/docs/grafana/latest/administration/service-accounts/migrate-api-keys/> |
| `rsa_public_key` | public | RSA public key: public by definition | <https://www.rfc-editor.org/rfc/rfc5280> |
| `mpulse_api_key` | public | Akamai mPulse API key: public by design (in every page's beacon loader) | <https://techdocs.akamai.com/mpulse-boomerang/docs/implementation> |
| `sentry_user_token` | sensitive |  | <https://docs.sentry.io/security-legal-pii/security/token-formats/> |
| `sentry_org_token` | sensitive |  | <https://docs.sentry.io/security-legal-pii/security/token-formats/> |
| `vault_token` | sensitive |  | <https://developer.hashicorp.com/vault/docs/concepts/tokens> |
| `contentful_pat` | sensitive |  | <https://www.contentful.com/help/scim-faq/> |
| `mailchimp_api_key` | sensitive |  | <https://mailchimp.com/developer/marketing/guides/marketing-api-conventions/> |
| `databricks_token` | sensitive |  | <https://docs.databricks.com/aws/en/dev-tools/databricks-sql-cli> |
| `docker_hub_token` | sensitive |  | <https://docs.docker.com/reference/api/ai-governance/latest> |
| `heroku_token` | sensitive |  | <https://devcenter.heroku.com/articles/oauth> |
| `planetscale_token` | sensitive |  | <https://planetscale.com/docs/postgres/connecting> |
| `square_access_token` | sensitive |  | <https://developer.squareup.com/blog/oauth-with-php-part-two-refreshing-revoking-tokens/> |
| `flutterwave_secret_key` | sensitive |  | <https://developer.flutterwave.com/docs/authentication> |
| `replicate_api_token` | sensitive |  | <https://replicate.com/docs/topics/security/api-tokens> |
| `pulumi_access_token` | sensitive |  | <https://www.pulumi.com/docs/reference/cloud-rest-api/personal-access-tokens/> |
| `groq_api_key` | sensitive |  | <https://console.groq.com/docs/production-readiness/security-onboarding> |
| `square_application_id` | public | Square application (client) ID: a public identifier | <https://developer.squareup.com/reference/square/o-auth-api/obtain-token> |
| `flutterwave_public_key` | public | Flutterwave public key: meant for client-side code | <https://developer.flutterwave.com/docs/authentication> |
| `razorpay_key_id` | public | Razorpay key ID: public by design (the Checkout `key`); the key secret must stay on the server | <https://razorpay.com/docs/payments/payment-gateway/web-integration/standard/integration-steps> |
| `adyen_client_key` | public | Adyen client key: public by design (client-side authentication only) | <https://docs.adyen.com/development-resources/client-side-authentication> |
| `braintree_tokenization_key` | public | Braintree tokenization key: reduced privilege, meant to ship with client code | <https://developer.paypal.com/braintree/docs/guides/authorization/tokenization-key/javascript/v3/> |
| `private_key` | sensitive |  |  |
| `jwt` | by evidence |  |  |
| `basic_auth` | sensitive |  |  |
| `bearer_token` | sensitive |  |  |
| `credential_url` | sensitive |  |  |
| `google_api_key` | public | Google API key. Keys used in browser code (Maps, Firebase) are public by design: report only if it is unrestricted (no HTTP-referrer / API restrictions) or enables a billable API |  |
| `stripe_publishable_key` | public | Stripe publishable key: public by design |  |
| `mapbox_public_token` | public | Mapbox public token: public by design; check its URL restrictions |  |
| `sentry_dsn` | public | Sentry DSN: public by design (lets clients send events only) |  |
| `recaptcha_secret_key` | sensitive |  |  |
| `recaptcha_site_key` | public | reCAPTCHA site key: public by design |  |
| `hcaptcha_site_key` | public | hCaptcha site key: public by design |  |
| `azure_appinsights_key` | public | Azure Application Insights instrumentation key / connection string: public by design (lets clients send telemetry only) |  |
| `msal_client_id` | public | Microsoft Entra (MSAL) application client ID: a public identifier |  |
| `google_oauth_client_id` | public | Google OAuth client ID: public by design |  |
| `algolia_search_key` | public | Algolia search-only key: public by design (an admin key would be critical) |  |
| `algolia_admin_key` | sensitive |  | <https://www.algolia.com/doc/guides/security/api-keys/> |
| `algolia_api_key` | unknown | Algolia API key: a search-only key is public by design, an admin key would be critical: verify which one it is | <https://www.algolia.com/doc/guides/security/api-keys/> |
| `vapid_public_key` | public | VAPID public key (Web Push application server key): public by design |  |
| `posthog_project_key` | public | PostHog project key: public by design |  |
| `supabase_publishable_key` | public | Supabase publishable key: public by design (with Row Level Security) |  |
| `datadog_client_token` | public | Datadog browser client token: public by design |  |
| `google_analytics_id` | public | Google Analytics measurement ID: a public identifier |  |
| `segment_write_key` | public | Segment write key: public by design for browser sources |  |
| `jwplayer_key` | public | JW Player licence key: public by design |  |
| `password_literal` | by evidence |  |  |
| `generic_secret` | by evidence |  |  |
| `generic_api_key` | by evidence | random-looking value under a key-like name, in no known provider format: verify whether it is a credential |  |
| `url_secret_param` | by evidence |  |  |
