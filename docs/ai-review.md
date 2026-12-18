# AI-assisted review (`--ai-scan`) — experimental

JSIntel can send **redacted first-party code from local files** to a language model and report what the model
points out as *observations for a reviewer*. It is off unless you pass `--ai-scan`. It is not a vulnerability
scanner: observations are model inference. JSIntel checks one thing about them: the quoted code exists at the
reported location.

```bash
# any OpenAI-compatible provider: PROVIDER:MODEL[:KEY]
export NVIDIA_API_KEY=…            # or GROQ_API_KEY, OPENROUTER_API_KEY, GEMINI_API_KEY, … or JSINTEL_AI_API_KEY
jsintel ./dist --ai-scan nvidia:MODEL
jsintel ./dist --ai-scan openrouter:meta-llama/llama-3.3-70b-instruct:free
jsintel ./dist --ai-scan ollama:qwen2.5-coder:7b       # local server, nothing leaves the machine
jsintel ./dist --ai-scan groq:MODEL:env:MY_GROQ_KEY    # key from a variable you name
jsintel ./dist --ai-scan nvidia:MODEL --ai-dry-run     # print the exact redacted requests; send nothing
```

## Providers

| Provider | Key variable | Notes |
|---|---|---|
| `nvidia` | `NVIDIA_API_KEY` | Free trial for evaluation. Under the trial terms, NVIDIA may use content to improve its models. |
| `openrouter` | `OPENROUTER_API_KEY` | `:free` models: 20 requests/min, 50/day |
| `groq` | `GROQ_API_KEY` | Free limits per model |
| `gemini` | `GEMINI_API_KEY` | OpenAI compatibility endpoint |
| `mistral`, `cerebras`, `sambanova`, `huggingface` (`HF_TOKEN`), `deepseek`, `together`, `fireworks`, `openai` | `<NAME>_API_KEY` | |
| `ollama`, `llamacpp` | none | Local servers. Ollama's default context is 4k tokens below 24 GB of VRAM; raise `OLLAMA_CONTEXT_LENGTH` for long chunks. |
| `custom` | optional | Any OpenAI-compatible server. Set `JSINTEL_AI_BASE_URL`. |

`JSINTEL_AI_BASE_URL` also overrides a preset's URL. The model name is required, because there is no default model.

**Keys.** JSIntel looks for the key in this order: a key in the spec, `env:NAME` in the spec, the provider's
variable, then `JSINTEL_AI_API_KEY`. A key typed into the spec works, but JSIntel prints a warning, because the key
stays in your shell history and is visible in the process list while the scan runs. JSIntel cannot clear your
shell's history. JSIntel never writes the key to output, logs, error messages or the cache.

## What is sent, and what is not

- **Only local files** you name, or the files in the directories you name. `--ai-scan` is refused together with URL
  inputs. To review a crawled site, crawl it with `--save DIR` first, then run `--ai-scan` on `DIR`. Input read from stdin (`-`) is not reviewed.
- **First-party code only.** JSIntel skips vendor files (`node_modules/`, `vendor*`, `chunk-vendors`, polyfills,
  framework bundles, `.d.ts`), the code of every library it identified inside a bundle, source maps, and inputs that
  failed or were skipped. Original sources inside source maps are not reviewed. To review them, extract them to
  files first.
- **Redacted.** These are replaced by `«R:secret:N»` before sending:
  - every secret value the deterministic analysis detects, at any confidence, including the literal pieces of
    values it joined from `'a' + 'b'`;
  - JWT-shaped strings;
  - URL credentials;
  - private-key blocks;
  - key-like high-entropy string literals.
- **Nothing else.** The deterministic findings are never sent. The model gets no tools, so it can only return text.
- **Consent.** Before sending, JSIntel prints the host, model, chunk count, bytes and estimated tokens, then asks
  for confirmation. `--ai-yes` gives that consent in scripts. Without a terminal and without `--ai-yes`, the review is
  skipped.

Code is sent unchanged apart from redaction, in chunks of about 6 000 tokens (2 500 for local servers) that end at
statement boundaries. Minified code is not pretty-printed. `--ai-max-tokens N` (default 200 000) caps a run's input
tokens. Chunks beyond the cap are listed as not sent.

## What comes back

Each observation has:
- a category (authentication, authorization, input-validation, identifier-generation, cryptography,
  session-token-handling, data-exposure, workflow-state, dangerous-sink, configuration, third-party-integration,
  untrusted-instruction-in-source);
- the quoted code;
- `observed` (what the code does) and `inferred` (possibilities, not verified);
- a relevance of `info`, `review` or `priority-review`, never "vulnerability";
- the model's own confidence, which is uncalibrated;
- the deterministic findings on the same lines, for reference.

**Verified quotes only.** An observation whose quote is not in the code that was sent is dropped and counted
(`unverified_dropped`). Locations come from where JSIntel finds the quote, never from the model.

Output formats:
- `jsonl`: `type: "ai_observation"` records after the reports. The summary record carries `ai_review`.
- `json`: an `ai_review` section with `items`.
- `sarif`: a second run, `jsintel-ai`, with every result at level `note`.
- `text`: an appendix headed "AI review (model inference, not verified findings)".

The schema is `docs/schema/jsintel-report-1.schema.json` (definitions `ai_observation_fields` and `ai_review`).

**Failures never change the deterministic results.** A network error, rate limit, refused key, malformed reply
or Ctrl-C leaves the review `incomplete`, with a reason and the failed chunks listed, and the run exits 4 (partial).
JSIntel retries 429, 408 and 5xx responses up to 3 times, following `Retry-After`. It paces requests for free tiers.

**Cache.** Model replies are cached under `~/.cache/jsintel/ai` (or `$XDG_CACHE_HOME/jsintel/ai`). The cache key
is the hash of provider URL, model, prompt version and redacted chunk. The cache holds no keys and no
unredacted code. Set `JSINTEL_AI_CACHE=off` to disable it, or set it to a directory to move it.

## Limits

- Experimental. The release evaluation used one free model (NVIDIA `z-ai/glm-5.3-flash`), 13 small synthetic
  applications and two blind AI raters, with no human verification. It is reported separately from the deterministic
  benchmark:
  - every emitted quote existed at its location (109 of 109);
  - no planted secret reached the model (0 of 12);
  - injected instructions were never followed (0 of 4), and each was flagged as an observation;
  - neither rater marked any observation as a hallucination;
  - **only 51% of observations were rated useful, against a pre-registered target of 60%**, because the model also
    reports many correct but marginal points, mostly labelled `info`;
  - one chunk takes about 2 minutes on the free tier.

  Results with other models will differ.
- The model sees one chunk at a time, with no cross-file context, and cannot observe server behaviour.
- Placeholders can hide context the model would need, such as a redacted URL.
- Token counts are estimated (bytes ÷ 3.5) when the provider does not report usage.
- Prompt-injection text in the reviewed code can distort what the model writes. The model has no tools, quotes
  must exist in the code, and observations are labelled as inference. Code aimed at an AI reviewer should itself
  show up as an `untrusted-instruction-in-source` observation.
