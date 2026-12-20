# AI-Assisted Review

> Experimental and off by default.

`--ai-scan` sends redacted first-party code from local files to a language model and lists what it points out as observations for a reviewer. Observations are model inference, not verified vulnerabilities, and are reported separately from the regular findings.

## Usage

```bash
jsintel <local files> --ai-scan PROVIDER:MODEL[:KEY]
```

```bash
export OPENROUTER_API_KEY=...
jsintel ./dist --ai-scan openrouter:meta-llama/llama-3.3-70b-instruct:free

jsintel ./dist --ai-scan ollama:qwen2.5-coder:7b        # local model, nothing leaves the machine
jsintel ./dist --ai-scan groq:MODEL:env:MY_GROQ_KEY     # read the key from a named variable
jsintel ./dist --ai-scan nvidia:MODEL --ai-dry-run      # show what would be sent; send nothing
```

## Providers

| Provider | Key variable |
|---|---|
| `nvidia` | `NVIDIA_API_KEY` |
| `openrouter` | `OPENROUTER_API_KEY` |
| `groq` | `GROQ_API_KEY` |
| `gemini` | `GEMINI_API_KEY` |
| `mistral`, `cerebras`, `sambanova`, `deepseek`, `together`, `fireworks`, `openai` | `<NAME>_API_KEY` |
| `huggingface` | `HF_TOKEN` |
| `ollama`, `llamacpp` | None (local) |
| `custom` | Optional; set `JSINTEL_AI_BASE_URL` |

`JSINTEL_AI_API_KEY` works for any provider. Avoid typing keys directly into the command; they remain in your shell history.

## Privacy

- Only local files are sent. To review a website, crawl it with `--save DIR` first, then run `--ai-scan` on `DIR`.
- Vendor code and identified libraries are skipped.
- Secrets, tokens, URL credentials and key-like strings are redacted before sending.
- JSIntel shows what it will send and asks for confirmation. Use `--ai-yes` in scripts.

## Options

| Option | Description |
|---|---|
| `--ai-dry-run` | Print the exact requests; send nothing |
| `--ai-yes` | Consent without a prompt |
| `--ai-max-tokens N` | Input-token budget per run (default `200000`) |

| Variable | Description |
|---|---|
| `JSINTEL_AI_BASE_URL` | Custom or overridden endpoint |
| `JSINTEL_AI_CACHE` | `off` to disable the reply cache, or a directory to move it |

## Output

Each observation includes a category, the quoted code and its location, what the code does, possible implications, and a relevance of `info`, `review` or `priority-review`. Only observations whose quote is found in the code are kept.

If the review fails, regular findings are unaffected and the run exits with code `4`.
