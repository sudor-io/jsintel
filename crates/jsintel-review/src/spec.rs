//! `--ai-scan PROVIDER:MODEL[:KEY]`: provider presets and key resolution (S7-DESIGN §2, §3, A1).

/// A provider preset: where its OpenAI-compatible API lives and which variable holds its key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    pub name: &'static str,
    pub base_url: &'static str,
    /// The provider's documented key variable (or ours where it names none).
    pub key_env: Option<&'static str>,
    /// Requests per minute used for pacing (conservative for free tiers; 0 = no pacing).
    pub rpm: u32,
    /// Runs on this machine: nothing leaves it.
    pub local: bool,
    /// Default chunk budget in tokens.
    pub chunk_tokens: usize,
}

const HOSTED: usize = 6000;
const LOCAL: usize = 2500;

pub const PROVIDERS: &[Provider] = &[
    Provider { name: "nvidia", base_url: "https://integrate.api.nvidia.com/v1", key_env: Some("NVIDIA_API_KEY"), rpm: 40, local: false, chunk_tokens: HOSTED },
    Provider { name: "openrouter", base_url: "https://openrouter.ai/api/v1", key_env: Some("OPENROUTER_API_KEY"), rpm: 20, local: false, chunk_tokens: HOSTED },
    Provider { name: "groq", base_url: "https://api.groq.com/openai/v1", key_env: Some("GROQ_API_KEY"), rpm: 30, local: false, chunk_tokens: HOSTED },
    Provider { name: "gemini", base_url: "https://generativelanguage.googleapis.com/v1beta/openai", key_env: Some("GEMINI_API_KEY"), rpm: 10, local: false, chunk_tokens: HOSTED },
    Provider { name: "mistral", base_url: "https://api.mistral.ai/v1", key_env: Some("MISTRAL_API_KEY"), rpm: 30, local: false, chunk_tokens: HOSTED },
    Provider { name: "cerebras", base_url: "https://api.cerebras.ai/v1", key_env: Some("CEREBRAS_API_KEY"), rpm: 5, local: false, chunk_tokens: HOSTED },
    Provider { name: "sambanova", base_url: "https://api.sambanova.ai/v1", key_env: Some("SAMBANOVA_API_KEY"), rpm: 20, local: false, chunk_tokens: HOSTED },
    Provider { name: "huggingface", base_url: "https://router.huggingface.co/v1", key_env: Some("HF_TOKEN"), rpm: 20, local: false, chunk_tokens: HOSTED },
    Provider { name: "deepseek", base_url: "https://api.deepseek.com/v1", key_env: Some("DEEPSEEK_API_KEY"), rpm: 30, local: false, chunk_tokens: HOSTED },
    Provider { name: "together", base_url: "https://api.together.ai/v1", key_env: Some("TOGETHER_API_KEY"), rpm: 30, local: false, chunk_tokens: HOSTED },
    Provider { name: "fireworks", base_url: "https://api.fireworks.ai/inference/v1", key_env: Some("FIREWORKS_API_KEY"), rpm: 30, local: false, chunk_tokens: HOSTED },
    Provider { name: "openai", base_url: "https://api.openai.com/v1", key_env: Some("OPENAI_API_KEY"), rpm: 30, local: false, chunk_tokens: HOSTED },
    Provider { name: "ollama", base_url: "http://localhost:11434/v1", key_env: None, rpm: 0, local: true, chunk_tokens: LOCAL },
    Provider { name: "llamacpp", base_url: "http://localhost:8080/v1", key_env: None, rpm: 0, local: true, chunk_tokens: LOCAL },
    Provider { name: "custom", base_url: "", key_env: None, rpm: 0, local: false, chunk_tokens: HOSTED },
];

/// Where the key comes from.
#[derive(Clone, PartialEq, Eq)]
pub enum KeySource {
    /// Typed in the spec (warned about: shell history, process list).
    Literal(String),
    /// `env:NAME` in the spec.
    Env(String),
    /// Not in the spec: the preset's variable, then `JSINTEL_AI_API_KEY`.
    Default,
}

impl std::fmt::Debug for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeySource::Literal(_) => f.write_str("Literal(«key»)"),
            KeySource::Env(n) => write!(f, "Env({n})"),
            KeySource::Default => f.write_str("Default"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Spec {
    pub provider: Provider,
    pub model: String,
    pub key: KeySource,
}

/// Parse `PROVIDER:MODEL[:KEY]`. The last `:`-segment is a key when it is `env:NAME` or has at
/// least 20 characters and no `/`; otherwise it is part of the model (`ollama:qwen2.5-coder:7b`,
/// `openrouter:meta-llama/llama-3.3-70b-instruct:free`).
pub fn parse_spec(s: &str) -> Result<Spec, String> {
    let names = || PROVIDERS.iter().map(|p| p.name).collect::<Vec<_>>().join(", ");
    let (prov, rest) = s.split_once(':').ok_or_else(|| format!("--ai-scan needs PROVIDER:MODEL[:KEY] (providers: {})", names()))?;
    let provider = PROVIDERS
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(prov.trim()))
        .cloned()
        .ok_or_else(|| format!("--ai-scan: unknown provider '{}' (providers: {})", prov.trim(), names()))?;
    let (mut model, mut key) = (rest.to_string(), KeySource::Default);
    if let Some((head, var)) = rest.rsplit_once(":env:") {
        if !var.is_empty() && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            model = head.to_string();
            key = KeySource::Env(var.to_string());
        }
    } else if let Some((head, last)) = rest.rsplit_once(':') {
        if last.chars().count() >= 20 && !last.contains('/') && !head.is_empty() {
            model = head.to_string();
            key = KeySource::Literal(last.to_string());
        }
    }
    let model = model.trim().to_string();
    if model.is_empty() {
        return Err("--ai-scan: the model is missing (PROVIDER:MODEL[:KEY]); there is no default model".into());
    }
    Ok(Spec { provider, model, key })
}

impl Spec {
    /// The base URL: `JSINTEL_AI_BASE_URL` overrides any preset and is required for `custom`.
    pub fn base_url(&self, env: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
        match env("JSINTEL_AI_BASE_URL").filter(|v| !v.trim().is_empty()) {
            Some(u) => Ok(u.trim().trim_end_matches('/').to_string()),
            None if self.provider.base_url.is_empty() => Err("--ai-scan custom:… needs JSINTEL_AI_BASE_URL (an OpenAI-compatible base URL ending before /chat/completions)".into()),
            None => Ok(self.provider.base_url.to_string()),
        }
    }

    /// The key, if any. A hosted preset without a key is an error; local servers need none.
    pub fn resolve_key(&self, env: &dyn Fn(&str) -> Option<String>) -> Result<Option<String>, String> {
        let found = match &self.key {
            KeySource::Literal(k) => Some(k.clone()),
            KeySource::Env(n) => Some(env(n).filter(|v| !v.is_empty()).ok_or_else(|| format!("--ai-scan: environment variable {n} is not set"))?),
            KeySource::Default => self.provider.key_env.and_then(env).filter(|v| !v.is_empty()).or_else(|| env("JSINTEL_AI_API_KEY").filter(|v| !v.is_empty())),
        };
        if found.is_none() && !self.provider.local && self.provider.name != "custom" {
            let var = self.provider.key_env.unwrap_or("JSINTEL_AI_API_KEY");
            return Err(format!("--ai-scan {}: no API key; set {var} (or JSINTEL_AI_API_KEY), or use {}:MODEL:env:NAME", self.provider.name, self.provider.name));
        }
        Ok(found.map(|k| k.trim().to_string()))
    }

    pub fn literal_key(&self) -> bool {
        matches!(self.key, KeySource::Literal(_))
    }
}

/// The host part of a base URL, for consent prompts and reports.
pub fn host_of(base: &str) -> String {
    let rest = base.split_once("://").map_or(base, |(_, r)| r);
    rest.split(['/', '?']).next().unwrap_or(rest).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_forms() {
        let s = parse_spec("nvidia:deepseek-ai/deepseek-v3.1").unwrap();
        assert_eq!((s.provider.name, s.model.as_str(), &s.key), ("nvidia", "deepseek-ai/deepseek-v3.1", &KeySource::Default));
        let s = parse_spec("ollama:qwen2.5-coder:7b").unwrap();
        assert_eq!(s.model, "qwen2.5-coder:7b");
        let s = parse_spec("openrouter:meta-llama/llama-3.3-70b-instruct:free").unwrap();
        assert_eq!((s.model.as_str(), &s.key), ("meta-llama/llama-3.3-70b-instruct:free", &KeySource::Default));
        let s = parse_spec("groq:llama-3.3-70b-versatile:gsk_abcdefghijklmnopqrstuvwxyz").unwrap();
        assert_eq!(s.model, "llama-3.3-70b-versatile");
        assert!(s.literal_key());
        assert!(!format!("{s:?}").contains("gsk_"));
        let s = parse_spec("NVIDIA:meta/llama-3.1-8b-instruct:env:MY_KEY").unwrap();
        assert_eq!((s.model.as_str(), &s.key), ("meta/llama-3.1-8b-instruct", &KeySource::Env("MY_KEY".into())));
        assert!(parse_spec("nvidia").is_err());
        assert!(parse_spec("nvidia:").is_err());
        assert!(parse_spec("acme:model").is_err());
    }

    #[test]
    fn keys_and_urls() {
        let env = |k: &str| match k {
            "GROQ_API_KEY" => Some("g-key".to_string()),
            "JSINTEL_AI_API_KEY" => Some("fallback".to_string()),
            _ => None,
        };
        assert_eq!(parse_spec("groq:m").unwrap().resolve_key(&env).unwrap().as_deref(), Some("g-key"));
        assert_eq!(parse_spec("nvidia:m").unwrap().resolve_key(&env).unwrap().as_deref(), Some("fallback"));
        let none = |_: &str| None;
        assert!(parse_spec("nvidia:m").unwrap().resolve_key(&none).is_err());
        assert_eq!(parse_spec("ollama:m").unwrap().resolve_key(&none).unwrap(), None);
        assert!(parse_spec("custom:m").unwrap().base_url(&none).is_err());
        let url = |k: &str| (k == "JSINTEL_AI_BASE_URL").then(|| "http://127.0.0.1:9/v1/".to_string());
        assert_eq!(parse_spec("custom:m").unwrap().base_url(&url).unwrap(), "http://127.0.0.1:9/v1");
        assert_eq!(host_of("https://integrate.api.nvidia.com/v1"), "integrate.api.nvidia.com");
    }
}
