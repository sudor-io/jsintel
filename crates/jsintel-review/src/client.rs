//! One wire protocol: OpenAI-compatible `POST {base}/chat/completions` (S7-DESIGN §2).

use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// Why a call failed.
#[derive(Debug, Clone)]
pub enum CallError {
    /// The provider refuses every request (key, model, quota): stop the review.
    Fatal(String),
    /// This request failed after retries; other chunks may still work.
    Chunk(String),
}

#[derive(Debug, Clone, Default)]
pub struct Reply {
    pub content: String,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub finish_reason: Option<String>,
}

pub struct Client {
    http: reqwest::Client,
    url: String,
    key: Option<String>,
    min_interval: Duration,
    last: Option<Instant>,
    /// Set after a provider rejected `response_format`/`seed`: later requests omit them.
    minimal: bool,
    pub retries: u32,
    pub backoff: Duration,
}

/// Output budget per request. Reasoning models spend most of it on hidden reasoning before the
/// answer (S7-DESIGN A3: 3 320 of 3 622 tokens for one small chunk), so it is generous.
pub const MAX_OUTPUT_TOKENS: u32 = 8192;

impl Client {
    pub fn new(base_url: &str, key: Option<String>, rpm: u32, timeout: Duration) -> Result<Client, String> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .user_agent(concat!("jsintel/", env!("CARGO_PKG_VERSION"), " (ai-review)"))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Client {
            http,
            url: format!("{}/chat/completions", base_url.trim_end_matches('/')),
            key,
            min_interval: if rpm == 0 { Duration::ZERO } else { Duration::from_secs_f64(60.0 / rpm as f64) },
            last: None,
            minimal: false,
            retries: 3,
            backoff: Duration::from_secs(2),
        })
    }

    /// The request body. Minimal bodies leave out the optional fields some providers reject.
    pub fn body(model: &str, messages: &[Value], minimal: bool) -> Value {
        let mut b = json!({ "model": model, "messages": messages, "temperature": 0, "max_tokens": MAX_OUTPUT_TOKENS, "stream": false });
        if !minimal {
            b["seed"] = json!(7);
            b["response_format"] = json!({ "type": "json_object" });
        }
        b
    }

    fn scrub(&self, s: &str) -> String {
        let mut s: String = s.chars().take(300).collect();
        if let Some(k) = self.key.as_deref().filter(|k| !k.is_empty()) {
            s = s.replace(k, "«key»");
        }
        s
    }

    /// Wait for the pacing interval (cancellable by dropping the future).
    async fn pace(&mut self) {
        if let Some(last) = self.last {
            let wait = self.min_interval.saturating_sub(last.elapsed());
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        }
        self.last = Some(Instant::now());
    }

    pub async fn chat(&mut self, model: &str, messages: &[Value]) -> Result<Reply, CallError> {
        let mut attempt = 0u32;
        let mut tried_minimal = self.minimal;
        loop {
            self.pace().await;
            let body = Self::body(model, messages, self.minimal);
            let mut req = self.http.post(&self.url).header("content-type", "application/json").body(body.to_string());
            if let Some(k) = &self.key {
                req = req.header("authorization", format!("Bearer {k}"));
            }
            let retry_after;
            let why = match req.send().await {
                Err(e) => {
                    retry_after = None;
                    let kind = if e.is_timeout() { "timeout" } else if e.is_connect() { "connection failed" } else { "request failed" };
                    format!("{kind}: {}", self.scrub(&e.to_string()))
                }
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    retry_after = resp
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.trim().parse::<f64>().ok())
                        .map(|s| Duration::from_secs_f64(s.clamp(0.0, 60.0)));
                    let text = resp.text().await.unwrap_or_default();
                    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                    let msg = error_message(&v).unwrap_or_else(|| text.chars().take(200).collect());
                    let msg = self.scrub(&msg);
                    match status {
                        200..=299 => {
                            if let Some(e) = error_message(&v).filter(|_| v.get("choices").is_none() || v.get("error").is_some()) {
                                format!("provider error in a 200 reply: {}", self.scrub(&e))
                            } else {
                                match parse_reply(&v) {
                                    Some(r) if r.finish_reason.as_deref() == Some("error") => "generation failed (finish_reason error)".into(),
                                    Some(r) if r.finish_reason.as_deref() == Some("length") && r.content.trim().is_empty() => {
                                        return Err(CallError::Chunk(format!("the output budget ({MAX_OUTPUT_TOKENS} tokens) was used up before an answer (reasoning models think first); try a smaller chunk or another model")));
                                    }
                                    Some(r) => return Ok(r),
                                    None => format!("reply is not a chat completion: {}", self.scrub(&text.chars().take(120).collect::<String>())),
                                }
                            }
                        }
                        400 | 422 if !tried_minimal => {
                            // a provider that rejects response_format or seed: try once without
                            tried_minimal = true;
                            self.minimal = true;
                            continue;
                        }
                        400 | 413 | 422 => return Err(CallError::Chunk(format!("HTTP {status}: {msg}"))),
                        401 | 403 => return Err(CallError::Fatal(format!("HTTP {status} (key rejected or not allowed): {msg}"))),
                        402 => return Err(CallError::Fatal(format!("HTTP 402 (no credits): {msg}"))),
                        404 => return Err(CallError::Fatal(format!("HTTP 404 (model or endpoint not found): {msg}"))),
                        408 | 409 | 425 | 429 | 500..=599 => format!("HTTP {status}: {msg}"),
                        _ => return Err(CallError::Chunk(format!("HTTP {status}: {msg}"))),
                    }
                }
            };
            attempt += 1;
            if attempt > self.retries {
                return Err(CallError::Chunk(format!("{why} (after {} attempts)", attempt)));
            }
            let wait = retry_after.unwrap_or(self.backoff * 2u32.pow(attempt - 1));
            tokio::time::sleep(wait).await;
        }
    }
}

fn error_message(v: &Value) -> Option<String> {
    let e = v.get("error");
    e.and_then(|e| e.get("message").and_then(Value::as_str).map(String::from).or_else(|| e.as_str().map(String::from)))
        .or_else(|| v.get("detail").and_then(Value::as_str).map(String::from))
        .or_else(|| v.get("message").and_then(Value::as_str).filter(|_| v.get("choices").is_none()).map(String::from))
}

fn parse_reply(v: &Value) -> Option<Reply> {
    let choice = v.get("choices")?.get(0)?;
    let content = choice.get("message")?.get("content").and_then(Value::as_str).unwrap_or("").to_string();
    let usage = v.get("usage");
    Some(Reply {
        content,
        input_tokens: usage.and_then(|u| u.get("prompt_tokens")).and_then(Value::as_u64),
        output_tokens: usage.and_then(|u| u.get("completion_tokens")).and_then(Value::as_u64),
        finish_reason: choice.get("finish_reason").and_then(Value::as_str).map(String::from),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_shapes() {
        assert_eq!(error_message(&json!({"error": {"message": "bad key", "type": "x"}})).as_deref(), Some("bad key"));
        assert_eq!(error_message(&json!({"type": "about:blank", "title": "Unprocessable", "status": 422, "detail": "seed not allowed"})).as_deref(), Some("seed not allowed"));
        assert_eq!(error_message(&json!({"error": "model not found"})).as_deref(), Some("model not found"));
        assert!(error_message(&json!({"choices": [], "message": "x"})).is_none());
        let r = parse_reply(&json!({"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 10, "completion_tokens": 2}})).unwrap();
        assert_eq!((r.content.as_str(), r.input_tokens, r.output_tokens), ("{}", Some(10), Some(2)));
    }

    #[test]
    fn minimal_body_drops_optional_fields() {
        let m = [json!({"role": "user", "content": "x"})];
        assert!(Client::body("m", &m, false).get("response_format").is_some());
        let b = Client::body("m", &m, true);
        assert!(b.get("response_format").is_none() && b.get("seed").is_none());
    }
}
