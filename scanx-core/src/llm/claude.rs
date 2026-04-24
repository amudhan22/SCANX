use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use super::{LlmBackend, Message, Role};

const ANTHROPIC_API: &str = "https://api.anthropic.com/v1/messages";
const ANTHROPIC_VERSION: &str = "2023-06-01";

pub struct ClaudeBackend {
    client: reqwest::Client,
    api_key: String,
    model: String,
    pub(crate) max_tokens: u32,
}

impl ClaudeBackend {
    pub fn new(api_key: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            client: reqwest::Client::new(),
            api_key: api_key.into(),
            model: model.into(),
            max_tokens: 8192,
        }
    }

    pub fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = max_tokens;
        self
    }
}

#[derive(Serialize)]
struct ClaudeRequest<'a> {
    model: &'a str,
    max_tokens: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    system: Option<&'a str>,
    messages: Vec<ClaudeMessage<'a>>,
}

#[derive(Serialize)]
struct ClaudeMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Deserialize)]
struct ClaudeResponse {
    content: Vec<ClaudeContent>,
}

#[derive(Deserialize)]
struct ClaudeContent {
    #[serde(rename = "type")]
    kind: String,
    text: Option<String>,
}

#[async_trait]
impl LlmBackend for ClaudeBackend {
    async fn complete(&self, messages: Vec<Message>) -> anyhow::Result<String> {
        const MAX_RETRIES: u32 = 3;
        let mut attempt = 0u32;
        loop {
            match self.attempt_complete(&messages).await {
                Ok(text) => return Ok(text),
                Err(e) if attempt < MAX_RETRIES && e.to_string().contains("429") => {
                    let base_ms = 1000u64 * (1u64 << attempt);
                    let jitter = base_ms / 4;
                    let delay_ms = base_ms - jitter + (attempt as u64 * jitter / 2);
                    tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn model_id(&self) -> &str {
        &self.model
    }
}

impl ClaudeBackend {
    async fn attempt_complete(&self, messages: &[Message]) -> anyhow::Result<String> {
        let system = messages
            .iter()
            .find(|m| m.role == Role::System)
            .map(|m| m.content.as_str());

        let chat_messages: Vec<ClaudeMessage> = messages
            .iter()
            .filter(|m| m.role != Role::System)
            .map(|m| ClaudeMessage {
                role: match m.role {
                    Role::User => "user",
                    Role::Assistant => "assistant",
                    Role::System => unreachable!(),
                },
                content: &m.content,
            })
            .collect();

        let body = ClaudeRequest {
            model: &self.model,
            max_tokens: self.max_tokens,
            system,
            messages: chat_messages,
        };

        let resp = self
            .client
            .post(ANTHROPIC_API)
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", ANTHROPIC_VERSION)
            .json(&body)
            .send()
            .await?
            .error_for_status()?
            .json::<ClaudeResponse>()
            .await?;

        resp.content
            .into_iter()
            .find(|c| c.kind == "text")
            .and_then(|c| c.text)
            .ok_or_else(|| anyhow::anyhow!("no text content in Claude response"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_backend_constructs() {
        let b = ClaudeBackend::new("sk-test", "claude-opus-4-5");
        assert_eq!(b.model_id(), "claude-opus-4-5");
    }

    #[test]
    fn default_max_tokens_is_8192() {
        let b = ClaudeBackend::new("sk-test", "claude-sonnet-4-6");
        assert_eq!(b.max_tokens, 8192);
    }

    #[test]
    fn with_max_tokens_overrides_default() {
        let b = ClaudeBackend::new("sk-test", "claude-opus-4-7").with_max_tokens(16384);
        assert_eq!(b.max_tokens, 16384);
        assert_eq!(b.model_id(), "claude-opus-4-7");
    }
}
