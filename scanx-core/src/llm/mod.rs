use async_trait::async_trait;

#[derive(Debug, Clone, PartialEq)]
pub enum Role {
    System,
    User,
    Assistant,
}

#[derive(Debug, Clone)]
pub struct Message {
    pub role: Role,
    pub content: String,
}

impl Message {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: Role::System,
            content: content.into(),
        }
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            content: content.into(),
        }
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: Role::Assistant,
            content: content.into(),
        }
    }
}

#[async_trait]
pub trait LlmBackend: Send + Sync {
    async fn complete(&self, messages: Vec<Message>) -> anyhow::Result<String>;
    fn model_id(&self) -> &str;
}

pub mod ollama;
pub use ollama::OllamaBackend;
pub mod claude;
pub use claude::ClaudeBackend;

#[cfg(test)]
pub struct MockLlmBackend {
    pub response: String,
}

#[cfg(test)]
#[async_trait]
impl LlmBackend for MockLlmBackend {
    async fn complete(&self, _messages: Vec<Message>) -> anyhow::Result<String> {
        Ok(self.response.clone())
    }

    fn model_id(&self) -> &str {
        "mock-model"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_backend_returns_configured_response() {
        let backend = MockLlmBackend {
            response: "[]".to_string(),
        };
        let result = backend
            .complete(vec![Message::user("scan this")])
            .await
            .unwrap();
        assert_eq!(result, "[]");
    }
}
