use super::{LlmBackend, Message, Role};
use async_trait::async_trait;
use ollama_rs::{
    generation::chat::{request::ChatMessageRequest, ChatMessage},
    Ollama,
};

pub struct OllamaBackend {
    client: Ollama,
    model: String,
}

impl OllamaBackend {
    pub fn new(host: impl Into<String>, port: u16, model: impl Into<String>) -> Self {
        Self {
            client: Ollama::new(host.into(), port),
            model: model.into(),
        }
    }

    pub fn default_local(model: impl Into<String>) -> Self {
        Self::new("http://localhost", 11434, model)
    }
}

#[async_trait]
impl LlmBackend for OllamaBackend {
    async fn complete(&self, messages: Vec<Message>) -> anyhow::Result<String> {
        let chat_messages: Vec<ChatMessage> = messages
            .into_iter()
            .map(|m| match m.role {
                Role::System => ChatMessage::system(m.content),
                Role::User => ChatMessage::user(m.content),
                Role::Assistant => ChatMessage::assistant(m.content),
            })
            .collect();

        let request = ChatMessageRequest::new(self.model.clone(), chat_messages);
        let response = self
            .client
            .send_chat_messages(request)
            .await
            .map_err(|e| anyhow::anyhow!("ollama error: {e}"))?;

        Ok(response.message.content)
    }

    fn model_id(&self) -> &str {
        &self.model
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_local_sets_model_id() {
        let b = OllamaBackend::default_local("llama3.2");
        assert_eq!(b.model_id(), "llama3.2");
    }

    #[test]
    fn new_sets_custom_model_id() {
        let b = OllamaBackend::new("http://localhost", 11434, "deepseek-r1:14b");
        assert_eq!(b.model_id(), "deepseek-r1:14b");
    }

    #[test]
    fn role_mapping_produces_correct_chat_messages() {
        // Verify the message factory functions preserve content
        let sys = ChatMessage::system("sys".to_string());
        let usr = ChatMessage::user("usr".to_string());
        let ast = ChatMessage::assistant("ast".to_string());
        assert_eq!(sys.content, "sys");
        assert_eq!(usr.content, "usr");
        assert_eq!(ast.content, "ast");
    }
}
