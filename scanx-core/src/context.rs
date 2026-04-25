use crate::llm::{LlmBackend, Message, Role};

pub struct ContextBudget {
    pub total_tokens: u32,
    pub system_reserve: u32,
    pub parent_summary_reserve: u32,
    pub output_reserve: u32,
}

impl ContextBudget {
    pub fn scan_agent() -> Self {
        Self {
            total_tokens: 128_000,
            system_reserve: 5_000,
            parent_summary_reserve: 2_000,
            output_reserve: 8_000,
        }
    }

    pub fn content_budget(&self) -> u32 {
        self.total_tokens
            .saturating_sub(self.system_reserve)
            .saturating_sub(self.parent_summary_reserve)
            .saturating_sub(self.output_reserve)
    }

    pub fn compaction_threshold(&self) -> u32 {
        self.total_tokens * 3 / 4
    }
}

pub struct ContextManager {
    pub budget: ContextBudget,
    used_tokens: u32,
}

impl ContextManager {
    pub fn new(budget: ContextBudget) -> Self {
        Self { budget, used_tokens: 0 }
    }

    pub fn tokens_used(&self) -> u32 {
        self.used_tokens
    }

    pub fn count_tokens(messages: &[Message]) -> u32 {
        messages
            .iter()
            .map(|m| (m.content.len() as u32 / 4).max(1))
            .sum()
    }

    pub fn track(&mut self, messages: &[Message]) {
        self.used_tokens = Self::count_tokens(messages);
    }

    /// Returns true if compaction was performed.
    /// Summarizes the oldest 50% of non-system messages and replaces them
    /// with a single synthetic system message. No-ops if under threshold
    /// or if the conversation is too short to compact (< 4 non-system msgs).
    pub async fn maybe_compact(
        &mut self,
        messages: &mut Vec<Message>,
        llm: &dyn LlmBackend,
    ) -> anyhow::Result<bool> {
        self.track(messages);
        if self.used_tokens < self.budget.compaction_threshold() {
            return Ok(false);
        }

        let non_system_indices: Vec<usize> = messages
            .iter()
            .enumerate()
            .filter_map(|(idx, message)| (message.role != Role::System).then_some(idx))
            .collect();
        if non_system_indices.len() < 4 {
            return Ok(false);
        }

        let compact_count = non_system_indices.len() / 2;
        if compact_count == 0 {
            return Ok(false);
        }

        let compacted_indices: std::collections::HashSet<usize> =
            non_system_indices.iter().copied().take(compact_count).collect();
        let summary_input = non_system_indices
            .iter()
            .copied()
            .take(compact_count)
            .map(|idx| {
                let message = &messages[idx];
                let role = match message.role {
                    Role::System => "system",
                    Role::User => "user",
                    Role::Assistant => "assistant",
                };
                format!("{role}: {}", message.content)
            })
            .collect::<Vec<_>>()
            .join("\n\n");

        let summary = llm
            .complete(vec![
                Message::system(
                    "Summarize the conversation history faithfully and compactly. Preserve decisions, findings, unresolved questions, and file-specific context.",
                ),
                Message::user(summary_input),
            ])
            .await?;

        let insert_at = *non_system_indices
            .first()
            .expect("non-system message list is non-empty after length check");
        let mut compacted_messages =
            Vec::with_capacity(messages.len() - compact_count + 1);

        for (idx, message) in messages.iter().enumerate() {
            if idx == insert_at {
                compacted_messages.push(Message::system(format!(
                    "Compacted conversation summary:\n{}",
                    summary
                )));
            }
            if !compacted_indices.contains(&idx) {
                compacted_messages.push(message.clone());
            }
        }

        *messages = compacted_messages;
        self.track(messages);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::MockLlmBackend;

    fn make_msgs(n: usize) -> Vec<Message> {
        (0..n)
            .map(|i| {
                if i % 2 == 0 {
                    Message::user("a".repeat(400))
                } else {
                    Message::assistant("b".repeat(400))
                }
            })
            .collect()
    }

    #[test]
    fn content_budget_excludes_reserves() {
        let b = ContextBudget::scan_agent();
        assert_eq!(b.content_budget(), 128_000 - 5_000 - 2_000 - 8_000);
    }

    #[test]
    fn compaction_threshold_is_75_percent() {
        let b = ContextBudget::scan_agent();
        assert_eq!(b.compaction_threshold(), 96_000);
    }

    #[test]
    fn count_tokens_approximates_length_div_4() {
        let msgs = vec![Message::user("a".repeat(400))];
        assert_eq!(ContextManager::count_tokens(&msgs), 100);
    }

    #[test]
    fn track_updates_used_tokens() {
        let mut cm = ContextManager::new(ContextBudget::scan_agent());
        let msgs = vec![Message::user("a".repeat(400))];
        cm.track(&msgs);
        assert_eq!(cm.tokens_used(), 100);
    }

    #[tokio::test]
    async fn maybe_compact_no_op_under_threshold() {
        let mut cm = ContextManager::new(ContextBudget::scan_agent());
        let mut msgs = vec![Message::user("hello")];
        let llm = MockLlmBackend { response: "summary".into() };
        let compacted = cm.maybe_compact(&mut msgs, &llm).await.unwrap();
        assert!(!compacted);
        assert_eq!(msgs.len(), 1);
    }

    #[tokio::test]
    async fn maybe_compact_compacts_when_over_threshold() {
        let mut cm = ContextManager::new(ContextBudget {
            total_tokens: 100,
            system_reserve: 0,
            parent_summary_reserve: 0,
            output_reserve: 0,
        });
        // 8 messages × 400 chars / 4 = 800 tokens >> threshold of 75
        let mut msgs = make_msgs(8);
        let llm = MockLlmBackend { response: "compacted summary".into() };
        let compacted = cm.maybe_compact(&mut msgs, &llm).await.unwrap();
        assert!(compacted, "should have compacted");
        // compact oldest 4 of 8 conv msgs → 1 synthetic system + 4 remaining = 5
        assert_eq!(msgs.len(), 5, "expected 1 system summary + 4 remaining conv msgs");
        assert!(msgs[0].content.contains("compacted summary"));
        assert_eq!(msgs[0].role, Role::System);
    }

    #[tokio::test]
    async fn maybe_compact_no_op_when_too_few_conv_msgs() {
        let mut cm = ContextManager::new(ContextBudget {
            total_tokens: 1,
            system_reserve: 0,
            parent_summary_reserve: 0,
            output_reserve: 0,
        });
        let mut msgs = vec![
            Message::user("msg1"),
            Message::assistant("msg2"),
        ];
        let llm = MockLlmBackend { response: "summary".into() };
        let compacted = cm.maybe_compact(&mut msgs, &llm).await.unwrap();
        assert!(!compacted);
        assert_eq!(msgs.len(), 2);
    }
}
