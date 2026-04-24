use async_trait::async_trait;
use std::sync::Arc;
use crate::types::{AgentTask, AgentOutput, ModelTier, AgentContext};

#[async_trait]
pub trait Agent: Send + Sync {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn model_preference(&self) -> ModelTier;
    async fn run(&self, task: AgentTask, ctx: Arc<AgentContext>) -> anyhow::Result<AgentOutput>;
}

pub mod scan;
pub use scan::ScanAgent;
