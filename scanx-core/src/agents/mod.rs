use crate::types::{AgentContext, AgentOutput, AgentTask, ModelTier};
use async_trait::async_trait;
use std::sync::Arc;

#[async_trait]
pub trait Agent: Send + Sync {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn model_preference(&self) -> ModelTier;
    async fn run(&self, task: AgentTask, ctx: Arc<AgentContext>) -> anyhow::Result<AgentOutput>;
}

pub mod explore;
pub mod scan;

pub use explore::ExploreAgent;
pub use scan::ScanAgent;
