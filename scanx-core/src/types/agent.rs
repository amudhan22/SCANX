use std::{collections::HashSet, path::PathBuf, sync::Arc, time::Duration};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use crate::config::Config;
use super::finding::Finding;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolKind {
    FileRead,
    FileWrite,
    FileList,
    Grep,
    ShellExec,
    CveSearch,
    HttpFetch,
    CacheRead,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolAllowList {
    tools: HashSet<ToolKind>,
}

impl ToolAllowList {
    pub fn readonly() -> Self {
        Self {
            tools: [ToolKind::FileRead, ToolKind::FileList, ToolKind::Grep]
                .into_iter()
                .collect(),
        }
    }

    pub fn scan_and_write() -> Self {
        Self {
            tools: [
                ToolKind::FileRead,
                ToolKind::FileList,
                ToolKind::Grep,
                ToolKind::FileWrite,
            ]
            .into_iter()
            .collect(),
        }
    }

    pub fn allows(&self, tool: &ToolKind) -> bool {
        self.tools.contains(tool)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ModelTier {
    Heavy,
    Balanced,
    Fast,
}

#[derive(Debug, Clone)]
pub struct AgentTask {
    pub id: Uuid,
    pub instruction: String,
    pub allowed_tools: ToolAllowList,
    pub target_paths: Vec<PathBuf>,
    pub parent_summary: Option<String>,
    pub timeout: Duration,
}

impl AgentTask {
    pub fn scan(paths: Vec<PathBuf>) -> Self {
        Self {
            id: Uuid::new_v4(),
            instruction: "Perform static security analysis on the target files.".into(),
            allowed_tools: ToolAllowList::scan_and_write(),
            target_paths: paths,
            parent_summary: None,
            timeout: Duration::from_secs(300),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AgentOutput {
    pub task_id: Uuid,
    pub findings: Vec<Finding>,
    pub summary: String,
    pub artifacts: Vec<PathBuf>,
    pub tokens_used: u32,
}

pub struct AgentContext {
    pub scratch_dir: PathBuf,
    pub config: Arc<Config>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_allow_list_readonly_denies_write() {
        let list = ToolAllowList::readonly();
        assert!(list.allows(&ToolKind::FileRead));
        assert!(!list.allows(&ToolKind::FileWrite));
        assert!(!list.allows(&ToolKind::ShellExec));
    }

    #[test]
    fn tool_allow_list_scan_and_write_allows_write() {
        let list = ToolAllowList::scan_and_write();
        assert!(list.allows(&ToolKind::FileWrite));
        assert!(!list.allows(&ToolKind::ShellExec));
    }
}
