use super::finding::Finding;
use crate::config::Config;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, path::PathBuf, sync::Arc, time::Duration};
use uuid::Uuid;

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

    /// Returns a new list containing only tools allowed by BOTH self and other.
    /// Use this to narrow child agent permissions — never expand them.
    pub fn intersect(&self, other: &ToolAllowList) -> ToolAllowList {
        ToolAllowList {
            tools: self.tools.intersection(&other.tools).cloned().collect(),
        }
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
    pub skipped: Vec<(PathBuf, String)>, // (path, reason)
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

    #[test]
    fn intersect_narrows_to_common_tools() {
        let parent = ToolAllowList::scan_and_write(); // FileRead, FileList, Grep, FileWrite
        let child_request = ToolAllowList::readonly(); // FileRead, FileList, Grep
        let effective = parent.intersect(&child_request);
        assert!(effective.allows(&ToolKind::FileRead));
        assert!(effective.allows(&ToolKind::FileList));
        assert!(!effective.allows(&ToolKind::FileWrite)); // not in child_request
        assert!(!effective.allows(&ToolKind::ShellExec));
    }

    #[test]
    fn intersect_prevents_permission_expansion() {
        let restricted = ToolAllowList::readonly();
        let greedy = ToolAllowList {
            tools: [ToolKind::FileRead, ToolKind::ShellExec]
                .into_iter()
                .collect(),
        };
        // Even if child asks for ShellExec, parent intersection prevents it
        let effective = restricted.intersect(&greedy);
        assert!(!effective.allows(&ToolKind::ShellExec));
        assert!(effective.allows(&ToolKind::FileRead));
    }
}
