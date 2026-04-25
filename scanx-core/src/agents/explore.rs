use super::Agent;
use crate::{
    ast,
    security::SecurityValidator,
    types::{AgentContext, AgentOutput, AgentTask, CodebaseMap, FileEntry, LanguageStat, ModelTier},
};
use async_trait::async_trait;
use ignore::WalkBuilder;
use std::{collections::HashMap, sync::Arc};

pub struct ExploreAgent;

impl ExploreAgent {
    pub fn new() -> Self { Self }
}

impl Default for ExploreAgent {
    fn default() -> Self { Self::new() }
}

fn extract_dependencies(root: &std::path::Path) -> Vec<String> {
    use std::collections::HashSet;
    let mut seen: HashSet<String> = HashSet::new();
    let mut deps: Vec<String> = vec![];

    let cargo_toml = root.join("Cargo.toml");
    if let Ok(content) = std::fs::read_to_string(&cargo_toml) {
        if let Ok(value) = content.parse::<toml::Value>() {
            // Collect from [dependencies], [dev-dependencies], [build-dependencies]
            for section in &["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(table) = value.get(*section).and_then(|v| v.as_table()) {
                    for key in table.keys() {
                        if seen.insert(key.clone()) {
                            deps.push(key.clone());
                        }
                    }
                }
            }
        }
    }

    let pkg_json = root.join("package.json");
    if let Ok(content) = std::fs::read_to_string(&pkg_json) {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&content) {
            // Collect from dependencies and devDependencies
            for section in &["dependencies", "devDependencies"] {
                for key in value
                    .get(*section)
                    .and_then(|v| v.as_object())
                    .into_iter()
                    .flat_map(|obj| obj.keys())
                {
                    if seen.insert(key.clone()) {
                        deps.push(key.clone());
                    }
                }
            }
        }
    }

    deps
}

#[async_trait]
impl Agent for ExploreAgent {
    fn name(&self) -> &str { "ExploreAgent" }
    fn description(&self) -> &str { "Read-only filesystem exploration producing a CodebaseMap" }
    fn model_preference(&self) -> ModelTier { ModelTier::Fast }

    async fn run(&self, task: AgentTask, ctx: Arc<AgentContext>) -> anyhow::Result<AgentOutput> {
        let allowed_roots: Vec<std::path::PathBuf> = ctx
            .config
            .permissions
            .allowed_paths
            .iter()
            .map(|p| {
                if p.is_absolute() {
                    p.clone()
                } else {
                    std::env::current_dir().unwrap_or_default().join(p)
                }
            })
            .collect();
        let validator = SecurityValidator::new(allowed_roots)?;

        let root = task
            .target_paths
            .into_iter()
            .next()
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());

        // validate_path canonicalizes + checks containment (CVE-2025-68145)
        let canonical_root = validator.validate_path(&root)?;

        let mut files: Vec<FileEntry> = vec![];
        let mut skipped = vec![];
        let mut lang_counts: HashMap<String, (usize, u64)> = HashMap::new();

        for entry in WalkBuilder::new(&canonical_root)
            .hidden(false)
            .git_ignore(true)
            .follow_links(false)
            .build()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|ft| ft.is_file()).unwrap_or(false))
            .filter(|e| {
                !e.path().components().any(|c| {
                    matches!(
                        c.as_os_str().to_str().unwrap_or(""),
                        "target" | "node_modules" | ".git"
                    )
                })
            })
        {
            let path = entry.path().to_owned();

            // Re-validate each individual file path to catch symlinks that resolve
            // outside the allowed root (CVE-2025-68145 symlink bypass).
            let path = match validator.validate_path(&path) {
                Ok(p) => p,
                Err(e) => {
                    skipped.push((path, e.to_string()));
                    continue;
                }
            };

            let meta = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    skipped.push((path, e.to_string()));
                    continue;
                }
            };

            if meta.len() > ctx.config.scan.max_file_size {
                skipped.push((path, format!("file too large: {} bytes", meta.len())));
                continue;
            }

            if let Some((lang_name, _)) = ast::detect_language(&path) {
                let stat = lang_counts.entry(lang_name.to_string()).or_insert((0, 0));
                stat.0 += 1;
                stat.1 += meta.len();

                files.push(FileEntry {
                    path,
                    language: lang_name.to_string(),
                    size_bytes: meta.len(),
                });
            }
        }

        let dependencies = extract_dependencies(&canonical_root);

        let mut language_stats: Vec<LanguageStat> = lang_counts
            .into_iter()
            .map(|(language, (file_count, total_bytes))| LanguageStat {
                language,
                file_count,
                total_bytes,
            })
            .collect();
        language_stats.sort_by(|a, b| b.file_count.cmp(&a.file_count));

        let scanned_bytes: u64 = files.iter().map(|f| f.size_bytes).sum();

        let map = CodebaseMap {
            root: canonical_root.clone(),
            files,
            language_stats,
            dependencies,
            scanned_bytes,
        };

        let summary = map.to_summary_string();

        let artifact_path = ctx
            .scratch_dir
            .join(format!("codebase_map_{}.json", task.id));
        std::fs::write(&artifact_path, serde_json::to_string_pretty(&map)?)?;

        Ok(AgentOutput {
            task_id: task.id,
            findings: vec![],
            summary,
            artifacts: vec![artifact_path],
            tokens_used: 0,
            skipped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::Config, types::{AgentTask, ToolAllowList}};
    use std::{path::PathBuf, sync::Arc};
    use tempfile::TempDir;

    fn make_ctx(dir: &TempDir) -> Arc<AgentContext> {
        let mut cfg = Config::default();
        cfg.permissions.allowed_paths = vec![dir.path().to_owned()];
        Arc::new(AgentContext {
            scratch_dir: dir.path().to_owned(),
            config: Arc::new(cfg),
        })
    }

    fn explore_task(paths: Vec<PathBuf>) -> AgentTask {
        AgentTask {
            id: uuid::Uuid::new_v4(),
            instruction: "Map codebase".into(),
            allowed_tools: ToolAllowList::readonly(),
            target_paths: paths,
            parent_summary: None,
            timeout: std::time::Duration::from_secs(30),
        }
    }

    #[tokio::test]
    async fn explore_agent_discovers_rust_files() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("main.rs"), "fn main() {}").unwrap();
        std::fs::write(dir.path().join("lib.rs"), "pub fn foo() {}").unwrap();
        std::fs::write(dir.path().join("README.md"), "docs").unwrap();

        let agent = ExploreAgent::new();
        let task = explore_task(vec![dir.path().to_owned()]);
        let ctx = make_ctx(&dir);

        let output = agent.run(task, ctx).await.unwrap();

        let artifact = &output.artifacts[0];
        let map: CodebaseMap = serde_json::from_str(&std::fs::read_to_string(artifact).unwrap()).unwrap();

        assert_eq!(map.files.len(), 2, "should discover 2 Rust files, not the .md");
        assert!(map.files.iter().all(|f| f.language == "rust"));
    }

    #[tokio::test]
    async fn explore_agent_skips_oversized_files() {
        let dir = TempDir::new().unwrap();
        let big = dir.path().join("big.rs");
        std::fs::write(&big, "x".repeat(2_000_000)).unwrap();
        std::fs::write(dir.path().join("small.rs"), "fn ok() {}").unwrap();

        let agent = ExploreAgent::new();
        let task = explore_task(vec![dir.path().to_owned()]);
        let ctx = make_ctx(&dir);

        let output = agent.run(task, ctx).await.unwrap();
        let map: CodebaseMap =
            serde_json::from_str(&std::fs::read_to_string(&output.artifacts[0]).unwrap()).unwrap();

        assert_eq!(map.files.len(), 1, "big.rs should be skipped");
        assert_eq!(output.skipped.len(), 1);
        assert!(output.skipped[0].1.contains("too large"));
    }

    #[tokio::test]
    async fn explore_agent_rejects_path_outside_allowed_root() {
        let dir = TempDir::new().unwrap();
        let agent = ExploreAgent::new();
        let task = explore_task(vec![PathBuf::from("/etc")]);
        let ctx = make_ctx(&dir);

        let result = agent.run(task, ctx).await;
        assert!(result.is_err(), "should error on path outside allowed root");
    }

    #[tokio::test]
    async fn explore_agent_writes_artifact_json() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("src.rs"), "fn f() {}").unwrap();

        let agent = ExploreAgent::new();
        let task = explore_task(vec![dir.path().to_owned()]);
        let ctx = make_ctx(&dir);

        let output = agent.run(task, ctx).await.unwrap();
        assert_eq!(output.artifacts.len(), 1);
        assert!(output.artifacts[0].exists());
        let content = std::fs::read_to_string(&output.artifacts[0]).unwrap();
        let _: CodebaseMap = serde_json::from_str(&content).expect("artifact must be valid JSON CodebaseMap");
    }

    #[tokio::test]
    async fn explore_agent_extracts_cargo_dependencies() {
        let dir = TempDir::new().unwrap();
        let cargo_toml = r#"
[package]
name = "myapp"
version = "0.1.0"

[dependencies]
serde = "1"
tokio = "1"
"#;
        std::fs::write(dir.path().join("Cargo.toml"), cargo_toml).unwrap();
        std::fs::write(dir.path().join("main.rs"), "fn main() {}").unwrap();

        let agent = ExploreAgent::new();
        let task = explore_task(vec![dir.path().to_owned()]);
        let ctx = make_ctx(&dir);

        let output = agent.run(task, ctx).await.unwrap();
        let map: CodebaseMap =
            serde_json::from_str(&std::fs::read_to_string(&output.artifacts[0]).unwrap()).unwrap();

        assert!(map.dependencies.contains(&"serde".to_string()));
        assert!(map.dependencies.contains(&"tokio".to_string()));
    }

    #[test]
    fn extract_dependencies_from_cargo_toml() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[dependencies]\nanyhow = \"1\"\nthiserror = \"1\"\n",
        )
        .unwrap();
        let deps = extract_dependencies(dir.path());
        assert!(deps.contains(&"anyhow".to_string()));
        assert!(deps.contains(&"thiserror".to_string()));
    }

    #[tokio::test]
    async fn explore_agent_language_stats_sorted_by_file_count_desc() {
        let dir = TempDir::new().unwrap();

        // 3 Rust files and 1 Python file — rust must appear first in language_stats
        std::fs::write(dir.path().join("main.rs"), "fn main() {}").unwrap();
        std::fs::write(dir.path().join("lib.rs"), "pub fn foo() {}").unwrap();
        std::fs::write(dir.path().join("util.rs"), "pub fn bar() {}").unwrap();
        std::fs::write(dir.path().join("script.py"), "print('hello')").unwrap();

        let agent = ExploreAgent::new();
        let task = explore_task(vec![dir.path().to_owned()]);
        let ctx = make_ctx(&dir);

        let output = agent.run(task, ctx).await.unwrap();
        let map: CodebaseMap =
            serde_json::from_str(&std::fs::read_to_string(&output.artifacts[0]).unwrap()).unwrap();

        assert!(
            !map.language_stats.is_empty(),
            "language_stats must not be empty"
        );
        assert_eq!(
            map.language_stats[0].language, "rust",
            "rust (3 files) must sort before python (1 file)"
        );
    }
}
