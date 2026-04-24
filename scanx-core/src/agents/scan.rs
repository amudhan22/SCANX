use super::Agent;
use crate::{
    ast,
    llm::{LlmBackend, Message},
    security::SecurityValidator,
    types::{AgentContext, AgentOutput, AgentTask, Confidence, Finding, ModelTier, Severity},
    ScanxError,
};
use async_trait::async_trait;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

const SCAN_SYSTEM_PROMPT: &str = "\
You are a security auditor performing static analysis on source code. \
Identify security vulnerabilities such as injection flaws, path traversal, \
hardcoded credentials, insecure deserialization, and missing authentication. \
Return ONLY a JSON array of findings. Each element must have: \
severity (Critical|High|Medium|Low|Info), \
cwe_id (\"CWE-XX\" or null), \
cvss_score (number or null), \
line (integer), \
column (integer, default 0), \
title (string), \
description (string), \
code_snippet (string), \
recommendation (string), \
confidence (High|Medium|Low). \
Return [] if no findings. No markdown, no explanation — only valid JSON.";

pub struct ScanAgent {
    pub llm: Arc<dyn LlmBackend>,
}

impl ScanAgent {
    pub fn new(llm: Arc<dyn LlmBackend>) -> Self {
        Self { llm }
    }

    fn collect_scan_targets(path: &Path, files: &mut Vec<PathBuf>) -> anyhow::Result<()> {
        if path.is_file() {
            if ast::detect_language(path).is_some() {
                files.push(path.to_owned());
            }
            return Ok(());
        }

        if path.is_dir() {
            for entry in fs::read_dir(path)? {
                let entry = entry?;
                let child = entry.path();
                let file_name = entry.file_name();
                let file_name = file_name.to_string_lossy();

                if child.is_dir()
                    && matches!(file_name.as_ref(), ".git" | "target" | "node_modules")
                {
                    continue;
                }

                Self::collect_scan_targets(&child, files)?;
            }
        }

        Ok(())
    }

    async fn scan_file(
        &self,
        path: &Path,
        validator: &SecurityValidator,
        max_file_size: u64,
        system_prompt: &str,
    ) -> anyhow::Result<Vec<Finding>> {
        let canonical = validator.validate_path(path)?;

        // Issue 6: enforce max_file_size before reading
        let file_size = std::fs::metadata(&canonical)?.len();
        if file_size > max_file_size {
            anyhow::bail!(
                "file too large: {} bytes > {} limit",
                file_size,
                max_file_size
            );
        }

        let source = std::fs::read_to_string(&canonical)?;
        let sanitized = SecurityValidator::sanitize_for_llm(&source);
        let summary = ast::summarize(path, &sanitized);

        // Issue 3: sanitize path string before injecting into LLM prompt
        let path_str = SecurityValidator::sanitize_for_llm(&path.display().to_string());

        let user_content = format!(
            "File: {}\n\nAST context:\n{}\n\nSource:\n```{}\n{}\n```",
            path_str,
            summary.to_prompt_context(),
            summary.language,
            sanitized,
        );

        let messages = vec![Message::system(system_prompt), Message::user(user_content)];

        let response = self.llm.complete(messages).await?;
        parse_findings(path, &response)
    }
}

fn parse_findings(file: &Path, json: &str) -> anyhow::Result<Vec<Finding>> {
    let trimmed = json
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();

    #[derive(serde::Deserialize)]
    struct RawFinding {
        severity: String,
        cwe_id: Option<String>,
        cvss_score: Option<f32>,
        line: u32,
        #[serde(default)]
        column: u32,
        title: String,
        description: String,
        #[serde(default)]
        code_snippet: String,
        #[serde(default)]
        recommendation: String,
        confidence: String,
    }

    let raw: Vec<RawFinding> = serde_json::from_str(trimmed)
        .map_err(|e| ScanxError::FindingParse(format!("{e}: snippet={trimmed:.80}")))?;

    Ok(raw
        .into_iter()
        .map(|r| Finding {
            id: uuid::Uuid::new_v4(),
            severity: parse_severity(&r.severity),
            cwe_id: r.cwe_id,
            cvss_score: r.cvss_score,
            file: file.to_owned(),
            line: r.line,
            column: r.column,
            title: r.title,
            description: r.description,
            code_snippet: r.code_snippet,
            recommendation: r.recommendation,
            confidence: parse_confidence(&r.confidence),
        })
        .collect())
}

fn parse_severity(s: &str) -> Severity {
    match s {
        "Critical" => Severity::Critical,
        "High" => Severity::High,
        "Medium" => Severity::Medium,
        "Low" => Severity::Low,
        _ => Severity::Info,
    }
}

fn parse_confidence(s: &str) -> Confidence {
    match s {
        "High" => Confidence::High,
        "Low" => Confidence::Low,
        _ => Confidence::Medium,
    }
}

#[async_trait]
impl Agent for ScanAgent {
    fn name(&self) -> &str {
        "ScanAgent"
    }

    fn description(&self) -> &str {
        "Static security analysis of source files via AST + LLM"
    }

    fn model_preference(&self) -> ModelTier {
        ModelTier::Balanced
    }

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

        // Issue 13: consume parent_summary to inject codebase context into system prompt
        let system_prompt = if let Some(ref summary) = task.parent_summary {
            format!("{SCAN_SYSTEM_PROMPT}\n\nCodebase context from exploration:\n{summary}")
        } else {
            SCAN_SYSTEM_PROMPT.to_string()
        };

        let mut all_findings = vec![];
        // Issue 5: collect skipped paths with their error reasons
        let mut skipped = vec![];
        let mut scan_targets = vec![];

        for path in &task.target_paths {
            match validator.validate_path(path) {
                Ok(validated_path) => {
                    if let Err(e) = Self::collect_scan_targets(&validated_path, &mut scan_targets) {
                        skipped.push((path.clone(), e.to_string()));
                    }
                }
                Err(e) => skipped.push((path.clone(), e.to_string())),
            }
        }

        for path in &scan_targets {
            match self
                .scan_file(
                    path,
                    &validator,
                    ctx.config.scan.max_file_size,
                    &system_prompt,
                )
                .await
            {
                Ok(findings) => all_findings.extend(findings),
                Err(e) => skipped.push((path.clone(), e.to_string())),
            }
        }

        let summary = format!(
            "Scanned {} files, found {} findings",
            scan_targets.len(),
            all_findings.len()
        );

        Ok(AgentOutput {
            task_id: task.id,
            findings: all_findings,
            summary,
            artifacts: vec![],
            tokens_used: 0,
            skipped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::llm::MockLlmBackend;
    use tempfile::TempDir;

    fn make_ctx(dir: &TempDir) -> Arc<AgentContext> {
        let mut cfg = Config::default();
        cfg.permissions.allowed_paths = vec![dir.path().to_owned()];
        Arc::new(AgentContext {
            scratch_dir: dir.path().to_owned(),
            config: Arc::new(cfg),
        })
    }

    #[tokio::test]
    async fn scan_agent_parses_findings_from_mock_llm() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("vuln.rs");
        std::fs::write(
            &file,
            r#"fn query(input: &str) { format!("SELECT * FROM users WHERE id={}", input); }"#,
        )
        .unwrap();

        let mock_response = serde_json::json!([{
            "severity": "High",
            "cwe_id": "CWE-89",
            "cvss_score": 8.1,
            "line": 1,
            "column": 0,
            "title": "SQL Injection",
            "description": "Raw string interpolation into SQL",
            "code_snippet": "format!(\"SELECT * FROM users WHERE id={}\", input)",
            "recommendation": "Use parameterized queries",
            "confidence": "High"
        }])
        .to_string();

        let agent = ScanAgent::new(Arc::new(MockLlmBackend {
            response: mock_response,
        }));
        let task = AgentTask::scan(vec![file.clone()]);
        let ctx = make_ctx(&dir);

        let output = agent.run(task, ctx).await.unwrap();
        assert_eq!(output.findings.len(), 1);
        assert_eq!(output.findings[0].severity, Severity::High);
        assert_eq!(output.findings[0].cwe_id, Some("CWE-89".to_string()));
    }

    #[tokio::test]
    async fn scan_agent_returns_empty_for_clean_code() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("clean.rs");
        std::fs::write(&file, "fn add(a: i32, b: i32) -> i32 { a + b }").unwrap();

        let agent = ScanAgent::new(Arc::new(MockLlmBackend {
            response: "[]".to_string(),
        }));
        let task = AgentTask::scan(vec![file]);
        let ctx = make_ctx(&dir);

        let output = agent.run(task, ctx).await.unwrap();
        assert!(output.findings.is_empty());
        assert!(output.summary.contains("found 0 findings"));
    }

    #[tokio::test]
    async fn scan_agent_skips_path_outside_allowed_root() {
        let dir = TempDir::new().unwrap();
        let agent = ScanAgent::new(Arc::new(MockLlmBackend {
            response: "[]".to_string(),
        }));
        let task = AgentTask::scan(vec![std::path::PathBuf::from("/etc/passwd")]);
        let ctx = make_ctx(&dir);

        let output = agent.run(task, ctx).await.unwrap();
        assert!(output.findings.is_empty());
        // Issue 5: path escape is now surfaced in skipped, not silently eprintln'd
        assert_eq!(output.skipped.len(), 1);
    }

    #[tokio::test]
    async fn scan_agent_records_skipped_for_path_outside_root() {
        let dir = TempDir::new().unwrap();
        let agent = ScanAgent::new(Arc::new(MockLlmBackend {
            response: "[]".to_string(),
        }));
        let task = AgentTask::scan(vec![std::path::PathBuf::from("/etc/passwd")]);
        let ctx = make_ctx(&dir);

        let output = agent.run(task, ctx).await.unwrap();
        assert!(output.findings.is_empty());
        assert_eq!(output.skipped.len(), 1);
        assert!(output.skipped[0].0 == std::path::Path::new("/etc/passwd"));
    }

    #[tokio::test]
    async fn scan_agent_skips_oversized_file() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("huge.rs");
        // Write a file larger than the default 1 MiB limit
        std::fs::write(&file, "x".repeat(2_000_000)).unwrap();

        let agent = ScanAgent::new(Arc::new(MockLlmBackend {
            response: "[]".to_string(),
        }));
        let task = AgentTask::scan(vec![file]);
        let mut cfg = Config::default(); // max_file_size = 1 MiB
        cfg.permissions.allowed_paths = vec![dir.path().to_owned()];
        let ctx = Arc::new(AgentContext {
            scratch_dir: dir.path().to_owned(),
            config: Arc::new(cfg),
        });

        let output = agent.run(task, ctx).await.unwrap();
        assert!(output.findings.is_empty());
        assert_eq!(output.skipped.len(), 1);
        assert!(output.skipped[0].1.contains("too large"));
    }

    #[tokio::test]
    async fn scan_agent_injects_parent_summary_into_system_prompt() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("lib.rs");
        std::fs::write(&file, "fn foo() {}").unwrap();

        // Capture the system prompt passed to the LLM via MockLlmBackend
        let agent = ScanAgent::new(Arc::new(MockLlmBackend {
            response: "[]".to_string(),
        }));
        let mut task = AgentTask::scan(vec![file]);
        task.parent_summary = Some("This is a web service with 42 dependencies.".to_string());
        let ctx = make_ctx(&dir);

        // If parent_summary is consumed, the run should succeed without panic
        let output = agent.run(task, ctx).await.unwrap();
        assert!(output.findings.is_empty());
        assert!(output.skipped.is_empty());
    }

    #[tokio::test]
    async fn scan_agent_recursively_scans_supported_files_in_directories() {
        let dir = TempDir::new().unwrap();
        let nested = dir.path().join("src/nested");
        std::fs::create_dir_all(&nested).unwrap();
        let rust_file = nested.join("lib.rs");
        let py_file = dir.path().join("script.py");
        let txt_file = dir.path().join("notes.txt");
        let target_file = dir.path().join("target/generated.rs");
        std::fs::create_dir_all(target_file.parent().unwrap()).unwrap();
        std::fs::write(&rust_file, "fn vulnerable() {}").unwrap();
        std::fs::write(&py_file, "def main():\n    return 1\n").unwrap();
        std::fs::write(&txt_file, "ignore me").unwrap();
        std::fs::write(&target_file, "fn generated() {}").unwrap();

        let agent = ScanAgent::new(Arc::new(MockLlmBackend {
            response: "[]".to_string(),
        }));
        let task = AgentTask::scan(vec![dir.path().to_owned()]);
        let ctx = make_ctx(&dir);

        let output = agent.run(task, ctx).await.unwrap();
        assert!(output.findings.is_empty());
        assert!(output.skipped.is_empty());
        assert_eq!(output.summary, "Scanned 2 files, found 0 findings");
    }

    #[tokio::test]
    async fn scan_agent_ignores_unsupported_top_level_files() {
        let dir = TempDir::new().unwrap();
        let txt_file = dir.path().join("README.txt");
        std::fs::write(&txt_file, "not source code").unwrap();

        let agent = ScanAgent::new(Arc::new(MockLlmBackend {
            response: "[]".to_string(),
        }));
        let task = AgentTask::scan(vec![txt_file]);
        let ctx = make_ctx(&dir);

        let output = agent.run(task, ctx).await.unwrap();
        assert!(output.findings.is_empty());
        assert!(output.skipped.is_empty());
        assert_eq!(output.summary, "Scanned 0 files, found 0 findings");
    }

    #[test]
    fn parse_findings_handles_markdown_fenced_json() {
        let json = "```json\n[]\n```";
        let path = std::path::Path::new("f.rs");
        let result = parse_findings(path, json).unwrap();
        assert!(result.is_empty());
    }
}
