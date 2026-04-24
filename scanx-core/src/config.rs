use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum LlmProvider {
    Ollama,
    Claude,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmConfig {
    #[serde(default = "default_provider")]
    pub provider: LlmProvider,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default = "default_ollama_url")]
    pub base_url: String,
    pub api_key: Option<String>,
}

fn default_ollama_url() -> String {
    "http://localhost:11434".to_string()
}

fn default_provider() -> LlmProvider {
    LlmProvider::Ollama
}

fn default_model() -> String {
    "llama3.2".to_string()
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            provider: default_provider(),
            model: default_model(),
            base_url: default_ollama_url(),
            api_key: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    #[serde(default = "default_max_file_size")]
    pub max_file_size: u64,
    #[serde(default = "default_exclude_patterns")]
    pub exclude_patterns: Vec<String>,
}

fn default_max_file_size() -> u64 {
    1_048_576 // 1 MiB
}

fn default_exclude_patterns() -> Vec<String> {
    vec!["*.test.rs".into(), "*/tests/*".into()]
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_size: default_max_file_size(),
            exclude_patterns: default_exclude_patterns(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Permissions {
    #[serde(default = "default_allowed_paths")]
    pub allowed_paths: Vec<PathBuf>,
}

fn default_allowed_paths() -> Vec<PathBuf> {
    vec![PathBuf::from(".")]
}

impl Default for Permissions {
    fn default() -> Self {
        Self {
            allowed_paths: default_allowed_paths(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub llm: LlmConfig,
    #[serde(default)]
    pub scan: ScanConfig,
    #[serde(default)]
    pub permissions: Permissions,
}

impl Config {
    pub fn load_from_str(toml: &str) -> anyhow::Result<Self> {
        toml::from_str(toml).map_err(|e| anyhow::anyhow!("config parse error: {e}"))
    }

    pub fn load_from_file(path: &Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::load_from_str(&content)
    }

    pub fn load_default() -> Self {
        use directories::ProjectDirs;
        if let Some(dirs) = ProjectDirs::from("com", "vaanorbis", "scanx") {
            let cfg_file = dirs.config_dir().join("config.toml");
            if cfg_file.exists() {
                if let Ok(cfg) = Self::load_from_file(&cfg_file) {
                    return cfg;
                }
            }
        }
        if let Ok(cfg) = Self::load_from_file(Path::new(".scanx.toml")) {
            return cfg;
        }
        Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_parses_toml() {
        let toml = r#"
[llm]
provider = "claude"
model = "claude-opus-4-5"
api_key = "sk-test"

[scan]
max_file_size = 524288
exclude_patterns = ["*.md"]

[permissions]
allowed_paths = ["/tmp/target"]
"#;
        let cfg = Config::load_from_str(toml).unwrap();
        assert_eq!(cfg.llm.provider, LlmProvider::Claude);
        assert_eq!(cfg.llm.model, "claude-opus-4-5");
        assert_eq!(cfg.scan.max_file_size, 524288);
        assert_eq!(
            cfg.permissions.allowed_paths,
            vec![PathBuf::from("/tmp/target")]
        );
    }

    #[test]
    fn config_defaults_when_empty() {
        let cfg = Config::load_from_str("").unwrap();
        assert_eq!(cfg.llm.provider, LlmProvider::Ollama);
        assert_eq!(cfg.scan.max_file_size, 1_048_576);
    }

    #[test]
    fn config_load_from_file_errors_on_missing_file() {
        let result = Config::load_from_file(Path::new("/nonexistent/path.toml"));
        assert!(result.is_err());
    }

    #[test]
    fn scan_config_exclude_patterns_defaults_when_section_present() {
        let toml = "[scan]\nmax_file_size = 100";
        let cfg = Config::load_from_str(toml).unwrap();
        assert!(!cfg.scan.exclude_patterns.is_empty());
        assert_eq!(cfg.scan.exclude_patterns, vec!["*.test.rs", "*/tests/*"]);
    }
}
