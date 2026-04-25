use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: PathBuf,
    pub language: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LanguageStat {
    pub language: String,
    pub file_count: usize,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CodebaseMap {
    pub root: PathBuf,
    pub files: Vec<FileEntry>,
    pub language_stats: Vec<LanguageStat>,
    pub dependencies: Vec<String>,
    pub scanned_bytes: u64,
}

impl CodebaseMap {
    pub fn to_summary_string(&self) -> String {
        let mut s = format!(
            "Root: {}\nFiles: {}\nTotal size: {} bytes\n",
            self.root.display(),
            self.files.len(),
            self.scanned_bytes
        );
        if !self.language_stats.is_empty() {
            s.push_str("Languages:\n");
            for ls in &self.language_stats {
                s.push_str(&format!(
                    "  {} — {} files, {} bytes\n",
                    ls.language, ls.file_count, ls.total_bytes
                ));
            }
        }
        if !self.dependencies.is_empty() {
            s.push_str("Dependencies:\n");
            for dep in self.dependencies.iter().take(20) {
                s.push_str(&format!("  {dep}\n"));
            }
            if self.dependencies.len() > 20 {
                s.push_str(&format!("  ... and {} more\n", self.dependencies.len() - 20));
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_summary_includes_root_and_file_count() {
        let files: Vec<FileEntry> = (0..5)
            .map(|i| FileEntry {
                path: PathBuf::from(format!("/src/file{i}.rs")),
                language: "rust".into(),
                size_bytes: 200,
            })
            .collect();
        let map = CodebaseMap {
            root: PathBuf::from("/src"),
            files,
            scanned_bytes: 1024,
            language_stats: vec![LanguageStat {
                language: "rust".into(),
                file_count: 5,
                total_bytes: 1024,
            }],
            ..Default::default()
        };
        let s = map.to_summary_string();
        assert!(s.contains("/src"), "expected root path in summary");
        assert!(s.contains("Files: 5"), "expected file count in summary");
        assert!(s.contains("rust"), "expected language in summary");
    }

    #[test]
    fn to_summary_no_language_stats_omits_languages_section() {
        let map = CodebaseMap {
            root: PathBuf::from("/tmp"),
            ..Default::default()
        };
        let s = map.to_summary_string();
        assert!(!s.contains("Languages:"));
    }

    #[test]
    fn codebase_map_round_trips_json() {
        let map = CodebaseMap {
            root: PathBuf::from("/code"),
            files: vec![FileEntry {
                path: PathBuf::from("/code/main.rs"),
                language: "rust".into(),
                size_bytes: 512,
            }],
            scanned_bytes: 512,
            ..Default::default()
        };
        let json = serde_json::to_string(&map).unwrap();
        let parsed: CodebaseMap = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.files.len(), 1);
        assert_eq!(parsed.files[0].language, "rust");
    }
}
