use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: Uuid,
    pub severity: Severity,
    pub cwe_id: Option<String>,
    pub cvss_score: Option<f32>,
    pub file: PathBuf,
    pub line: u32,
    pub column: u32,
    pub title: String,
    pub description: String,
    pub code_snippet: String,
    pub recommendation: String,
    pub confidence: Confidence,
}

impl Finding {
    pub fn new(
        severity: Severity,
        file: PathBuf,
        line: u32,
        title: impl Into<String>,
        description: impl Into<String>,
        confidence: Confidence,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            severity,
            cwe_id: None,
            cvss_score: None,
            file,
            line,
            column: 0,
            title: title.into(),
            description: description.into(),
            code_snippet: String::new(),
            recommendation: String::new(),
            confidence,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_round_trips_json() {
        let f = Finding::new(
            Severity::High,
            PathBuf::from("src/main.rs"),
            42,
            "SQL Injection",
            "Raw SQL concatenation detected",
            Confidence::High,
        );
        let json = serde_json::to_string(&f).unwrap();
        let parsed: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.line, 42);
        assert_eq!(parsed.severity, Severity::High);
    }

    #[test]
    fn severity_serializes_to_pascal_case() {
        assert_eq!(
            serde_json::to_string(&Severity::Critical).unwrap(),
            "\"Critical\""
        );
    }
}
