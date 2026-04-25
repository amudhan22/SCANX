use super::{codebase_map::CodebaseMap, finding::Finding};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanReport {
    pub findings: Vec<Finding>,
    pub codebase_map: CodebaseMap,
    pub total_files_scanned: usize,
    pub total_files_skipped: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::finding::{Confidence, Severity};
    use std::path::PathBuf;

    #[test]
    fn scan_report_default_is_empty() {
        let r = ScanReport::default();
        assert!(r.findings.is_empty());
        assert_eq!(r.total_files_scanned, 0);
    }

    #[test]
    fn scan_report_round_trips_json() {
        let finding = Finding::new(
            Severity::High,
            PathBuf::from("src/main.rs"),
            10,
            "Hardcoded Secret",
            "API key found in source file",
            Confidence::High,
        );
        let r = ScanReport {
            findings: vec![finding],
            total_files_scanned: 3,
            total_files_skipped: 1,
            ..Default::default()
        };
        let json = serde_json::to_string(&r).unwrap();
        let parsed: ScanReport = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.total_files_scanned, 3);
        assert_eq!(parsed.total_files_skipped, 1);
        assert_eq!(parsed.findings.len(), 1);
        assert_eq!(parsed.findings[0].severity, Severity::High);
        assert_eq!(parsed.findings[0].line, 10);
    }
}
