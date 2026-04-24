use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum ScanxError {
    #[error("path escape: {requested:?} → {canonical:?}, not within {allowed_roots:?}")]
    PathEscape {
        requested: PathBuf,
        canonical: PathBuf,
        allowed_roots: Vec<PathBuf>,
    },

    #[error("path resolution failed: {0}")]
    PathResolution(#[from] std::io::Error),

    #[error("LLM backend error: {0}")]
    LlmBackend(String),

    #[error("config error: {0}")]
    Config(String),

    #[error("AST parse error for {path}: {message}")]
    AstParse { path: PathBuf, message: String },

    #[error("finding parse error: {0}")]
    FindingParse(String),
}
