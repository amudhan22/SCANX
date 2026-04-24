// Stub — Task 6 will replace this entirely
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Permissions {
    pub allowed_paths: Vec<PathBuf>,
}

impl Default for Permissions {
    fn default() -> Self {
        Self { allowed_paths: vec![PathBuf::from(".")] }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub permissions: Permissions,
}
