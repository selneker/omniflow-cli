use std::path::{Component, Path};

use crate::{RuntimeError, SessionSnapshot};

pub const MAX_ARTIFACT_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_ARTIFACT_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ARTIFACTS_PER_EXECUTION: u32 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArtifactKind {
    Screenshot,
    Download,
    Extract,
    Other,
}

impl ArtifactKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Screenshot => "screenshot",
            Self::Download => "download",
            Self::Extract => "extract",
            Self::Other => "other",
        }
    }
}

/// Core-owned confinement policy for artifacts produced by one execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactPolicy {
    /// Canonical Core-created directory, mode 0700, unique to the execution.
    pub execution_dir: std::path::PathBuf,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_files: u32,
}

impl ArtifactPolicy {
    pub fn new(execution_dir: impl Into<std::path::PathBuf>) -> Result<Self, RuntimeError> {
        let execution_dir = execution_dir.into();
        if !execution_dir.is_absolute() {
            return Err(RuntimeError::invalid(
                "artifact-dir",
                "execution artifact directory must be absolute",
            ));
        }
        Ok(Self {
            execution_dir,
            max_file_bytes: MAX_ARTIFACT_BYTES,
            max_total_bytes: MAX_ARTIFACT_TOTAL_BYTES,
            max_files: MAX_ARTIFACTS_PER_EXECUTION,
        })
    }
}

/// Opaque artifact reference returned by Runtime. No filesystem path is exposed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactRef {
    pub kind: ArtifactKind,
    pub file_name: String,
    pub bytes: u64,
}

impl ArtifactRef {
    pub fn validate(&self, policy: &ArtifactPolicy) -> Result<(), RuntimeError> {
        if !is_safe_artifact_file_name(&self.file_name) {
            return Err(RuntimeError::policy(
                "artifact-name",
                "artifact file name must be one normal path component",
            ));
        }
        if self.bytes > policy.max_file_bytes {
            return Err(RuntimeError::TooLarge);
        }
        Ok(())
    }
}

/// Accepts exactly one normal filename component: no path separators, no
/// absolute paths, no `.`/`..`, no NUL, no traversal.
pub fn is_safe_artifact_file_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 255
        || name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
    {
        return false;
    }
    let path = Path::new(name);
    let mut components = path.components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(part)), None) => part == name,
        _ => false,
    }
}

/// A snapshot cannot be both an artifact and a session snapshot.
pub fn reject_snapshot_as_artifact(snapshot: &SessionSnapshot) -> Result<(), RuntimeError> {
    if snapshot.len() > MAX_ARTIFACT_BYTES as usize {
        Err(RuntimeError::TooLarge)
    } else {
        Ok(())
    }
}
