use std::path::PathBuf;

/// Trusted runtime startup configuration. Never populated from workflow JSON.
#[derive(Clone, Debug, Default)]
pub struct RuntimeConfig {
    pub browser_path: Option<PathBuf>,
    /// Trusted startup/CLI option only. Default false. Emits a warning when enabled.
    pub browser_allow_no_sandbox: bool,
    pub extra_ca_bundle: Option<PathBuf>,
}
