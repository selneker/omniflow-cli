use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use prsocial_contracts::{AppPaths, BrowserAvailability, PlatformKind, RuntimeError, RuntimeErrorKind};

const BROWSER_CANDIDATES: &[&str] = &[
    "chromium",
    "chromium-browser",
    "google-chrome-stable",
    "google-chrome",
    "chrome",
];

#[derive(Clone, Debug)]
pub struct Platform {
    kind: PlatformKind,
    paths: AppPaths,
}

impl Platform {
    pub fn detect() -> Result<Self, RuntimeError> {
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| platform_error("HOME is not set"))?;
        let termux = is_termux();
        let kind = if termux {
            PlatformKind::Termux
        } else {
            PlatformKind::Linux
        };

        let data_root = env_path("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share"));
        let config_root = env_path("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
        let cache_root = env_path("XDG_CACHE_HOME").unwrap_or_else(|| home.join(".cache"));

        let paths = AppPaths {
            data_dir: data_root.join("prsocial"),
            config_dir: config_root.join("prsocial"),
            cache_dir: cache_root.join("prsocial"),
        };
        for dir in [&paths.data_dir, &paths.config_dir, &paths.cache_dir] {
            create_private_dir(dir)?;
        }
        Ok(Self { kind, paths })
    }

    pub fn kind(&self) -> PlatformKind {
        self.kind
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }
}

pub fn is_termux() -> bool {
    if env::var_os("TERMUX_VERSION").is_some() || env::var_os("TERMUX__PREFIX").is_some() {
        return true;
    }
    let prefix = env::var_os("PREFIX").map(PathBuf::from);
    prefix
        .as_deref()
        .is_some_and(|p| p.starts_with("/data/data/com.termux"))
}

pub fn discover_browser(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return path.is_file().then(|| path.to_path_buf());
    }
    if let Some(path) = env_path("PRSOCIAL_BROWSER_PATH").or_else(|| env_path("CHROME")) {
        if path.is_file() {
            return Some(path);
        }
    }

    if is_termux() {
        for key in ["TERMUX__PREFIX", "PREFIX"] {
            if let Some(prefix) = env_path(key) {
                for name in BROWSER_CANDIDATES {
                    let candidate = prefix.join("bin").join(name);
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
        }
    }

    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        for name in BROWSER_CANDIDATES {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Browser availability is gated by the runtime's network-policy enforcement status.
pub fn browser_availability(
    explicit: Option<&Path>,
    network_policy_enforced: bool,
) -> BrowserAvailability {
    let Some(path) = discover_browser(explicit) else {
        return BrowserAvailability::Unavailable {
            reason: "no Chromium executable found".to_owned(),
        };
    };
    if !network_policy_enforced {
        return BrowserAvailability::Unavailable {
            reason: "browser network-policy enforcement is not available".to_owned(),
        };
    }
    BrowserAvailability::Available { executable: path }
}

fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn create_private_dir(dir: &Path) -> Result<(), RuntimeError> {
    fs::create_dir_all(dir).map_err(|e| platform_error(format!("create {}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| platform_error(format!("chmod {}: {e}", dir.display())))?;
    }
    Ok(())
}

fn platform_error(message: impl Into<String>) -> RuntimeError {
    RuntimeError::new(RuntimeErrorKind::Platform, message, false)
}
