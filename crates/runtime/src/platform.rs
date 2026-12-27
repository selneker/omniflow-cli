use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use prsocial_contracts::RuntimeError;

const BROWSER_CANDIDATES: &[&str] = &[
    "chromium",
    "chromium-browser",
    "google-chrome-stable",
    "google-chrome",
    "chrome",
];
pub(crate) const MIN_BROWSER_MAJOR: u32 = 105;
pub(crate) const BROWSER_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformKind {
    Linux,
    Termux,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub cache_dir: PathBuf,
}

#[derive(Clone, Debug)]
pub struct Platform {
    kind: PlatformKind,
    paths: AppPaths,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BrowserProbe {
    pub(crate) path: PathBuf,
    pub(crate) version: String,
    pub(crate) major: u32,
}

impl Platform {
    pub fn detect() -> Result<Self, RuntimeError> {
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| platform_error("HOME is not set"))?;
        let kind = if is_termux() {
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
    is_termux_with(&|key| env::var_os(key))
}

fn is_termux_with(env: &dyn Fn(&str) -> Option<OsString>) -> bool {
    if env("TERMUX_VERSION").is_some() || env("TERMUX__PREFIX").is_some() {
        return true;
    }
    env("PREFIX")
        .map(PathBuf::from)
        .is_some_and(|p| p.starts_with("/data/data/com.termux"))
}

pub(crate) fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

pub fn discover_browser(explicit: Option<&Path>) -> Option<PathBuf> {
    discover_browser_with(explicit, &|key| env::var_os(key))
}

fn discover_browser_with(
    explicit: Option<&Path>,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return is_executable_file(path).then(|| path.to_path_buf());
    }
    if let Some(path) =
        env_path_with(env, "PRSOCIAL_BROWSER_PATH").or_else(|| env_path_with(env, "CHROME"))
    {
        if is_executable_file(&path) {
            return Some(path);
        }
    }

    if is_termux_with(env) {
        for key in ["TERMUX__PREFIX", "PREFIX"] {
            if let Some(prefix) = env_path_with(env, key) {
                for name in BROWSER_CANDIDATES {
                    let candidate = prefix.join("bin").join(name);
                    if is_executable_file(&candidate) {
                        return Some(candidate);
                    }
                }
            }
        }
    }

    let path_var = env("PATH")?;
    for dir in env::split_paths(&path_var) {
        for name in BROWSER_CANDIDATES {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

pub(crate) fn probe_browser(path: &Path, timeout: Duration) -> Option<BrowserProbe> {
    if !is_executable_file(path) {
        return None;
    }
    let mut command = Command::new(path);
    command
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command.process_group(0);
    let mut child = command.spawn().ok()?;
    let pgid = child.id() as i32;
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = killpg(Pid::from_raw(pgid), Signal::SIGKILL);
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = killpg(Pid::from_raw(pgid), Signal::SIGKILL);
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let mut output = String::new();
    if let Some(stdout) = child.stdout.take() {
        let mut limited = stdout.take(4096);
        let _ = limited.read_to_string(&mut output);
    }
    parse_browser_version(&output, path)
}

fn parse_browser_version(output: &str, path: &Path) -> Option<BrowserProbe> {
    let line = output.lines().next()?.trim();
    if !line.contains("Chrome") && !line.contains("Chromium") {
        return None;
    }
    let version_token = line.split_whitespace().find(|token| {
        token
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_digit())
            && token.contains('.')
    })?;
    let major = version_token.split('.').next()?.parse::<u32>().ok()?;
    if major < MIN_BROWSER_MAJOR {
        return None;
    }
    Some(BrowserProbe {
        path: path.to_path_buf(),
        version: line.to_owned(),
        major,
    })
}

fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn env_path_with(env: &dyn Fn(&str) -> Option<OsString>, key: &str) -> Option<PathBuf> {
    env(key).filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn create_private_dir(dir: &Path) -> Result<(), RuntimeError> {
    fs::create_dir_all(dir)
        .map_err(|e| platform_error(format!("create {}: {e}", dir.display())))?;
    #[cfg(unix)]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| platform_error(format!("chmod {}: {e}", dir.display())))?;
    }
    Ok(())
}

fn platform_error(message: impl Into<String>) -> RuntimeError {
    RuntimeError::internal("platform", message)
}

#[cfg(test)]
mod tests {
    use super::{discover_browser_with, is_executable_file, is_termux_with, probe_browser};
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::time::{Duration, Instant};

    fn write_file(path: &Path, content: &str, executable: bool) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
        let mode = if executable { 0o755 } else { 0o644 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn env_map(pairs: &[(&str, &str)]) -> HashMap<String, OsString> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), OsString::from(value)))
            .collect()
    }

    #[test]
    fn discovery_rejects_non_executable_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("chromium");
        write_file(&plain, "#!/bin/sh\n", false);
        assert!(!is_executable_file(&plain));
        let empty = env_map(&[]);
        let empty_env = |key: &str| empty.get(key).cloned();
        assert_eq!(discover_browser_with(Some(&plain), &empty_env), None);
        assert_eq!(discover_browser_with(Some(dir.path()), &empty_env), None);

        let executable = dir.path().join("bin/chromium");
        write_file(&executable, "#!/bin/sh\n", true);
        assert!(is_executable_file(&executable));
        assert_eq!(
            discover_browser_with(Some(&executable), &empty_env),
            Some(executable)
        );
    }

    #[test]
    fn termux_and_environment_discovery_are_deterministic() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("termux");
        let candidate = prefix.join("bin/chromium");
        write_file(&candidate, "#!/bin/sh\n", true);
        let prefix_str = prefix.to_str().unwrap();
        let mut map = HashMap::new();
        map.insert("TERMUX_VERSION".to_owned(), OsString::from("1"));
        map.insert("PREFIX".to_owned(), OsString::from(prefix_str));
        let env = move |key: &str| map.get(key).cloned();
        assert!(is_termux_with(&env));
        assert_eq!(discover_browser_with(None, &env), Some(candidate));

        let explicit = dir.path().join("explicit-chrome");
        write_file(&explicit, "#!/bin/sh\n", true);
        let map = env_map(&[
            ("TERMUX_VERSION", "1"),
            ("PREFIX", prefix_str),
            ("PRSOCIAL_BROWSER_PATH", explicit.to_str().unwrap()),
        ]);
        let env = move |key: &str| map.get(key).cloned();
        assert_eq!(discover_browser_with(None, &env), Some(explicit));
    }

    #[test]
    fn probe_validates_output_version_and_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let valid = dir.path().join("valid");
        write_file(&valid, "#!/bin/sh\necho 'Chromium 159.0.8154.6'\n", true);
        let probe = probe_browser(&valid, Duration::from_secs(1)).unwrap();
        assert_eq!(probe.major, 159);
        assert_eq!(probe.path, valid);

        let old = dir.path().join("old");
        write_file(&old, "#!/bin/sh\necho 'Chrome 90.0.0.0'\n", true);
        assert!(probe_browser(&old, Duration::from_secs(1)).is_none());

        let garbage = dir.path().join("garbage");
        write_file(&garbage, "#!/bin/sh\necho 'not a browser'\n", true);
        assert!(probe_browser(&garbage, Duration::from_secs(1)).is_none());

        let slow = dir.path().join("slow");
        write_file(
            &slow,
            "#!/bin/sh\nsleep 5\necho 'Chromium 159.0.0.0'\n",
            true,
        );
        let started = Instant::now();
        assert!(probe_browser(&slow, Duration::from_millis(100)).is_none());
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
