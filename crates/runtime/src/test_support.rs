use std::env;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::platform;

const TEST_BROWSER_ENV: &str = "PRSOCIAL_TEST_BROWSER";
const REQUIRE_BROWSER_TESTS_ENV: &str = "PRSOCIAL_REQUIRE_BROWSER_TESTS";

/// Resolve the browser used by browser-dependent tests from `PRSOCIAL_TEST_BROWSER` only.
///
/// An unset variable skips the test explicitly unless `PRSOCIAL_REQUIRE_BROWSER_TESTS=1`
/// turns the skip into a failure. Any configured value that is empty, inaccessible,
/// not an executable file, or not a supported Chrome/Chromium version always fails.
pub fn browser_or_skip(test_name: &str) -> Option<PathBuf> {
    let require = matches!(env::var(REQUIRE_BROWSER_TESTS_ENV).as_deref(), Ok("1"));
    let configured = match env::var(TEST_BROWSER_ENV) {
        Ok(value) => value,
        Err(env::VarError::NotPresent) => {
            if require {
                panic!(
                    "{test_name}: {REQUIRE_BROWSER_TESTS_ENV}=1 but {TEST_BROWSER_ENV} is not set"
                );
            }
            let _ = writeln!(
                std::io::stderr().lock(),
                "SKIP: {test_name} ({TEST_BROWSER_ENV} is not set)"
            );
            return None;
        }
        Err(env::VarError::NotUnicode(_)) => {
            panic!("{test_name}: {TEST_BROWSER_ENV} is not valid UTF-8");
        }
    };
    if configured.is_empty() {
        panic!("{test_name}: {TEST_BROWSER_ENV} is set but empty");
    }
    let path = PathBuf::from(configured);
    if let Err(reason) = validate_browser(&path) {
        panic!("{test_name}: invalid {TEST_BROWSER_ENV}: {reason}");
    }
    Some(path)
}

fn validate_browser(path: &Path) -> Result<(), String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("{} is not accessible: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    if !platform::is_executable_file(path) {
        return Err(format!("{} is not executable", path.display()));
    }
    if platform::probe_browser(path, platform::BROWSER_PROBE_TIMEOUT).is_none() {
        return Err(format!(
            "{} is not a supported Chrome/Chromium executable (requires major >= {})",
            path.display(),
            platform::MIN_BROWSER_MAJOR
        ));
    }
    Ok(())
}
