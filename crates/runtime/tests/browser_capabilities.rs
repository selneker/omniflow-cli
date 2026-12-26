use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ArtifactPolicy, CancelSignal, ExecContext, NetworkPolicy, Runtime, RuntimeError, RuntimeLimits,
};
use prsocial_runtime::{RuntimeConfig, RuntimeHost};

fn write_script(path: &std::path::Path, content: &str, executable: bool) {
    fs::write(path, content).unwrap();
    let mode = if executable { 0o755 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn browser_capabilities_probe_is_bounded_and_never_launch_browser_on_report() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("invoked");
    let script = dir.path().join("fake-chromium");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\necho invoked >> '{}'\necho 'Chromium 159.0.8154.6'\n",
            marker.display()
        ),
        true,
    );
    let host = RuntimeHost::new_with_test_enforcement(RuntimeConfig {
        browser_path: Some(script),
        browser_allow_no_sandbox: false,
        extra_ca_bundle: None,
    })
    .unwrap();
    assert!(marker.exists(), "startup probe should run once");
    fs::remove_file(&marker).unwrap();
    let caps = host.browser_capabilities();
    assert!(caps.available);
    assert!(!caps.network_policy_enforced);
    assert!(caps.network_enforcement.http.destination);
    assert!(!caps.network_enforcement.http.response_size);
    assert!(!caps.network_enforcement.http.redirect_limit);
    assert!(caps.network_enforcement.https.connect_authority);
    assert!(!caps.network_enforcement.https.origin_destination);
    assert!(!caps.network_enforcement.https.response_size);
    assert!(!caps.network_enforcement.https.redirect_limit);
    caps.validate().unwrap();
    assert_eq!(caps.operations.len(), 10);
    assert_eq!(caps.extract_modes.len(), 4);
    assert!(!marker.exists(), "capabilities must not invoke the browser");

    let artifact_dir = tempfile::tempdir().unwrap();
    let ctx = ExecContext::new(
        Instant::now() + Duration::from_secs(5),
        NetworkPolicy::default(),
        ArtifactPolicy::new(artifact_dir.path()).unwrap(),
        RuntimeLimits::default(),
        CancelSignal::never(),
    );
    let nonexec = dir.path().join("nonexec");
    write_script(&nonexec, "#!/bin/sh\necho 'Chromium 159.0.0.0'\n", false);
    let unavailable = RuntimeHost::new_with_test_enforcement(RuntimeConfig {
        browser_path: Some(nonexec),
        browser_allow_no_sandbox: false,
        extra_ca_bundle: None,
    })
    .unwrap();
    let caps = unavailable.browser_capabilities();
    assert!(!caps.available);
    assert!(!caps.network_policy_enforced);
    assert!(caps.operations.is_empty());
    assert!(caps.extract_modes.is_empty());
    caps.validate().unwrap();
    assert_eq!(
        unavailable.browser_open(&ctx, None).unwrap_err(),
        RuntimeError::Unsupported
    );

    let old = dir.path().join("old");
    write_script(&old, "#!/bin/sh\necho 'Chrome 90.0.0.0'\n", true);
    let old_host = RuntimeHost::new_with_test_enforcement(RuntimeConfig {
        browser_path: Some(old),
        browser_allow_no_sandbox: false,
        extra_ca_bundle: None,
    })
    .unwrap();
    assert!(!old_host.browser_capabilities().available);
    assert_eq!(
        old_host.browser_open(&ctx, None).unwrap_err(),
        RuntimeError::Unsupported
    );
}
