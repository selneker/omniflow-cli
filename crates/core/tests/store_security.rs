mod common;

use common::{MockRuntime, add_workflow, enqueue_default};
use prsocial_core::{Core, CoreConfig, CoreError, MapSecretProvider, Worker};
use serde_json::json;

#[test]
fn reopen_preserves_schema_data_and_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let config = CoreConfig::default();
    {
        let mut core = Core::open(&state, config.clone()).unwrap();
        assert_eq!(core.schema_version().unwrap(), 1);
        assert_eq!(core.integrity_check().unwrap(), "ok");
        add_workflow(
            &mut core,
            json!({
                "name": "wf",
                "steps": [{"id": "a", "type": "sleep", "millis": 0}]
            }),
        );
        core.create_account("alice", false).unwrap();
        enqueue_default(&mut core, "wf");
    }
    let core = Core::open(&state, config).unwrap();
    assert_eq!(core.schema_version().unwrap(), 1);
    assert_eq!(core.integrity_check().unwrap(), "ok");
    assert_eq!(core.list_workflows().unwrap().len(), 1);
    assert_eq!(core.list_accounts().unwrap().len(), 1);
    assert_eq!(core.list_tasks(None, 10).unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn core_state_files_use_private_modes() {
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let mut core = Core::open(&state, CoreConfig::default()).unwrap();
    let state = core.state_dir().to_path_buf();
    assert_eq!(mode(&state), 0o700);
    assert_eq!(mode(&core.artifacts_root()), 0o700);
    assert_eq!(mode(&core.db_path()), 0o600);
    for suffix in ["-wal", "-shm"] {
        let sidecar = state.join(format!("prsocial.db{suffix}"));
        if sidecar.exists() {
            assert_eq!(mode(&sidecar), 0o600, "{sidecar:?}");
        }
    }

    let policy = core
        .prepare_execution_artifacts("exec_mode_test")
        .unwrap();
    assert_eq!(mode(&policy.execution_dir), 0o700);

    let runtime = MockRuntime::new();
    let secrets = MapSecretProvider::new();
    let worker = Worker::new(&mut core, &runtime, &secrets).unwrap();
    assert_eq!(mode(&state.join("worker.lock")), 0o600);
    drop(worker);
}

#[cfg(unix)]
#[test]
fn symlinked_artifacts_database_or_lock_paths_are_rejected() {
    use std::os::unix::fs::symlink;

    // Artifacts directory symlink must not escape the state directory.
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    symlink(&outside, state.join("artifacts")).unwrap();
    let err = Core::open(&state, CoreConfig::default()).err().unwrap();
    assert!(matches!(err, CoreError::InvalidInput(_)), "{err}");
    assert!(err.to_string().contains("artifacts"));

    // Database symlink must not escape the state directory.
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let outside_db = dir.path().join("outside.db");
    std::fs::write(&outside_db, b"").unwrap();
    symlink(&outside_db, state.join("prsocial.db")).unwrap();
    let err = Core::open(&state, CoreConfig::default()).err().unwrap();
    assert!(matches!(err, CoreError::InvalidInput(_)), "{err}");
    assert!(err.to_string().contains("database"));

    // Worker lock symlink must be rejected before opening.
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let mut core = Core::open(&state, CoreConfig::default()).unwrap();
    let outside_lock = dir.path().join("outside.lock");
    std::fs::write(&outside_lock, b"").unwrap();
    symlink(&outside_lock, state.join("worker.lock")).unwrap();
    let runtime = MockRuntime::new();
    let secrets = MapSecretProvider::new();
    assert!(matches!(
        Worker::new(&mut core, &runtime, &secrets),
        Err(CoreError::Conflict(_))
    ));
    assert!(matches!(
        core.worker_lock_available(),
        Err(CoreError::InvalidInput(_))
    ));
}
