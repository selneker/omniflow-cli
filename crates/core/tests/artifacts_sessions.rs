mod common;

use common::{MockRuntime, ScreenshotPlan, add_workflow, enqueue_default, example_config, run_all};
use prsocial_contracts::{
    ArtifactKind, ArtifactRef, MAX_ARTIFACT_BYTES, MAX_ARTIFACT_TOTAL_BYTES,
    MAX_SESSION_SNAPSHOT_BYTES, RuntimeError, SessionSnapshot,
};
use prsocial_core::{
    Core, CoreConfig, CoreError, EnqueueTask, MapSecretProvider, TaskStatus, now_ms,
};
use serde_json::json;

fn browser_workflow(core: &mut Core, screenshot: bool) {
    add_workflow(
        core,
        json!({
            "name": "browse",
            "steps": [{
                "id": "visit",
                "type": "browser",
                "url": "https://example.com/",
                "screenshot": screenshot
            }]
        }),
    );
}

fn enqueue_account(core: &mut Core, account: &str, persist_session: bool) -> prsocial_core::Task {
    core.enqueue_task(EnqueueTask {
        workflow_name: "browse".to_owned(),
        version: None,
        input: json!({}),
        scheduled_at_ms: None,
        max_attempts: Some(3),
        timeout_ms: None,
        account: Some(account.to_owned()),
        persist_session,
        idempotency_key: None,
    })
    .unwrap()
    .task
}

#[test]
fn browser_screenshot_is_confined_recorded_and_snapshot_persists_across_tasks() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    core.create_account("alice", true).unwrap();
    browser_workflow(&mut core, true);
    let runtime = MockRuntime::new();
    let secrets = MapSecretProvider::new();

    let task1 = enqueue_account(&mut core, "alice", true);
    let summary = run_all(&mut core, &runtime, &secrets);
    assert_eq!(summary.succeeded, 1);
    let task1 = core.get_task(&task1.id).unwrap();
    assert_eq!(task1.status, TaskStatus::Succeeded);
    let executions1 = core.list_task_executions(&task1.id).unwrap();
    assert_eq!(executions1.len(), 1);
    let artifacts = core.list_task_artifacts(&task1.id).unwrap();
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].kind, ArtifactKind::Screenshot);
    assert_eq!(artifacts[0].file_name, "shot.png");
    assert_eq!(artifacts[0].bytes, 9);
    assert_eq!(artifacts[0].execution_id, executions1[0].id);
    let artifact_path = core
        .artifacts_root()
        .join(&artifacts[0].execution_id)
        .join(&artifacts[0].file_name);
    assert_eq!(std::fs::read(artifact_path).unwrap(), b"png-bytes");
    let saved = core.load_account_snapshot("alice").unwrap().unwrap();
    assert_eq!(saved.as_bytes(), b"snapshot-v1");
    assert_eq!(
        runtime.opened_snapshots(),
        vec![None],
        "first run has no prior snapshot"
    );
    assert!(runtime.calls().contains(&"browser_close".to_owned()));

    runtime.set_snapshot(Ok(
        SessionSnapshot::from_bytes(b"snapshot-v2".to_vec()).unwrap()
    ));
    let task2 = enqueue_account(&mut core, "alice", true);
    let summary = run_all(&mut core, &runtime, &secrets);
    assert_eq!(summary.succeeded, 1);
    let task2 = core.get_task(&task2.id).unwrap();
    assert_eq!(task2.status, TaskStatus::Succeeded);
    assert_eq!(
        core.load_account_snapshot("alice")
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"snapshot-v2"
    );
    let opened = runtime.opened_snapshots();
    assert_eq!(opened.len(), 2);
    assert_eq!(opened[0], None);
    assert_eq!(opened[1].as_deref(), Some(b"snapshot-v1".as_slice()));
    let artifacts2 = core.list_task_artifacts(&task2.id).unwrap();
    assert_eq!(artifacts2.len(), 1);
    assert_ne!(artifacts2[0].execution_id, executions1[0].id);
}

#[test]
fn task_without_persist_session_neither_loads_nor_overwrites_account_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    core.create_account("alice", true).unwrap();
    browser_workflow(&mut core, false);
    let runtime = MockRuntime::new();
    let secrets = MapSecretProvider::new();

    enqueue_account(&mut core, "alice", true);
    assert_eq!(run_all(&mut core, &runtime, &secrets).succeeded, 1);
    assert_eq!(
        core.load_account_snapshot("alice")
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"snapshot-v1"
    );

    runtime.set_snapshot(Ok(
        SessionSnapshot::from_bytes(b"should-not-save".to_vec()).unwrap()
    ));
    let task = enqueue_account(&mut core, "alice", false);
    assert_eq!(run_all(&mut core, &runtime, &secrets).succeeded, 1);
    assert_eq!(
        core.get_task(&task.id).unwrap().status,
        TaskStatus::Succeeded
    );
    assert_eq!(
        core.load_account_snapshot("alice")
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"snapshot-v1"
    );
    let opened = runtime.opened_snapshots();
    assert_eq!(opened[0], None);
    assert_eq!(opened[1], None);
}

#[test]
fn browser_navigation_failure_closes_session_and_marks_side_effect_started() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    browser_workflow(&mut core, true);
    let runtime = MockRuntime::new();
    runtime.set_navigate(Err(RuntimeError::transport("nav", "navigation failed")));
    let task = enqueue_default(&mut core, "browse");
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.requeued, 0);
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Failed);
    assert!(task.side_effect_started);
    let calls = runtime.calls();
    assert_eq!(
        calls,
        vec!["browser_open", "browser_navigate", "browser_close"]
    );
    assert!(core.list_task_artifacts(&task.id).unwrap().is_empty());
}

#[test]
fn snapshot_too_large_fails_and_preserves_previous_snapshot_and_closes_browser() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    core.create_account("alice", true).unwrap();
    browser_workflow(&mut core, false);
    let runtime = MockRuntime::new();
    let secrets = MapSecretProvider::new();
    enqueue_account(&mut core, "alice", true);
    assert_eq!(run_all(&mut core, &runtime, &secrets).succeeded, 1);

    runtime.set_snapshot(Err(RuntimeError::TooLarge));
    let task = enqueue_account(&mut core, "alice", true);
    let summary = run_all(&mut core, &runtime, &secrets);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.requeued, 0);
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Failed);
    assert_eq!(
        core.load_account_snapshot("alice")
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"snapshot-v1"
    );
    assert_eq!(
        runtime
            .calls()
            .iter()
            .filter(|call| *call == "browser_close")
            .count(),
        2
    );
}

#[test]
fn malicious_or_mismatched_artifacts_are_rejected_without_metadata() {
    let invalid_names = [
        "../escape.png",
        "a/b.png",
        "a\\b.png",
        "",
        ".",
        "..",
        "bad\0.png",
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    browser_workflow(&mut core, true);
    let runtime = MockRuntime::new();
    let secrets = MapSecretProvider::new();

    for name in invalid_names {
        runtime.set_screenshot(Ok(ScreenshotPlan {
            file_name: name.to_owned(),
            bytes: b"png".to_vec(),
            reported_bytes: None,
            write: false,
            symlink: false,
        }));
        let task = enqueue_default(&mut core, "browse");
        assert_eq!(run_all(&mut core, &runtime, &secrets).failed, 1, "{name:?}");
        let task = core.get_task(&task.id).unwrap();
        assert_eq!(task.status, TaskStatus::Failed, "{name:?}");
        assert!(
            core.list_task_artifacts(&task.id).unwrap().is_empty(),
            "{name:?}"
        );
    }
    assert!(!core.artifacts_root().join("escape.png").exists());

    runtime.set_screenshot(Ok(ScreenshotPlan {
        file_name: "mismatch.png".to_owned(),
        bytes: b"png!".to_vec(),
        reported_bytes: Some(5),
        write: true,
        symlink: false,
    }));
    let task = enqueue_default(&mut core, "browse");
    assert_eq!(run_all(&mut core, &runtime, &secrets).failed, 1);
    assert!(core.list_task_artifacts(&task.id).unwrap().is_empty());
    assert!(
        core.get_task(&task.id)
            .unwrap()
            .last_error
            .unwrap()
            .contains("size")
    );

    runtime.set_screenshot(Ok(ScreenshotPlan {
        file_name: "big.png".to_owned(),
        bytes: b"1".to_vec(),
        reported_bytes: Some(MAX_ARTIFACT_BYTES + 1),
        write: false,
        symlink: false,
    }));
    let task = enqueue_default(&mut core, "browse");
    assert_eq!(run_all(&mut core, &runtime, &secrets).failed, 1);
    assert!(core.list_task_artifacts(&task.id).unwrap().is_empty());

    #[cfg(unix)]
    {
        runtime.set_screenshot(Ok(ScreenshotPlan {
            file_name: "link.png".to_owned(),
            bytes: b"png".to_vec(),
            reported_bytes: Some(3),
            write: true,
            symlink: true,
        }));
        let task = enqueue_default(&mut core, "browse");
        assert_eq!(run_all(&mut core, &runtime, &secrets).failed, 1);
        assert!(core.list_task_artifacts(&task.id).unwrap().is_empty());
        assert!(
            core.get_task(&task.id)
                .unwrap()
                .last_error
                .unwrap()
                .contains("regular file")
        );
    }
}

fn prepare_claimed_execution(core: &mut Core) -> (prsocial_core::Task, String) {
    add_workflow(
        core,
        json!({
            "name": "wf",
            "steps": [{"id": "a", "type": "sleep", "millis": 0}]
        }),
    );
    enqueue_default(core, "wf");
    let (task, exec) = core.claim_next_due(now_ms()).unwrap().unwrap();
    (task, exec.id)
}

#[test]
fn artifact_count_and_total_byte_limits_are_enforced() {
    assert_eq!(MAX_ARTIFACT_TOTAL_BYTES, 32 * 1024 * 1024);
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), CoreConfig::default()).unwrap();
    let (task, execution_id) = prepare_claimed_execution(&mut core);
    let policy = core.prepare_execution_artifacts(&execution_id).unwrap();
    assert_eq!(policy.max_total_bytes, MAX_ARTIFACT_TOTAL_BYTES);
    assert_eq!(policy.max_files, 32);

    for index in 0..33u32 {
        let file_name = format!("f{index}.bin");
        std::fs::write(policy.execution_dir.join(&file_name), b"x").unwrap();
        let artifact = ArtifactRef {
            kind: ArtifactKind::Download,
            file_name,
            bytes: 1,
        };
        let result = core.record_artifact(&task.id, &execution_id, &artifact, &policy, now_ms());
        if index < 32 {
            result.unwrap();
        } else {
            let err = result.unwrap_err();
            assert!(matches!(err, CoreError::Artifact(_)), "{err}");
        }
    }
    assert_eq!(core.list_task_artifacts(&task.id).unwrap().len(), 32);

    let dir2 = tempfile::tempdir().unwrap();
    let mut core2 = Core::open(dir2.path(), CoreConfig::default()).unwrap();
    let (task2, execution_id2) = prepare_claimed_execution(&mut core2);
    let mut policy2 = core2.prepare_execution_artifacts(&execution_id2).unwrap();
    policy2.max_total_bytes = 10;
    for (index, expected_ok) in [(0, true), (1, true), (2, false)] {
        let file_name = format!("g{index}.bin");
        std::fs::write(policy2.execution_dir.join(&file_name), b"abcd").unwrap();
        let artifact = ArtifactRef {
            kind: ArtifactKind::Download,
            file_name,
            bytes: 4,
        };
        let result =
            core2.record_artifact(&task2.id, &execution_id2, &artifact, &policy2, now_ms());
        assert_eq!(result.is_ok(), expected_ok);
        if !expected_ok {
            assert!(matches!(result, Err(CoreError::Artifact(_))));
        }
    }
}

#[test]
fn duplicate_artifact_file_name_in_same_execution_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), CoreConfig::default()).unwrap();
    let (task, execution_id) = prepare_claimed_execution(&mut core);
    let policy = core.prepare_execution_artifacts(&execution_id).unwrap();
    std::fs::write(policy.execution_dir.join("same.bin"), b"data").unwrap();
    let artifact = ArtifactRef {
        kind: ArtifactKind::Other,
        file_name: "same.bin".to_owned(),
        bytes: 4,
    };
    core.record_artifact(&task.id, &execution_id, &artifact, &policy, now_ms())
        .unwrap();
    assert!(
        core.record_artifact(&task.id, &execution_id, &artifact, &policy, now_ms())
            .is_err()
    );
}

#[test]
fn account_snapshots_enforce_four_mebibyte_limit_and_clear_operation() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), CoreConfig::default()).unwrap();
    let (task, execution_id) = prepare_claimed_execution(&mut core);
    core.create_account("alice", true).unwrap();
    let max = SessionSnapshot::from_bytes(vec![7u8; MAX_SESSION_SNAPSHOT_BYTES]).unwrap();
    assert!(
        core.save_account_snapshot_fenced("alice", &task.id, &execution_id, &max, now_ms())
            .unwrap()
    );
    let loaded = core.load_account_snapshot("alice").unwrap().unwrap();
    assert_eq!(loaded.len(), MAX_SESSION_SNAPSHOT_BYTES);
    assert!(loaded.as_bytes().iter().all(|byte| *byte == 7));

    let conn = rusqlite::Connection::open(core.db_path()).unwrap();
    conn.execute(
        "UPDATE accounts SET session_snapshot=?1 WHERE name=?2",
        rusqlite::params![vec![1u8; MAX_SESSION_SNAPSHOT_BYTES + 1], "alice"],
    )
    .unwrap();
    let err = core.load_account_snapshot("alice").unwrap_err();
    assert!(matches!(err, CoreError::InvalidInput(_)), "{err}");
    assert!(err.to_string().contains("4 MiB"));

    core.clear_account_snapshot("alice").unwrap();
    assert!(core.load_account_snapshot("alice").unwrap().is_none());
    assert!(
        core.get_account("alice")
            .unwrap()
            .snapshot_updated_at_ms
            .is_none()
    );
    assert!(matches!(
        core.load_account_snapshot("missing"),
        Err(CoreError::NotFound(_))
    ));
}
