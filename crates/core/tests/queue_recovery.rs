mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{MockRuntime, add_workflow, enqueue_default, example_config};
use prsocial_contracts::{ArtifactKind, ArtifactRef, RuntimeError, SessionSnapshot};
use prsocial_core::{
    Core, CoreConfig, CoreError, EnqueueTask, ExecutionStatus, MapSecretProvider, RunSummary,
    TaskStatus, Worker, now_ms,
};
use serde_json::json;

fn enqueue_req(
    workflow: &str,
    scheduled_at_ms: Option<i64>,
    key: Option<&str>,
    input: serde_json::Value,
) -> EnqueueTask {
    EnqueueTask {
        workflow_name: workflow.to_owned(),
        version: None,
        input,
        scheduled_at_ms,
        max_attempts: None,
        timeout_ms: None,
        account: None,
        persist_session: false,
        idempotency_key: key.map(str::to_owned),
    }
}

#[test]
fn idempotency_key_replays_existing_task_without_duplication() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), CoreConfig::default()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{"id": "a", "type": "sleep", "millis": 0}]
        }),
    );
    let first = core
        .enqueue_task(enqueue_req("wf", None, Some("order-42"), json!({"v": 1})))
        .unwrap();
    assert!(first.created);
    let second = core
        .enqueue_task(enqueue_req("wf", None, Some("order-42"), json!({"v": 2})))
        .unwrap();
    assert!(!second.created);
    assert_eq!(first.task.id, second.task.id);
    assert_eq!(second.task.input_json, "{\"v\":1}");
    assert_eq!(core.list_tasks(None, 100).unwrap().len(), 1);
    assert!(matches!(
        core.enqueue_task(enqueue_req("wf", None, Some(""), json!({}))),
        Err(CoreError::InvalidInput(_))
    ));
}

#[test]
fn scheduler_claims_only_due_tasks_in_schedule_order() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), CoreConfig::default()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{"id": "a", "type": "sleep", "millis": 0}]
        }),
    );
    let now = now_ms();
    let future = core
        .enqueue_task(enqueue_req("wf", Some(now + 3_600_000), None, json!({})))
        .unwrap()
        .task;
    let early = core
        .enqueue_task(enqueue_req("wf", Some(now - 1_000), None, json!({})))
        .unwrap()
        .task;
    let later = core
        .enqueue_task(enqueue_req("wf", Some(now - 500), None, json!({})))
        .unwrap()
        .task;

    let first = core.claim_next_due(now).unwrap().unwrap();
    assert_eq!(first.0.id, early.id);
    let second = core.claim_next_due(now).unwrap().unwrap();
    assert_eq!(second.0.id, later.id);
    assert!(core.claim_next_due(now).unwrap().is_none());
    assert_eq!(core.get_task(&future.id).unwrap().status, TaskStatus::Queued);
    assert_eq!(core.get_task(&early.id).unwrap().status, TaskStatus::Running);
    assert_eq!(core.get_task(&later.id).unwrap().status, TaskStatus::Running);
}

#[test]
fn single_worker_lock_is_exclusive_and_does_not_recover_while_held() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), CoreConfig::default()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{"id": "a", "type": "sleep", "millis": 0}]
        }),
    );
    let task = enqueue_default(&mut core, "wf");
    let runtime = MockRuntime::new();
    let secrets = MapSecretProvider::new();
    let worker = Worker::new(&mut core, &runtime, &secrets).unwrap();
    assert_eq!(worker.recovered(), 0);

    let mut other = Core::open(dir.path(), CoreConfig::default()).unwrap();
    assert!(!other.worker_lock_available().unwrap());
    // Simulate a live worker owning a running task through the other DB handle.
    let (claimed, _exec) = other.claim_next_due(now_ms()).unwrap().unwrap();
    assert_eq!(claimed.id, task.id);
    assert!(matches!(
        Worker::new(&mut other, &runtime, &secrets),
        Err(CoreError::LockBusy)
    ));
    assert_eq!(
        other.get_task(&task.id).unwrap().status,
        TaskStatus::Running,
        "a contender must not run crash recovery while the lock is held"
    );

    drop(worker);
    assert!(other.worker_lock_available().unwrap());
    {
        let worker = Worker::new(&mut other, &runtime, &secrets).unwrap();
        assert_eq!(worker.recovered(), 1);
    }
    assert_eq!(
        other.get_task(&task.id).unwrap().status,
        TaskStatus::Interrupted
    );
}

#[test]
fn crashed_running_task_recovers_interrupted_and_manual_retry_uses_new_execution_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{"id": "get", "type": "http", "method": "get", "url": "https://example.com/"}]
        }),
    );
    let task = enqueue_default(&mut core, "wf");
    let (claimed, exec1) = core.claim_next_due(now_ms()).unwrap().unwrap();
    assert_eq!(claimed.id, task.id);
    // Drop the store without finalizing: simulates a dead worker.
    drop(core);

    let mut reopened = Core::open(dir.path(), example_config()).unwrap();
    let runtime = MockRuntime::new();
    let secrets = MapSecretProvider::new();
    {
        let mut worker = Worker::new(&mut reopened, &runtime, &secrets).unwrap();
        assert_eq!(worker.recovered(), 1);
        let summary = worker.run_due(None).unwrap();
        assert_eq!(summary.recovered, 1);
        assert_eq!(summary.claimed, 0);
    }
    let task = reopened.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Interrupted);
    assert!(task.current_execution_id.is_none());
    let executions = reopened.list_task_executions(&task.id).unwrap();
    assert_eq!(executions.len(), 1);
    assert_eq!(executions[0].id, exec1.id);
    assert_eq!(executions[0].status, ExecutionStatus::Interrupted);
    assert!(runtime.http_requests().is_empty());

    let retried = reopened.manual_retry(&task.id).unwrap();
    assert_eq!(retried.status, TaskStatus::Queued);
    assert_eq!(retried.auto_attempts_used, 0);
    assert!(retried.current_execution_id.is_none());
    assert!(retried.finished_at_ms.is_none());

    let summary = {
        let mut worker = Worker::new(&mut reopened, &runtime, &secrets).unwrap();
        assert_eq!(worker.recovered(), 0);
        worker.run_due(None).unwrap()
    };
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.succeeded, 1);
    let task = reopened.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Succeeded);
    let executions = reopened.list_task_executions(&task.id).unwrap();
    assert_eq!(executions.len(), 2);
    assert_eq!(executions[0].id, exec1.id);
    assert_ne!(executions[1].id, exec1.id);
    assert_eq!(executions[1].attempt_number, 2);
    assert_eq!(executions[1].status, ExecutionStatus::Succeeded);
    assert_eq!(runtime.http_requests().len(), 1);
}

#[test]
fn stale_execution_id_cannot_mark_side_effect_save_snapshot_record_artifact_or_finish() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{"id": "get", "type": "http", "method": "get", "url": "https://example.com/"}]
        }),
    );
    enqueue_default(&mut core, "wf");
    let (task, exec1) = core.claim_next_due(now_ms()).unwrap().unwrap();
    assert_eq!(
        core.finish_execution(
            &task.id,
            &exec1.id,
            ExecutionStatus::Failed,
            TaskStatus::Failed,
            Some("first attempt failed"),
            now_ms(),
        )
        .unwrap(),
        Some(TaskStatus::Failed)
    );
    let retried = core.manual_retry(&task.id).unwrap();
    assert_eq!(retried.status, TaskStatus::Queued);
    let (task, exec2) = core.claim_next_due(now_ms()).unwrap().unwrap();
    assert_ne!(exec1.id, exec2.id);
    assert_eq!(task.current_execution_id.as_deref(), Some(exec2.id.as_str()));

    core.create_account("acct", true).unwrap();
    let snapshot = SessionSnapshot::from_bytes(b"snapshot".to_vec()).unwrap();
    assert!(
        !core
            .save_account_snapshot_fenced("acct", &task.id, &exec1.id, &snapshot, now_ms())
            .unwrap()
    );
    assert!(
        core.save_account_snapshot_fenced("acct", &task.id, &exec2.id, &snapshot, now_ms())
            .unwrap()
    );
    assert_eq!(
        core.load_account_snapshot("acct")
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"snapshot"
    );

    assert!(
        !core
            .mark_side_effect_started(&task.id, &exec1.id, now_ms())
            .unwrap()
    );
    assert!(
        core.mark_side_effect_started(&task.id, &exec2.id, now_ms())
            .unwrap()
    );

    let policy = core.prepare_execution_artifacts(&exec1.id).unwrap();
    std::fs::write(policy.execution_dir.join("shot.png"), b"png!").unwrap();
    let artifact = ArtifactRef {
        kind: ArtifactKind::Screenshot,
        file_name: "shot.png".to_owned(),
        bytes: 4,
    };
    assert!(matches!(
        core.record_artifact(&task.id, &exec1.id, &artifact, &policy, now_ms()),
        Err(CoreError::Conflict(_))
    ));
    assert!(core.list_task_artifacts(&task.id).unwrap().is_empty());

    assert_eq!(
        core.finish_execution(
            &task.id,
            &exec1.id,
            ExecutionStatus::Succeeded,
            TaskStatus::Succeeded,
            None,
            now_ms(),
        )
        .unwrap(),
        None
    );
    assert_eq!(core.get_task(&task.id).unwrap().status, TaskStatus::Running);
    assert_eq!(
        core.finish_execution(
            &task.id,
            &exec2.id,
            ExecutionStatus::Succeeded,
            TaskStatus::Succeeded,
            None,
            now_ms(),
        )
        .unwrap(),
        Some(TaskStatus::Succeeded)
    );
    assert_eq!(
        core.get_task(&task.id).unwrap().status,
        TaskStatus::Succeeded
    );
    assert_eq!(
        core.finish_execution(
            &task.id,
            &exec2.id,
            ExecutionStatus::Failed,
            TaskStatus::Failed,
            None,
            now_ms(),
        )
        .unwrap(),
        None
    );
}

#[test]
fn cancel_request_committed_before_finalize_wins_over_success_or_failure() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), CoreConfig::default()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{"id": "a", "type": "sleep", "millis": 0}]
        }),
    );
    enqueue_default(&mut core, "wf");
    let (task, execution) = core.claim_next_due(now_ms()).unwrap().unwrap();
    let requested = core.request_cancel(&task.id).unwrap();
    assert_eq!(requested.status, TaskStatus::Running);
    assert!(requested.cancel_requested);
    assert_eq!(
        core.finish_execution(
            &task.id,
            &execution.id,
            ExecutionStatus::Succeeded,
            TaskStatus::Succeeded,
            None,
            now_ms(),
        )
        .unwrap(),
        Some(TaskStatus::Cancelled)
    );
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Cancelled);
    assert!(task.cancel_requested);
    assert_eq!(task.last_error.as_deref(), Some("cancelled"));
    let execution = core.get_execution(&execution.id).unwrap();
    assert_eq!(execution.status, ExecutionStatus::Cancelled);
    assert_eq!(execution.error.as_deref(), Some("cancelled"));
}

#[test]
fn manual_retry_is_rejected_for_queued_running_and_succeeded_tasks() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), CoreConfig::default()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{"id": "a", "type": "sleep", "millis": 0}]
        }),
    );
    let queued = enqueue_default(&mut core, "wf");
    assert!(matches!(
        core.manual_retry(&queued.id),
        Err(CoreError::Conflict(_))
    ));
    let (running, exec) = core.claim_next_due(now_ms()).unwrap().unwrap();
    assert!(matches!(
        core.manual_retry(&running.id),
        Err(CoreError::Conflict(_))
    ));
    assert_eq!(
        core.finish_execution(
            &running.id,
            &exec.id,
            ExecutionStatus::Succeeded,
            TaskStatus::Succeeded,
            None,
            now_ms(),
        )
        .unwrap(),
        Some(TaskStatus::Succeeded)
    );
    assert!(matches!(
        core.manual_retry(&running.id),
        Err(CoreError::Conflict(_))
    ));
}

fn cancel_before_finalize(
    max_attempts: Option<u32>,
    fail_http: bool,
) -> (RunSummary, TaskStatus, ExecutionStatus) {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{"id": "get", "type": "http", "method": "get", "url": "https://example.com/"}]
        }),
    );
    let task = core
        .enqueue_task(EnqueueTask {
            workflow_name: "wf".to_owned(),
            version: None,
            input: json!({}),
            scheduled_at_ms: None,
            max_attempts,
            timeout_ms: None,
            account: None,
            persist_session: false,
            idempotency_key: None,
        })
        .unwrap()
        .task;
    let runtime = MockRuntime::new();
    if fail_http {
        runtime.push_http(Err(RuntimeError::transport("reset", "connection reset")));
    }
    let secrets = MapSecretProvider::new();
    let state_dir = dir.path().to_path_buf();
    let task_id = task.id.clone();
    let hook_fired = Arc::new(AtomicBool::new(false));
    let hook_fired_in_hook = hook_fired.clone();
    let summary = {
        let mut worker = Worker::new(&mut core, &runtime, &secrets).unwrap();
        worker.set_pre_finalize_hook(move || {
            let mut cancel_core = Core::open(&state_dir, CoreConfig::default()).unwrap();
            let cancelled = cancel_core.request_cancel(&task_id).unwrap();
            assert_eq!(cancelled.status, TaskStatus::Running);
            assert!(cancelled.cancel_requested);
            hook_fired_in_hook.store(true, Ordering::SeqCst);
        });
        worker.run_due(None).unwrap()
    };
    assert!(
        hook_fired.load(Ordering::SeqCst),
        "pre-finalize hook did not run"
    );
    let task = core.get_task(&task.id).unwrap();
    let executions = core.list_task_executions(&task.id).unwrap();
    assert_eq!(executions.len(), 1);
    assert_eq!(executions[0].status, ExecutionStatus::Cancelled);
    assert_eq!(executions[0].error.as_deref(), Some("cancelled"));
    let logs = core.list_execution_logs(10).unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].status, ExecutionStatus::Cancelled);
    (summary, task.status, executions[0].status)
}

#[test]
fn worker_reports_cancelled_when_cancellation_lands_before_success_finalization() {
    let (summary, task_status, execution_status) = cancel_before_finalize(None, false);
    assert_eq!(task_status, TaskStatus::Cancelled);
    assert_eq!(execution_status, ExecutionStatus::Cancelled);
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.cancelled, 1);
    assert_eq!(summary.succeeded, 0);
    assert_eq!(summary.failed, 0);
    assert_eq!(summary.requeued, 0);
}

#[test]
fn worker_reports_cancelled_when_cancellation_lands_before_failure_or_requeue_finalization() {
    for max_attempts in [Some(2), Some(1)] {
        let (summary, task_status, execution_status) =
            cancel_before_finalize(max_attempts, true);
        assert_eq!(task_status, TaskStatus::Cancelled);
        assert_eq!(execution_status, ExecutionStatus::Cancelled);
        assert_eq!(summary.claimed, 1);
        assert_eq!(summary.cancelled, 1);
        assert_eq!(summary.succeeded, 0);
        assert_eq!(summary.failed, 0);
        assert_eq!(summary.requeued, 0);
    }
}
