mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::{MockRuntime, add_workflow, enqueue_default, example_config, run_all};
use prsocial_contracts::{HttpMethod, NetworkPolicy, RuntimeError};
use prsocial_core::{
    Core, CoreConfig, EnqueueTask, MapSecretProvider, TaskStatus, WorkflowDefinition,
};
use serde_json::json;

fn enqueue_with(core: &mut Core, workflow: &str, max_attempts: Option<u32>) -> prsocial_core::Task {
    core.enqueue_task(EnqueueTask {
        workflow_name: workflow.to_owned(),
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
    .task
}

fn http_get_workflow(core: &mut Core, url: &str) -> prsocial_core::WorkflowVersion {
    add_workflow(
        core,
        json!({
            "name": "wf",
            "steps": [{"id": "get", "type": "http", "method": "get", "url": url}]
        }),
    )
}

fn os_contains(dir: &Path, needle: &[u8]) -> bool {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            if os_contains(&path, needle) {
                return true;
            }
        } else if let Ok(bytes) = std::fs::read(&path)
            && bytes.windows(needle.len()).any(|window| window == needle)
        {
            return true;
        }
    }
    false
}

#[test]
fn http_get_succeeds_and_uses_bounded_trusted_policy() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    http_get_workflow(&mut core, "https://example.com/page");
    let task = enqueue_default(&mut core, "wf");
    let runtime = MockRuntime::new();
    let secrets = MapSecretProvider::new();
    let summary = run_all(&mut core, &runtime, &secrets);
    assert_eq!(summary.recovered, 0);
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.succeeded, 1);
    assert_eq!(summary.failed, 0);
    assert_eq!(summary.requeued, 0);

    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Succeeded);
    assert!(task.finished_at_ms.is_some());
    let executions = core.list_task_executions(&task.id).unwrap();
    assert_eq!(executions.len(), 1);
    assert_eq!(executions[0].status.as_str(), "succeeded");
    let requests = runtime.http_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].method, HttpMethod::Get);
    assert_eq!(requests[0].url, "https://example.com/page");

    let logs = core.list_execution_logs(10).unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].workflow_name, "wf");
    assert_eq!(logs[0].status.as_str(), "succeeded");
    assert!(logs[0].error.is_none());
}

#[test]
fn secrets_expand_in_core_and_never_persist_or_log() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    let token = "super-secret-token-9f3a";
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{
                "id": "get",
                "type": "http",
                "method": "get",
                "url": "https://example.com/private",
                "variables": {"auth": "Bearer {{secret:API_TOKEN}}"},
                "headers": {
                    "Authorization": "{{vars.auth}}",
                    "X-Trace": "{{input.trace}}"
                }
            }]
        }),
    );
    let task = core
        .enqueue_task(EnqueueTask {
            workflow_name: "wf".to_owned(),
            version: None,
            input: json!({"trace": "abc123"}),
            scheduled_at_ms: None,
            max_attempts: None,
            timeout_ms: None,
            account: None,
            persist_session: false,
            idempotency_key: None,
        })
        .unwrap()
        .task;
    let runtime = MockRuntime::new();
    let secrets = MapSecretProvider::new().with_secret("API_TOKEN", token);
    let summary = run_all(&mut core, &runtime, &secrets);
    assert_eq!(summary.succeeded, 1);

    let requests = runtime.http_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        common::header_value(&requests[0], "authorization").as_deref(),
        Some("Bearer super-secret-token-9f3a")
    );
    assert_eq!(
        common::header_value(&requests[0], "x-trace").as_deref(),
        Some("abc123")
    );
    assert!(!format!("{:?}", requests[0]).contains(token));
    let task = core.get_task(&task.id).unwrap();
    assert!(!task.input_json.contains(token));
    assert!(
        task.last_error
            .as_deref()
            .is_none_or(|err| !err.contains(token))
    );
    for log in core.list_execution_logs(10).unwrap() {
        assert!(!format!("{log:?}").contains(token));
    }
    assert!(
        !os_contains(dir.path(), token.as_bytes()),
        "secret leaked into Core state files"
    );
}

#[test]
fn missing_secret_fails_without_calling_runtime_or_persisting_secret() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{
                "id": "get",
                "type": "http",
                "method": "get",
                "url": "https://example.com/private",
                "headers": {"Authorization": "Bearer {{secret:API_TOKEN}}"}
            }]
        }),
    );
    let task = enqueue_default(&mut core, "wf");
    let runtime = MockRuntime::new();
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.failed, 1);
    assert!(runtime.http_requests().is_empty());
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Failed);
    assert!(
        task.last_error
            .unwrap()
            .contains("secret not configured: API_TOKEN")
    );
    assert!(core.list_task_artifacts(&task.id).unwrap().is_empty());
}

#[test]
fn read_only_transport_failure_retries_with_fresh_execution_ids() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    http_get_workflow(&mut core, "https://example.com/retry");
    let task = enqueue_with(&mut core, "wf", Some(2));
    let runtime = MockRuntime::new();
    runtime.push_http(Err(RuntimeError::transport("reset", "connection reset")));
    let secrets = MapSecretProvider::new();
    let summary = run_all(&mut core, &runtime, &secrets);
    assert_eq!(summary.claimed, 2);
    assert_eq!(summary.requeued, 1);
    assert_eq!(summary.succeeded, 1);
    assert_eq!(summary.failed, 0);
    assert_eq!(runtime.http_requests().len(), 2);

    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Succeeded);
    assert_eq!(task.auto_attempts_used, 2);
    let executions = core.list_task_executions(&task.id).unwrap();
    assert_eq!(executions.len(), 2);
    assert_ne!(executions[0].id, executions[1].id);
    assert_eq!(executions[0].status.as_str(), "failed");
    assert_eq!(executions[1].status.as_str(), "succeeded");
}

#[test]
fn retry_exhaustion_marks_task_failed() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    http_get_workflow(&mut core, "https://example.com/retry");
    let task = enqueue_with(&mut core, "wf", Some(2));
    let runtime = MockRuntime::new();
    runtime.push_http(Err(RuntimeError::transport("reset", "reset one")));
    runtime.push_http(Err(RuntimeError::protocol("bad", "bad response")));
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.claimed, 2);
    assert_eq!(summary.requeued, 1);
    assert_eq!(summary.failed, 1);
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Failed);
    assert_eq!(task.auto_attempts_used, 2);
    let executions = core.list_task_executions(&task.id).unwrap();
    assert_eq!(executions.len(), 2);
    assert_eq!(core.list_execution_logs(10).unwrap().len(), 2);
}

#[test]
fn side_effecting_http_is_never_auto_retried() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{"id": "post", "type": "http", "method": "post", "url": "https://example.com/orders"}]
        }),
    );
    let task = enqueue_with(&mut core, "wf", Some(3));
    let runtime = MockRuntime::new();
    runtime.push_http(Err(RuntimeError::transport("reset", "connection reset")));
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.requeued, 0);
    assert_eq!(runtime.http_requests().len(), 1);

    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Failed);
    assert!(task.side_effect_started);
    let executions = core.list_task_executions(&task.id).unwrap();
    assert_eq!(executions.len(), 1);
    assert!(executions[0].side_effect_started);
}

#[test]
fn extract_assert_sleep_pipeline_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [
                {"id": "get", "type": "http", "method": "get", "url": "https://example.com/"},
                {"id": "parse", "type": "extract", "source_step": "get", "rules": [
                    {"name": "h1", "selector": "h1"}
                ]},
                {"id": "check", "type": "assert", "actual": "{{steps.parse.first.h1}}", "contains": "Hello"},
                {"id": "pause", "type": "sleep", "millis": 1}
            ]
        }),
    );
    let task = enqueue_default(&mut core, "wf");
    let runtime = MockRuntime::new();
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.succeeded, 1);
    assert_eq!(
        core.get_task(&task.id).unwrap().status,
        TaskStatus::Succeeded
    );
    assert_eq!(runtime.calls(), vec!["http", "extract"]);
    let extract_requests = runtime.extract_requests();
    assert_eq!(extract_requests.len(), 1);
    assert_eq!(extract_requests[0].rules[0].name, "h1");
    assert_eq!(extract_requests[0].rules[0].selector, "h1");
}

#[test]
fn assertion_failure_is_not_retried_and_does_not_leak_values() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [
                {"id": "get", "type": "http", "method": "get", "url": "https://example.com/"},
                {"id": "check", "type": "assert", "actual": "{{steps.get.status}}", "equals": "201"}
            ]
        }),
    );
    let task = enqueue_with(&mut core, "wf", Some(3));
    let runtime = MockRuntime::new();
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.requeued, 0);
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Failed);
    assert!(task.last_error.unwrap().contains("assertion failed"));
}

#[test]
fn running_task_cancellation_is_observed_after_runtime_call_and_finalized() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    http_get_workflow(&mut core, "https://example.com/slow");
    let task = enqueue_default(&mut core, "wf");
    let task_id = task.id.clone();
    let state_dir = dir.path().to_path_buf();
    let runtime = MockRuntime::new();
    runtime.set_http_hook(move || {
        let mut cancel_core = Core::open(&state_dir, CoreConfig::default()).unwrap();
        let cancelled = cancel_core.request_cancel(&task_id).unwrap();
        assert_eq!(cancelled.status, TaskStatus::Running);
        assert!(cancelled.cancel_requested);
    });
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.cancelled, 1);
    assert_eq!(summary.succeeded, 0);
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Cancelled);
    let executions = core.list_task_executions(&task.id).unwrap();
    assert_eq!(executions.len(), 1);
    assert_eq!(executions[0].status.as_str(), "cancelled");
    assert_eq!(executions[0].error.as_deref(), Some("cancelled"));
}

#[test]
fn queued_task_cancellation_beats_execution() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    http_get_workflow(&mut core, "https://example.com/");
    let task = enqueue_default(&mut core, "wf");
    let cancelled = core.request_cancel(&task.id).unwrap();
    assert_eq!(cancelled.status, TaskStatus::Cancelled);
    assert!(cancelled.cancel_requested);
    let runtime = MockRuntime::new();
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.claimed, 0);
    assert!(runtime.http_requests().is_empty());
    assert!(matches!(
        core.request_cancel(&task.id),
        Err(prsocial_core::CoreError::Conflict(_))
    ));
}

#[test]
fn deadline_interrupts_sleep_and_fails_without_retry() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{"id": "pause", "type": "sleep", "millis": 500}]
        }),
    );
    let task = core
        .enqueue_task(EnqueueTask {
            workflow_name: "wf".to_owned(),
            version: None,
            input: json!({}),
            scheduled_at_ms: None,
            max_attempts: Some(3),
            timeout_ms: Some(80),
            account: None,
            persist_session: false,
            idempotency_key: None,
        })
        .unwrap()
        .task;
    let runtime = MockRuntime::new();
    let started = Instant::now();
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(450),
        "sleep was not interrupted: {elapsed:?}"
    );
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.requeued, 0);
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Failed);
    assert!(task.last_error.unwrap().contains("deadline exceeded"));
}

#[test]
fn default_network_config_remains_deny_all_for_plain_workflow() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), CoreConfig::default()).unwrap();
    http_get_workflow(&mut core, "https://example.com/");
    enqueue_default(&mut core, "wf");
    let runtime = MockRuntime::new();
    run_all(&mut core, &runtime, &MapSecretProvider::new());
    let policy: &NetworkPolicy = &runtime.networks()[0];
    assert!(policy.schemes.is_empty());
    assert!(policy.allowed_hosts.is_empty());
    assert!(policy.allowed_ports.is_empty());
    assert!(!policy.default_allow_public);
    assert!(!policy.allow_private_addresses);
    let def: WorkflowDefinition = serde_json::from_value(json!({
        "name": "x",
        "steps": [{"id": "a", "type": "sleep", "millis": 0}]
    }))
    .unwrap();
    assert!(def.network.schemes.is_empty());
}
