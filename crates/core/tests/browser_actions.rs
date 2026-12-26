mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use common::{MockRuntime, add_workflow, example_config, parse_workflow, run_all};
use prsocial_contracts::{
    BrowserExtractResponse, BrowserKeyModifier, BrowserWaitCondition, BrowserWaitResult,
    BrowserWaitTarget, RuntimeError,
};
use prsocial_core::{
    Core, CoreConfig, EnqueueTask, MapSecretProvider, StepAction, TaskStatus, WorkflowDefinition,
};
use serde_json::{Value, json};

fn enqueue_browser(
    core: &mut Core,
    workflow: &str,
    input: Value,
    max_attempts: Option<u32>,
    timeout_ms: Option<u64>,
) -> prsocial_core::Task {
    core.enqueue_task(EnqueueTask {
        workflow_name: workflow.to_owned(),
        version: None,
        input,
        scheduled_at_ms: None,
        max_attempts,
        timeout_ms,
        account: None,
        persist_session: false,
        idempotency_key: None,
    })
    .unwrap()
    .task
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

fn browser_workflow(actions: Value, screenshot: bool) -> Value {
    json!({
        "name": "browse",
        "steps": [{
            "id": "visit",
            "type": "browser",
            "url": "https://example.com/start",
            "screenshot": screenshot,
            "actions": actions
        }]
    })
}

#[test]
fn browser_step_without_actions_keeps_existing_schema_and_behavior() {
    let definition = parse_workflow(json!({
        "name": "browse",
        "steps": [{
            "id": "visit",
            "type": "browser",
            "url": "https://example.com/"
        }]
    }));
    match &definition.steps[0].action {
        StepAction::Browser(step) => assert!(step.actions.is_empty()),
        _ => panic!("expected browser step"),
    }
    let serialized = serde_json::to_value(&definition).unwrap();
    assert!(serialized["steps"][0].get("actions").is_none());

    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    core.add_workflow(definition).unwrap();
    enqueue_browser(&mut core, "browse", json!({}), None, None);
    let runtime = MockRuntime::new();
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.succeeded, 1);
    assert_eq!(
        runtime.calls(),
        vec!["browser_open", "browser_navigate", "browser_close"]
    );
}

#[test]
fn browser_actions_execute_in_declared_order_with_rendered_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "browse",
            "steps": [{
                "id": "visit",
                "type": "browser",
                "url": "https://example.com/{{input.path}}",
                "variables": {"who": "{{input.name}}"},
                "screenshot": true,
                "actions": [
                    {
                        "type": "wait",
                        "target": {"type": "selector", "selector": "#ready"},
                        "condition": "visible",
                        "timeout_ms": 5000
                    },
                    {"type": "click", "selector": "#go"},
                    {"type": "fill", "selector": "#field", "value": "hello-{{vars.who}}"},
                    {
                        "type": "press",
                        "key": "Enter",
                        "modifiers": ["control", "shift"],
                        "selector": "#field"
                    },
                    {
                        "type": "extract",
                        "rules": [
                            {"name": "title", "selector": "h1", "mode": "text"},
                            {
                                "name": "link",
                                "selector": "a",
                                "mode": "attribute",
                                "attribute": "href"
                            }
                        ]
                    }
                ]
            }]
        }),
    );
    enqueue_browser(
        &mut core,
        "browse",
        json!({"path": "page", "name": "alice"}),
        None,
        None,
    );
    let runtime = MockRuntime::new();
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.succeeded, 1);
    assert_eq!(
        runtime.calls(),
        vec![
            "browser_open",
            "browser_navigate",
            "browser_wait_for",
            "browser_click",
            "browser_fill",
            "browser_press",
            "browser_extract",
            "browser_screenshot",
            "browser_close"
        ]
    );
    assert_eq!(runtime.browser_urls(), vec!["https://example.com/page"]);

    let waits = runtime.wait_requests();
    assert_eq!(waits.len(), 1);
    assert_eq!(
        waits[0].target,
        BrowserWaitTarget::Selector("#ready".to_owned())
    );
    assert_eq!(waits[0].condition, BrowserWaitCondition::Visible);
    assert_eq!(waits[0].timeout_ms, Some(5000));

    let clicks = runtime.click_requests();
    assert_eq!(clicks.len(), 1);
    assert_eq!(clicks[0].selector, "#go");

    let fills = runtime.fill_requests();
    assert_eq!(fills.len(), 1);
    assert_eq!(fills[0].selector, "#field");
    assert_eq!(fills[0].value.expose_secret(), "hello-alice");

    let presses = runtime.press_requests();
    assert_eq!(presses.len(), 1);
    assert_eq!(presses[0].key, "Enter");
    assert_eq!(
        presses[0].modifiers,
        vec![BrowserKeyModifier::Control, BrowserKeyModifier::Shift]
    );
    assert_eq!(presses[0].selector.as_deref(), Some("#field"));

    let extracts = runtime.browser_extract_requests();
    assert_eq!(extracts.len(), 1);
    assert_eq!(extracts[0].rules.len(), 2);
    assert_eq!(extracts[0].rules[0].name, "title");
    assert_eq!(extracts[0].rules[0].selector, "h1");
    assert_eq!(extracts[0].rules[1].name, "link");
    assert_eq!(extracts[0].rules[1].attribute.as_deref(), Some("href"));
}

#[test]
fn browser_extraction_maps_into_step_outputs_without_persisting_content() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "browse",
            "steps": [
                {
                    "id": "visit",
                    "type": "browser",
                    "url": "https://example.com/",
                    "actions": [{
                        "type": "extract",
                        "rules": [
                            {"name": "title", "selector": "{{input.selector}}"},
                            {"name": "meta", "selector": "meta", "mode": "attribute", "attribute": "data-id"}
                        ]
                    }]
                },
                {
                    "id": "check_first",
                    "type": "assert",
                    "actual": "{{steps.visit.extract.first.title}}",
                    "equals": "First"
                },
                {
                    "id": "check_second",
                    "type": "assert",
                    "actual": "{{steps.visit.extract.values.title.1}}",
                    "contains": "Second"
                },
                {
                    "id": "check_attribute",
                    "type": "assert",
                    "actual": "{{steps.visit.extract.first.meta}}",
                    "equals": "42"
                }
            ]
        }),
    );
    let task = enqueue_browser(&mut core, "browse", json!({"selector": "h1"}), None, None);
    let runtime = MockRuntime::new();
    runtime.set_browser_extract(Ok(BrowserExtractResponse {
        values: BTreeMap::from([
            (
                "title".to_owned(),
                vec!["First".to_owned(), "Second-DOM-MARKER".to_owned()],
            ),
            ("meta".to_owned(), vec!["42".to_owned()]),
        ]),
    }));
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.succeeded, 1);
    let requests = runtime.browser_extract_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].rules[0].selector, "h1");
    assert_eq!(requests[0].rules[1].attribute.as_deref(), Some("data-id"));
    assert!(!os_contains(dir.path(), b"Second-DOM-MARKER"));
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Succeeded);
    let logs = core.list_execution_logs(10).unwrap();
    assert_eq!(logs.len(), 1);
    let dump = format!("{logs:?}");
    assert!(!dump.contains("Second-DOM-MARKER"));
}

#[test]
fn browser_extraction_enforces_runtime_limits_and_closes_session() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        browser_workflow(
            json!([{"type": "extract", "rules": [{"name": "title", "selector": "h1"}]}]),
            false,
        ),
    );

    let runtime = MockRuntime::new();
    runtime.set_browser_extract(Ok(BrowserExtractResponse {
        values: BTreeMap::from([("title".to_owned(), vec!["x".repeat(1024 * 1024 + 1)])]),
    }));
    enqueue_browser(&mut core, "browse", json!({}), None, None);
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.requeued, 0);
    assert_eq!(
        runtime.calls(),
        vec![
            "browser_open",
            "browser_navigate",
            "browser_extract",
            "browser_close"
        ]
    );
    assert!(
        core.list_execution_logs(10).unwrap()[0]
            .error
            .as_deref()
            .unwrap()
            .contains("limit")
    );

    let runtime = MockRuntime::new();
    runtime.set_browser_extract(Ok(BrowserExtractResponse {
        values: BTreeMap::from([(
            "title".to_owned(),
            (0..1025).map(|index| index.to_string()).collect(),
        )]),
    }));
    enqueue_browser(&mut core, "browse", json!({}), None, None);
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.failed, 1);
    assert!(runtime.calls().contains(&"browser_close".to_owned()));
}

#[test]
fn browser_fill_secret_is_rendered_into_secret_string_and_never_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        browser_workflow(
            json!([{
                "type": "fill",
                "selector": "#password",
                "value": "prefix-{{secret:PASSWORD}}"
            }]),
            false,
        ),
    );
    enqueue_browser(&mut core, "browse", json!({}), None, None);
    let token = "fill-secret-8b1f42";
    let runtime = MockRuntime::new();
    let secrets = MapSecretProvider::new().with_secret("PASSWORD", token);
    let summary = run_all(&mut core, &runtime, &secrets);
    assert_eq!(summary.succeeded, 1);

    let fills = runtime.fill_requests();
    assert_eq!(fills.len(), 1);
    assert_eq!(fills[0].selector, "#password");
    assert_eq!(fills[0].value.expose_secret(), "prefix-fill-secret-8b1f42");
    let debug = format!("{:?}", fills[0]);
    assert!(!debug.contains(token));
    assert!(debug.contains("[REDACTED]"));

    let version = core.get_workflow_version("browse", None).unwrap();
    assert!(!version.definition_json.contains(token));
    assert!(!os_contains(dir.path(), token.as_bytes()));
    for log in core.list_execution_logs(10).unwrap() {
        assert!(!format!("{log:?}").contains(token));
    }
}

#[test]
fn unsupported_browser_operation_fails_and_still_closes_session() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        browser_workflow(
            json!([
                {"type": "click", "selector": "#go"},
                {"type": "press", "key": "Enter"}
            ]),
            true,
        ),
    );
    let task = enqueue_browser(&mut core, "browse", json!({}), Some(3), None);
    let runtime = MockRuntime::new();
    runtime.set_press(Err(RuntimeError::Unsupported));
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.requeued, 0);
    assert_eq!(
        runtime.calls(),
        vec![
            "browser_open",
            "browser_navigate",
            "browser_click",
            "browser_press",
            "browser_close"
        ]
    );
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Failed);
    assert!(task.last_error.unwrap().contains("operation unsupported"));
    assert!(core.list_task_artifacts(&task.id).unwrap().is_empty());
}

#[test]
fn intermediate_browser_action_failure_stops_remaining_actions_and_cleans_up() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        browser_workflow(
            json!([
                {"type": "click", "selector": "#go"},
                {"type": "fill", "selector": "#field", "value": "value"},
                {"type": "extract", "rules": [{"name": "title", "selector": "h1"}]}
            ]),
            true,
        ),
    );
    let task = enqueue_browser(&mut core, "browse", json!({}), Some(3), None);
    let runtime = MockRuntime::new();
    runtime.set_fill(Err(RuntimeError::invalid(
        "no-match",
        "selector matched zero elements",
    )));
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.requeued, 0);
    assert_eq!(
        runtime.calls(),
        vec![
            "browser_open",
            "browser_navigate",
            "browser_click",
            "browser_fill",
            "browser_close"
        ]
    );
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Failed);
    assert!(task.side_effect_started);
    assert!(core.list_task_artifacts(&task.id).unwrap().is_empty());
}

#[test]
fn retryable_browser_action_failure_after_side_effect_is_not_requeued() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        browser_workflow(json!([{"type": "click", "selector": "#go"}]), false),
    );
    let task = enqueue_browser(&mut core, "browse", json!({}), Some(3), None);
    let runtime = MockRuntime::new();
    runtime.set_click(Err(RuntimeError::transport("reset", "connection reset")));
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.requeued, 0);
    assert_eq!(
        runtime.calls(),
        vec![
            "browser_open",
            "browser_navigate",
            "browser_click",
            "browser_close"
        ]
    );
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Failed);
    assert!(task.side_effect_started);
    let executions = core.list_task_executions(&task.id).unwrap();
    assert_eq!(executions.len(), 1);
    assert!(executions[0].side_effect_started);
}

#[test]
fn browser_wait_unsatisfied_local_timeout_fails_without_retry_and_closes() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        browser_workflow(
            json!([{
                "type": "wait",
                "target": {"type": "selector", "selector": "#never"},
                "condition": "attached",
                "timeout_ms": 50
            }]),
            false,
        ),
    );
    enqueue_browser(&mut core, "browse", json!({}), Some(3), None);
    let runtime = MockRuntime::new();
    runtime.set_wait(Ok(BrowserWaitResult { satisfied: false }));
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.requeued, 0);
    assert!(runtime.calls().contains(&"browser_close".to_owned()));
}

#[test]
fn browser_action_cancellation_is_finalized_as_cancelled_with_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        browser_workflow(
            json!([
                {"type": "click", "selector": "#go"},
                {"type": "fill", "selector": "#field", "value": "value"}
            ]),
            false,
        ),
    );
    let task = enqueue_browser(&mut core, "browse", json!({}), Some(3), None);
    let task_id = task.id.clone();
    let state_dir = dir.path().to_path_buf();
    let runtime = MockRuntime::new();
    runtime.set_browser_action_hook(move || {
        let mut cancel_core = Core::open(&state_dir, CoreConfig::default()).unwrap();
        let cancelled = cancel_core.request_cancel(&task_id).unwrap();
        assert_eq!(cancelled.status, TaskStatus::Running);
        assert!(cancelled.cancel_requested);
    });
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.cancelled, 1);
    assert_eq!(summary.failed, 0);
    assert_eq!(
        runtime.calls(),
        vec![
            "browser_open",
            "browser_navigate",
            "browser_click",
            "browser_close"
        ]
    );
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Cancelled);
    let executions = core.list_task_executions(&task.id).unwrap();
    assert_eq!(executions[0].status.as_str(), "cancelled");
}

#[test]
fn browser_wait_deadline_interrupts_wait_and_closes_session() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        browser_workflow(
            json!([{
                "type": "wait",
                "target": {"type": "selector", "selector": "#slow"},
                "condition": "visible",
                "timeout_ms": 5000
            }]),
            false,
        ),
    );
    let task = enqueue_browser(&mut core, "browse", json!({}), Some(3), Some(60));
    let runtime = MockRuntime::new();
    runtime.set_wait_delay_ms(5000);
    let started = Instant::now();
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_millis(1000), "{elapsed:?}");
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.failed, 1);
    assert_eq!(summary.requeued, 0);
    assert_eq!(
        runtime.calls(),
        vec![
            "browser_open",
            "browser_navigate",
            "browser_wait_for",
            "browser_close"
        ]
    );
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status, TaskStatus::Failed);
    assert!(task.last_error.unwrap().contains("deadline exceeded"));
    assert!(task.side_effect_started);
}

#[test]
fn browser_actions_receive_the_execution_network_policy() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "browse",
            "network": {
                "schemes": ["https"],
                "allowed_hosts": [{"host": "example.com"}],
                "allowed_ports": [443]
            },
            "steps": [{
                "id": "visit",
                "type": "browser",
                "url": "https://example.com/",
                "actions": [
                    {"type": "click", "selector": "#go"},
                    {"type": "wait", "target": {"type": "navigation"}, "condition": "navigation_complete"}
                ]
            }]
        }),
    );
    enqueue_browser(&mut core, "browse", json!({}), None, None);
    let runtime = MockRuntime::new();
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.succeeded, 1);
    let action_networks = runtime.browser_action_networks();
    assert_eq!(action_networks.len(), 2);
    for policy in action_networks {
        assert!(policy.allows_endpoint(
            prsocial_contracts::NetworkScheme::Https,
            "example.com",
            443,
        ));
        assert!(!policy.default_allow_public);
    }
}

#[test]
fn workflow_validation_rejects_invalid_browser_actions() {
    let cases = [
        json!({"name": "wf", "steps": [{
            "id": "visit", "type": "browser", "url": "https://example.com/",
            "actions": [{"type": "click", "selector": " "}]
        }]}),
        json!({"name": "wf", "steps": [{
            "id": "visit", "type": "browser", "url": "https://example.com/",
            "actions": [{"type": "fill", "selector": "", "value": "x"}]
        }]}),
        json!({"name": "wf", "steps": [{
            "id": "visit", "type": "browser", "url": "https://example.com/",
            "actions": [{"type": "press", "key": "NotAKey"}]
        }]}),
        json!({"name": "wf", "steps": [{
            "id": "visit", "type": "browser", "url": "https://example.com/",
            "actions": [{
                "type": "wait",
                "target": {"type": "selector", "selector": "#ready"},
                "condition": "navigation_complete"
            }]
        }]}),
        json!({"name": "wf", "steps": [{
            "id": "visit", "type": "browser", "url": "https://example.com/",
            "actions": [{
                "type": "wait",
                "target": {"type": "navigation"},
                "condition": "visible"
            }]
        }]}),
        json!({"name": "wf", "steps": [{
            "id": "visit", "type": "browser", "url": "https://example.com/",
            "actions": [{"type": "extract", "rules": []}]
        }]}),
        json!({"name": "wf", "steps": [{
            "id": "visit", "type": "browser", "url": "https://example.com/",
            "actions": [{
                "type": "extract",
                "rules": [{"name": "bad name", "selector": "h1"}]
            }]
        }]}),
        json!({"name": "wf", "steps": [{
            "id": "visit", "type": "browser", "url": "https://example.com/",
            "actions": [{
                "type": "extract",
                "rules": [{"name": "link", "selector": "a", "mode": "attribute"}]
            }]
        }]}),
        json!({"name": "wf", "steps": [{
            "id": "visit", "type": "browser", "url": "https://example.com/",
            "actions": [
                {"type": "extract", "rules": [{"name": "title", "selector": "h1"}]},
                {"type": "extract", "rules": [{"name": "title", "selector": "h2"}]}
            ]
        }]}),
    ];
    for case in cases {
        let definition: WorkflowDefinition = serde_json::from_value(case).unwrap();
        let err = definition.validate().unwrap_err();
        assert!(
            matches!(err, prsocial_core::CoreError::InvalidInput(_)),
            "{err}"
        );
    }

    assert!(
        serde_json::from_value::<WorkflowDefinition>(json!({
            "name": "wf",
            "steps": [{
                "id": "visit", "type": "browser", "url": "https://example.com/",
                "actions": [{"type": "click", "selector": "#go", "extra": true}]
            }]
        }))
        .is_err()
    );
}

#[test]
fn browser_wait_targets_reject_unknown_fields_and_round_trip() {
    for condition in ["attached", "visible", "hidden", "detached"] {
        let target = json!({"type": "selector", "selector": "#ready"});
        let definition: WorkflowDefinition = serde_json::from_value(json!({
            "name": "wf",
            "steps": [{
                "id": "visit", "type": "browser", "url": "https://example.com/",
                "actions": [{"type": "wait", "target": target, "condition": condition}]
            }]
        }))
        .unwrap();
        definition.validate().unwrap();
        let serialized = serde_json::to_value(&definition).unwrap();
        assert_eq!(serialized["steps"][0]["actions"][0]["target"], target);
        let reparsed: WorkflowDefinition = serde_json::from_value(serialized).unwrap();
        assert_eq!(reparsed, definition);
    }

    let navigation = json!({"type": "navigation"});
    let definition: WorkflowDefinition = serde_json::from_value(json!({
        "name": "wf",
        "steps": [{
            "id": "visit", "type": "browser", "url": "https://example.com/",
            "actions": [{
                "type": "wait",
                "target": navigation,
                "condition": "navigation_complete"
            }]
        }]
    }))
    .unwrap();
    definition.validate().unwrap();
    let serialized = serde_json::to_value(&definition).unwrap();
    assert_eq!(serialized["steps"][0]["actions"][0]["target"], navigation);
    let reparsed: WorkflowDefinition = serde_json::from_value(serialized).unwrap();
    assert_eq!(reparsed, definition);

    for target in [
        json!({"type": "navigation", "bogus": true}),
        json!({"type": "selector", "selector": "#ready", "bogus": true}),
    ] {
        let result = serde_json::from_value::<WorkflowDefinition>(json!({
            "name": "wf",
            "steps": [{
                "id": "visit", "type": "browser", "url": "https://example.com/",
                "actions": [{
                    "type": "wait",
                    "target": target,
                    "condition": if target["type"] == "navigation" {
                        "navigation_complete"
                    } else {
                        "visible"
                    }
                }]
            }]
        }));
        assert!(result.is_err());
    }
}
