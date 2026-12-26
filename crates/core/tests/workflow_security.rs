mod common;

use common::{add_workflow, example_config, parse_workflow, run_all};
use prsocial_contracts::NetworkScheme;
use prsocial_core::{
    Core, CoreConfig, CoreError, EnqueueTask, MapSecretProvider, SecretProvider, StepAction,
    StepDefinition, TemplateContext, WorkflowDefinition, render_template,
};
use serde_json::json;

fn enqueue(core: &mut Core, workflow: &str) -> prsocial_core::Task {
    core.enqueue_task(EnqueueTask {
        workflow_name: workflow.to_owned(),
        version: None,
        input: json!({}),
        scheduled_at_ms: None,
        max_attempts: None,
        timeout_ms: None,
        account: None,
        persist_session: false,
        idempotency_key: None,
    })
    .unwrap()
    .task
}

#[test]
fn workflow_versions_are_immutable_and_monotonic() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), CoreConfig::default()).unwrap();
    let v1 = add_workflow(
        &mut core,
        json!({
            "name": "wf",
            "steps": [{"id": "check", "type": "assert", "actual": "one", "equals": "one"}]
        }),
    );
    assert_eq!(v1.version, 1);
    let v2 = core
        .update_workflow(parse_workflow(json!({
            "name": "wf",
            "steps": [{"id": "check", "type": "assert", "actual": "two", "equals": "two"}]
        })))
        .unwrap();
    assert_eq!(v2.version, 2);
    assert_ne!(v1.id, v2.id);
    assert_eq!(core.list_workflow_versions("wf").unwrap(), vec![1, 2]);

    let old = core.get_workflow_version("wf", Some(1)).unwrap();
    match &old.definition.steps[0].action {
        StepAction::Assert(step) => assert_eq!(step.actual, "one"),
        _ => panic!("expected assert step"),
    }
    let latest = core.get_workflow_version("wf", None).unwrap();
    match &latest.definition.steps[0].action {
        StepAction::Assert(step) => assert_eq!(step.actual, "two"),
        _ => panic!("expected assert step"),
    }
    assert_eq!(old.definition_json, v1.definition_json);

    assert!(matches!(
        core.add_workflow(parse_workflow(json!({
            "name": "wf",
            "steps": [{"id": "a", "type": "sleep", "millis": 0}]
        }))),
        Err(CoreError::Conflict(_))
    ));
}

#[test]
fn workflow_validation_rejects_bad_steps() {
    let cases = [
        json!({"name": "wf", "steps": []}),
        json!({"name": "wf", "steps": [
            {"id": "a", "type": "sleep", "millis": 0},
            {"id": "a", "type": "sleep", "millis": 0}
        ]}),
        json!({"name": "wf", "steps": [{"id": "bad id", "type": "sleep", "millis": 0}]}),
        json!({"name": "wf", "steps": [{"id": "a", "type": "sleep", "millis": 60001}]}),
        json!({"name": "wf", "steps": [{"id": "a", "type": "assert", "actual": "x"}]}),
        json!({"name": "wf", "steps": [
            {"id": "a", "type": "assert", "actual": "x", "equals": "x", "not_empty": true}
        ]}),
        json!({"name": "wf", "steps": [{"id": "a", "type": "extract", "source_step": "x", "rules": []}]}),
    ];
    for case in cases {
        let definition: WorkflowDefinition = serde_json::from_value(case).unwrap();
        let err = definition.validate().unwrap_err();
        assert!(matches!(err, CoreError::InvalidInput(_)), "{err}");
    }
}

#[test]
fn workflow_json_cannot_enable_or_widen_network_policy() {
    let trusted_field_top = json!({
        "name": "wf",
        "default_allow_public": true,
        "steps": [{"id": "get", "type": "http", "method": "get", "url": "https://example.com"}]
    });
    assert!(serde_json::from_value::<WorkflowDefinition>(trusted_field_top).is_err());

    let trusted_field_network = json!({
        "name": "wf",
        "network": {"default_allow_public": true},
        "steps": [{"id": "get", "type": "http", "method": "get", "url": "https://example.com"}]
    });
    assert!(serde_json::from_value::<WorkflowDefinition>(trusted_field_network).is_err());

    let private_field_network = json!({
        "name": "wf",
        "network": {"allow_private_addresses": true},
        "steps": [{"id": "get", "type": "http", "method": "get", "url": "https://example.com"}]
    });
    assert!(serde_json::from_value::<WorkflowDefinition>(private_field_network).is_err());

    let unknown_step_field = json!({
        "name": "wf",
        "steps": [{"id": "get", "type": "http", "method": "get", "url": "https://example.com", "extra": true}]
    });
    // Extra fields on the concrete action are rejected via deny_unknown_fields.
    assert!(serde_json::from_value::<WorkflowDefinition>(unknown_step_field).is_err());
}

#[test]
fn workflow_network_narrowing_is_enforced_before_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), CoreConfig::default()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "wide",
            "network": {
                "schemes": ["https"],
                "allowed_hosts": [{"host": "example.com"}],
                "allowed_ports": [443]
            },
            "steps": [{"id": "get", "type": "http", "method": "get", "url": "https://example.com"}]
        }),
    );
    let task = enqueue(&mut core, "wide");
    let runtime = common::MockRuntime::new();
    let secrets = MapSecretProvider::new();
    let summary = run_all(&mut core, &runtime, &secrets);
    assert_eq!(summary.failed, 1);
    assert!(runtime.http_requests().is_empty());
    let task = core.get_task(&task.id).unwrap();
    assert_eq!(task.status.as_str(), "failed");
    assert!(task.last_error.unwrap().contains("policy"));
}

#[test]
fn workflow_narrows_trusted_policy_and_deny_all_default_is_forwarded() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "narrow",
            "network": {
                "schemes": ["https"],
                "allowed_hosts": [{"host": "example.com"}],
                "allowed_ports": [443]
            },
            "steps": [{"id": "get", "type": "http", "method": "get", "url": "https://example.com"}]
        }),
    );
    let runtime = common::MockRuntime::new();
    enqueue(&mut core, "narrow");
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.succeeded, 1);
    let policy = &runtime.networks()[0];
    assert!(policy.allows_scheme(NetworkScheme::Https));
    assert!(policy.allows_endpoint(NetworkScheme::Https, "example.com", 443));
    assert!(!policy.allows_endpoint(NetworkScheme::Http, "example.com", 443));
    assert!(!policy.default_allow_public);
    assert!(!policy.allow_private_addresses);

    // Default Core config is deny-all and must remain deny-all for a workflow
    // without trusted configuration.
    let dir2 = tempfile::tempdir().unwrap();
    let mut deny_core = Core::open(dir2.path(), CoreConfig::default()).unwrap();
    add_workflow(
        &mut deny_core,
        json!({
            "name": "plain",
            "steps": [{"id": "get", "type": "http", "method": "get", "url": "https://example.com"}]
        }),
    );
    let deny_runtime = common::MockRuntime::new();
    enqueue(&mut deny_core, "plain");
    run_all(&mut deny_core, &deny_runtime, &MapSecretProvider::new());
    let policy = &deny_runtime.networks()[0];
    assert!(policy.schemes.is_empty());
    assert!(policy.allowed_hosts.is_empty());
    assert!(policy.allowed_ports.is_empty());
    assert!(!policy.default_allow_public);
    assert!(!policy.allow_private_addresses);
}

#[test]
fn workflow_cannot_widen_trusted_host_allowlist() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = Core::open(dir.path(), example_config()).unwrap();
    add_workflow(
        &mut core,
        json!({
            "name": "evil",
            "network": {
                "schemes": ["https"],
                "allowed_hosts": [{"host": "evil.example"}],
                "allowed_ports": [443]
            },
            "steps": [{"id": "get", "type": "http", "method": "get", "url": "https://evil.example"}]
        }),
    );
    let task = enqueue(&mut core, "evil");
    let runtime = common::MockRuntime::new();
    let summary = run_all(&mut core, &runtime, &MapSecretProvider::new());
    assert_eq!(summary.failed, 1);
    assert!(runtime.http_requests().is_empty());
    assert_eq!(core.get_task(&task.id).unwrap().status.as_str(), "failed");
}

#[test]
fn templates_render_inputs_steps_vars_and_secrets_without_leaking() {
    let secrets = MapSecretProvider::new()
        .with_secret("API_TOKEN", "super-secret-value-123")
        .with_secret("EMPTY", "");
    let mut ctx = TemplateContext::new(json!({
        "user": {"name": "alice", "tags": ["one", "two"]},
        "count": 2,
        "flag": true
    }));
    ctx.vars.insert(
        "token".to_owned(),
        prsocial_core::Rendered::secret("var-secret"),
    );
    ctx.insert_step_output("get", json!({"status": 200, "body": "hello"}));

    let rendered = render_template(
        "{{input.user.name}}/{{input.user.tags.1}}/{{input.count}}/{{input.flag}}/{{steps.get.status}}",
        &ctx,
        &secrets,
    )
    .unwrap();
    assert_eq!(rendered.expose(), "alice/two/2/true/200");
    assert!(!rendered.is_secret());

    let secret = render_template("Bearer {{secret:API_TOKEN}}", &ctx, &secrets).unwrap();
    assert_eq!(secret.expose(), "Bearer super-secret-value-123");
    assert!(secret.is_secret());
    assert!(!format!("{secret:?}").contains("super-secret-value-123"));
    let wrapped = render_template("{{vars.token}}", &ctx, &secrets).unwrap();
    assert!(!format!("{wrapped:?}").contains("var-secret"));
    let empty = render_template("x{{secret:EMPTY}}y", &ctx, &secrets).unwrap();
    assert_eq!(empty.expose(), "xy");
    assert!(empty.is_secret());

    let missing = render_template("{{secret:NOPE}}", &ctx, &secrets).unwrap_err();
    assert!(matches!(&missing, CoreError::SecretMissing(name) if name == "NOPE"));
    assert!(!missing.to_string().contains("super-secret"));

    for bad in [
        "{{",
        "{{}}",
        "{{unknown.value}}",
        "{{input.missing}}",
        "{{input.user.tags.9}}",
        "{{input.user.name.extra}}",
        "{{vars.missing}}",
        "{{steps.missing}}",
        "{{secret:bad-name}}",
        "{{secret:../KEY}}",
    ] {
        assert!(render_template(bad, &ctx, &secrets).is_err(), "{bad}");
    }

    let provider = MapSecretProvider::new().with_secret("KEY", "top-secret");
    assert!(!format!("{provider:?}").contains("top-secret"));
    let value = provider.get("KEY").unwrap();
    assert_eq!(value.expose_secret(), "top-secret");
    assert!(!format!("{value:?}").contains("top-secret"));
    assert!(!format!("{value}").contains("top-secret"));
}

#[test]
fn step_side_effect_classification() {
    let read_only = parse_workflow(json!({
        "name": "r",
        "steps": [
            {"id": "g", "type": "http", "method": "get", "url": "https://example.com"},
            {"id": "h", "type": "http", "method": "head", "url": "https://example.com"},
            {"id": "a", "type": "assert", "actual": "x", "equals": "x"},
            {"id": "s", "type": "sleep", "millis": 0}
        ]
    }));
    assert!(!read_only.has_side_effect());
    for method in ["post", "put", "patch", "delete"] {
        let def = parse_workflow(json!({
            "name": "w",
            "steps": [{"id": "x", "type": "http", "method": method, "url": "https://example.com"}]
        }));
        assert!(def.has_side_effect(), "{method}");
    }
    let browser = parse_workflow(json!({
        "name": "b",
        "steps": [{"id": "visit", "type": "browser", "url": "https://example.com"}]
    }));
    assert!(browser.has_side_effect());
    let _: &StepDefinition = &browser.steps[0];
}
