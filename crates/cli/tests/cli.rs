use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use prsocial_core::{Core, CoreConfig, ExecutionStatus, TaskStatus, now_ms};
use serde_json::{Value, json};
use tempfile::TempDir;

struct Env {
    _tmp: TempDir,
    state: PathBuf,
    fixtures: PathBuf,
}

impl Env {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let fixtures = tmp.path().join("fixtures");
        std::fs::create_dir_all(&fixtures).unwrap();
        Self {
            _tmp: tmp,
            state,
            fixtures,
        }
    }

    fn write_fixture(&self, name: &str, value: &Value) -> PathBuf {
        let path = self.fixtures.join(name);
        std::fs::write(&path, serde_json::to_string_pretty(value).unwrap()).unwrap();
        path
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_prsocial"))
            .arg("--state-dir")
            .arg(&self.state)
            .args(args)
            .output()
            .unwrap()
    }

    fn run_with_env(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_prsocial"));
        command.arg("--state-dir").arg(&self.state).args(args);
        for (key, value) in envs {
            command.env(key, value);
        }
        command.output().unwrap()
    }

    fn open_core(&self) -> Core {
        Core::open(&self.state, CoreConfig::default()).unwrap()
    }
}

fn assert_ok(out: &Output) -> String {
    assert!(
        out.status.success(),
        "command failed: status={:?}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn parse_json(out: &Output) -> Value {
    let stdout = assert_ok(out);
    serde_json::from_str(&stdout).unwrap_or_else(|err| panic!("invalid JSON: {err}\n{stdout}"))
}

fn assert_fails(out: &Output, needle: &str) {
    assert!(
        !out.status.success(),
        "command unexpectedly succeeded: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(needle),
        "stderr did not contain {needle:?}: {stderr}"
    );
}

fn path_str(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn help_and_invalid_usage_are_clean() {
    let out = Command::new(env!("CARGO_BIN_EXE_prsocial"))
        .arg("--help")
        .output()
        .unwrap();
    let text = assert_ok(&out);
    for expected in [
        "workflow",
        "enqueue",
        "run",
        "task",
        "logs",
        "stats",
        "doctor",
        "account",
        "connector",
        "network",
    ] {
        assert!(text.contains(expected), "help missing {expected}: {text}");
    }
    let out = Command::new(env!("CARGO_BIN_EXE_prsocial"))
        .args(["workflow", "nope"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn workflow_add_update_show_list_and_versions_use_immutable_snapshots() {
    let env = Env::new();
    let v1_file = env.write_fixture(
        "v1.json",
        &json!({
            "name": "wf",
            "steps": [{"id": "check", "type": "assert", "actual": "one", "equals": "one"}]
        }),
    );
    let v2_file = env.write_fixture(
        "v2.json",
        &json!({
            "name": "wf",
            "steps": [{"id": "check", "type": "assert", "actual": "two", "equals": "two"}]
        }),
    );

    let out = env.run(&["workflow", "add", path_str(&v1_file)]);
    assert!(assert_ok(&out).contains("version 1"));

    let list = parse_json(&env.run(&["workflow", "list", "--json"]));
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "wf");

    let show1 = parse_json(&env.run(&["workflow", "show", "wf", "--json"]));
    assert_eq!(show1["version"], 1);
    assert_eq!(show1["definition"]["steps"][0]["actual"], "one");

    let out = env.run(&["workflow", "update", path_str(&v2_file)]);
    assert!(assert_ok(&out).contains("version 2"));

    let versions = parse_json(&env.run(&["workflow", "versions", "wf", "--json"]));
    assert_eq!(versions, json!([1, 2]));

    let show_latest = parse_json(&env.run(&["workflow", "show", "wf", "--json"]));
    assert_eq!(show_latest["version"], 2);
    assert_eq!(show_latest["definition"]["steps"][0]["actual"], "two");

    let show_old = parse_json(&env.run(&["workflow", "show", "wf", "--version", "1", "--json"]));
    assert_eq!(show_old["version"], 1);
    assert_eq!(show_old["definition"]["steps"][0]["actual"], "one");

    let duplicate = env.run(&["workflow", "add", path_str(&v1_file)]);
    assert_fails(&duplicate, "conflict");

    let trusted = env.write_fixture(
        "trusted.json",
        &json!({
            "name": "bad",
            "default_allow_public": true,
            "steps": [{"id": "s", "type": "sleep", "millis": 0}]
        }),
    );
    let bad = env.run(&["workflow", "add", path_str(&trusted)]);
    assert_fails(&bad, "unknown field");

    let missing = env.run(&["workflow", "show", "missing"]);
    assert_fails(&missing, "not found");
}

#[test]
fn enqueue_idempotency_task_list_show_cancel_and_retry() {
    let env = Env::new();
    let wf_file = env.write_fixture(
        "wf.json",
        &json!({
            "name": "wf",
            "steps": [{"id": "s", "type": "sleep", "millis": 0}]
        }),
    );
    assert_ok(&env.run(&["workflow", "add", path_str(&wf_file)]));

    let input_file = env.write_fixture("input.json", &json!({"x": 1}));
    let out = env.run(&[
        "enqueue",
        "wf",
        "--input",
        path_str(&input_file),
        "--idempotency-key",
        "key-1",
        "--json",
    ]);
    let first = parse_json(&out);
    assert_eq!(first["created"], true);
    assert_eq!(first["task"]["status"], "queued");
    assert_eq!(first["task"]["input_json"], "{\"x\":1}");
    let task_id = first["task"]["id"].as_str().unwrap().to_owned();

    let out = env.run(&[
        "enqueue",
        "wf",
        "--input-json",
        "{\"x\":2}",
        "--idempotency-key",
        "key-1",
        "--json",
    ]);
    let second = parse_json(&out);
    assert_eq!(second["created"], false);
    assert_eq!(second["task"]["id"], task_id.as_str());

    let future_at = (now_ms() + 3_600_000).to_string();
    let future = parse_json(&env.run(&["enqueue", "wf", "--at", &future_at, "--json"]));
    assert_eq!(future["created"], true);
    assert_eq!(
        future["task"]["scheduled_at_ms"].as_i64().unwrap(),
        future_at.parse::<i64>().unwrap()
    );

    let tasks = parse_json(&env.run(&["task", "list", "--json"]));
    assert_eq!(tasks.as_array().unwrap().len(), 2);
    let queued = parse_json(&env.run(&["task", "list", "--status", "queued", "--json"]));
    assert_eq!(queued.as_array().unwrap().len(), 2);

    let shown = parse_json(&env.run(&["task", "show", &task_id, "--json"]));
    assert_eq!(shown["task"]["id"], task_id.as_str());
    assert_eq!(shown["executions"], json!([]));
    assert_eq!(shown["artifacts"], json!([]));

    let out = env.run(&["task", "cancel", &task_id]);
    assert!(assert_ok(&out).contains("status=cancelled"));
    let cancelled = parse_json(&env.run(&["task", "show", &task_id, "--json"]));
    assert_eq!(cancelled["task"]["status"], "cancelled");
    assert_eq!(cancelled["task"]["cancel_requested"], true);

    let out = env.run(&["task", "retry", &task_id]);
    assert!(assert_ok(&out).contains("fresh execution id"));
    let retried = parse_json(&env.run(&["task", "show", &task_id, "--json"]));
    assert_eq!(retried["task"]["status"], "queued");

    assert_fails(
        &env.run(&["task", "list", "--status", "bogus"]),
        "invalid task status",
    );
    assert_fails(&env.run(&["task", "cancel", "task_missing"]), "not found");
}

#[test]
fn accounts_connectors_and_network_configuration_round_trip() {
    let env = Env::new();
    assert_ok(&env.run(&["account", "create", "alice", "--persist-session"]));
    let accounts = parse_json(&env.run(&["account", "list", "--json"]));
    assert_eq!(accounts.as_array().unwrap().len(), 1);
    assert_eq!(accounts[0]["name"], "alice");
    assert_eq!(accounts[0]["persist_session"], true);
    assert_eq!(accounts[0]["has_snapshot_updated_at_ms"], false);
    assert!(
        !String::from_utf8_lossy(&env.run(&["account", "show", "alice", "--json"]).stdout)
            .contains("snapshot_bytes")
    );

    assert_ok(&env.run(&["account", "set-persist", "alice", "false"]));
    let alice = parse_json(&env.run(&["account", "show", "alice", "--json"]));
    assert_eq!(alice["persist_session"], false);
    assert_ok(&env.run(&["account", "clear-snapshot", "alice"]));
    assert_fails(&env.run(&["account", "create", "alice"]), "already exists");
    assert_fails(
        &env.run(&["account", "set-persist", "alice", "maybe"]),
        "true or false",
    );

    let connector_file = env.write_fixture(
        "connector.json",
        &json!({"endpoint": "https://connector.example", "retries": 2}),
    );
    assert_ok(&env.run(&["connector", "set", "crm", path_str(&connector_file)]));
    let connector = parse_json(&env.run(&["connector", "get", "crm", "--json"]));
    assert_eq!(connector["endpoint"], "https://connector.example");
    assert_eq!(connector["retries"], 2);
    assert_eq!(
        parse_json(&env.run(&["connector", "list", "--json"])),
        json!(["crm"])
    );
    let array_file = env.write_fixture("array.json", &json!([1, 2]));
    assert_fails(
        &env.run(&["connector", "set", "bad", path_str(&array_file)]),
        "JSON object",
    );
    assert_fails(&env.run(&["connector", "get", "missing"]), "not found");

    let defaults = parse_json(&env.run(&["network", "show", "--json"]));
    assert_eq!(defaults["schemes"], json!([]));
    assert_eq!(defaults["allowed_hosts"], json!([]));
    assert_eq!(defaults["allowed_ports"], json!([]));
    assert_eq!(defaults["default_allow_public"], false);
    assert_eq!(defaults["allow_private_addresses"], false);
    assert_eq!(defaults["max_redirects"], 5);

    let network_file = env.write_fixture(
        "network.json",
        &json!({
            "schemes": ["https"],
            "allowed_hosts": [{"host": "example.com", "include_subdomains": true}],
            "allowed_ports": [443],
            "max_redirects": 2,
            "max_response_bytes": 1048576,
            "default_allow_public": false,
            "allow_private_addresses": false
        }),
    );
    assert_ok(&env.run(&["network", "set", path_str(&network_file)]));
    let shown = parse_json(&env.run(&["network", "show", "--json"]));
    assert_eq!(shown["schemes"], json!(["https"]));
    assert_eq!(shown["allowed_hosts"][0]["host"], "example.com");
    assert_eq!(shown["allowed_ports"], json!([443]));
    assert_eq!(shown["max_redirects"], 2);
    assert_eq!(shown["max_response_bytes"], 1048576);

    let bad_network = env.write_fixture(
        "bad-network.json",
        &json!({"schemes": ["https"], "surprise": true}),
    );
    assert_fails(
        &env.run(&["network", "set", path_str(&bad_network)]),
        "unknown field",
    );
    let still = parse_json(&env.run(&["network", "show", "--json"]));
    assert_eq!(still["schemes"], json!(["https"]));

    let reset = parse_json(&env.run(&["network", "reset", "--json"]));
    assert_eq!(reset["schemes"], json!([]));
    assert_eq!(reset["default_allow_public"], false);
    assert_eq!(reset["allow_private_addresses"], false);
}

#[test]
fn run_due_fails_closed_without_linked_runtime_and_does_not_claim_tasks() {
    let env = Env::new();
    let wf_file = env.write_fixture(
        "wf.json",
        &json!({
            "name": "wf",
            "steps": [{"id": "s", "type": "sleep", "millis": 0}]
        }),
    );
    assert_ok(&env.run(&["workflow", "add", path_str(&wf_file)]));
    let task = parse_json(&env.run(&["enqueue", "wf", "--json"]));
    let task_id = task["task"]["id"].as_str().unwrap().to_owned();

    let out = env.run(&["run", "--due"]);
    assert_fails(&out, "runtime unavailable");
    let out = env.run(&["run"]);
    assert_fails(&out, "only 'prsocial run --due' is supported");

    let shown = parse_json(&env.run(&["task", "show", &task_id, "--json"]));
    assert_eq!(shown["task"]["status"], "queued");
    assert_eq!(shown["executions"], json!([]));

    let doctor = parse_json(&env.run(&["doctor", "--json"]));
    assert_eq!(doctor["healthy"], true);
    assert_eq!(doctor["integrity_check"], "ok");
    assert_eq!(doctor["schema_version"], 1);
    assert_eq!(doctor["worker_lock_available"], true);
    assert_eq!(doctor["runtime_available"], false);
}

#[test]
fn run_due_with_unavailable_runtime_does_not_create_state_paths() {
    let env = Env::new();
    assert!(!env.state.exists());

    let out = env.run(&["run", "--due"]);
    assert_fails(&out, "runtime unavailable");
    assert!(!env.state.exists(), "run --due created the state directory");
    assert!(!env.state.join("artifacts").exists());
    assert!(!env.state.join("prsocial.db").exists());

    let out = env.run(&["run"]);
    assert_fails(&out, "only 'prsocial run --due' is supported");
    assert!(
        !env.state.exists(),
        "invalid run created the state directory"
    );
}

#[test]
fn logs_task_show_stats_and_doctor_report_execution_history() {
    let env = Env::new();
    let wf_file = env.write_fixture(
        "wf.json",
        &json!({
            "name": "wf",
            "steps": [{"id": "s", "type": "sleep", "millis": 0}]
        }),
    );
    assert_ok(&env.run(&["workflow", "add", path_str(&wf_file)]));
    let task = parse_json(&env.run(&["enqueue", "wf", "--json"]));
    let task_id = task["task"]["id"].as_str().unwrap().to_owned();

    {
        let mut core = env.open_core();
        let (claimed, execution) = core.claim_next_due(now_ms()).unwrap().unwrap();
        assert_eq!(claimed.id, task_id);
        assert_eq!(
            core.finish_execution(
                &claimed.id,
                &execution.id,
                ExecutionStatus::Failed,
                TaskStatus::Failed,
                Some("synthetic boom"),
                now_ms(),
            )
            .unwrap(),
            Some(TaskStatus::Failed)
        );
    }

    let logs = parse_json(&env.run(&["logs", "--json"]));
    assert_eq!(logs.as_array().unwrap().len(), 1);
    assert_eq!(logs[0]["task_id"], task_id.as_str());
    assert_eq!(logs[0]["workflow_name"], "wf");
    assert_eq!(logs[0]["status"], "failed");
    assert_eq!(logs[0]["error"], "synthetic boom");
    let human_logs = assert_ok(&env.run(&["logs", "--limit", "1"]));
    assert!(human_logs.contains(&task_id));
    assert!(human_logs.contains("synthetic boom"));

    let shown = parse_json(&env.run(&["task", "show", &task_id, "--json"]));
    assert_eq!(shown["task"]["status"], "failed");
    assert_eq!(shown["task"]["last_error"], "synthetic boom");
    assert_eq!(shown["executions"].as_array().unwrap().len(), 1);
    assert_eq!(shown["executions"][0]["attempt_number"], 1);
    assert_eq!(shown["executions"][0]["status"], "failed");

    let stats = parse_json(&env.run(&["stats", "--json"]));
    assert_eq!(stats["workflows"], 1);
    assert_eq!(stats["workflow_versions"], 1);
    assert_eq!(stats["tasks_by_status"]["failed"], 1);
    assert_eq!(stats["executions_by_status"]["failed"], 1);
    let human_stats = assert_ok(&env.run(&["stats"]));
    assert!(human_stats.contains("tasks[failed]: 1"));

    let doctor = parse_json(&env.run(&["diagnose", "--json"]));
    assert_eq!(doctor["healthy"], true);
    assert_eq!(doctor["stats"]["tasks_by_status"]["failed"], 1);
}

#[test]
fn cli_workflow_output_never_contains_resolved_secret_values() {
    let env = Env::new();
    let token = "cli-secret-token-xyz";
    let wf_file = env.write_fixture(
        "secret-wf.json",
        &json!({
            "name": "secretwf",
            "steps": [{
                "id": "get",
                "type": "http",
                "method": "get",
                "url": "https://example.com",
                "headers": {"Authorization": "Bearer {{secret:API_TOKEN}}"}
            }]
        }),
    );
    let out = env.run_with_env(
        &["workflow", "add", path_str(&wf_file)],
        &[("PRSOCIAL_SECRET_API_TOKEN", token)],
    );
    assert!(!assert_ok(&out).contains(token));
    let out = env.run_with_env(
        &["workflow", "show", "secretwf"],
        &[("PRSOCIAL_SECRET_API_TOKEN", token)],
    );
    let shown = assert_ok(&out);
    assert!(shown.contains("{{secret:API_TOKEN}}"));
    assert!(!shown.contains(token));
    let out = env.run_with_env(
        &["doctor", "--json"],
        &[("PRSOCIAL_SECRET_API_TOKEN", token)],
    );
    assert!(!assert_ok(&out).contains(token));
}
