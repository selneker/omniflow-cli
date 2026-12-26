use std::fs;
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand};
use prsocial_contracts::{Runtime, TrustedNetworkConfig};
use prsocial_core::{
    Account, ArtifactMeta, Core, CoreConfig, CoreError, CoreResult, EnqueueTask, ExecutionLog,
    ExecutionRecord, SecretProvider, Stats, Task, TaskStatus, Worker, Workflow, WorkflowDefinition,
    WorkflowVersion,
};
use serde_json::{Value, json};

const DEFAULT_LIST_LIMIT: usize = 50;

#[derive(Debug, Parser)]
#[command(
    name = "prsocial",
    version,
    about = "PR.SOCIAL CLI: local-first workflow queue, execution, and diagnostics"
)]
pub struct Cli {
    /// Local state directory (default: $PRSOCIAL_STATE_DIR or
    /// $XDG_DATA_HOME/prsocial or ~/.local/share/prsocial).
    #[arg(long, global = true, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage immutable workflow definitions and versions.
    Workflow {
        #[command(subcommand)]
        command: WorkflowCommand,
    },
    /// Queue a task for a workflow version.
    Enqueue(EnqueueArgs),
    /// Run due tasks with the configured Runtime.
    Run(RunArgs),
    /// Inspect and control tasks.
    Task {
        #[command(subcommand)]
        command: TaskCommand,
    },
    /// Show execution attempt logs.
    Logs(LogsArgs),
    /// Show store statistics.
    Stats(StatsArgs),
    /// Run local diagnostics.
    #[command(alias = "diagnose")]
    Doctor(DoctorArgs),
    /// Manage accounts and opaque session snapshots.
    Account {
        #[command(subcommand)]
        command: AccountCommand,
    },
    /// Manage connector configuration records.
    Connector {
        #[command(subcommand)]
        command: ConnectorCommand,
    },
    /// Inspect or update trusted network configuration.
    Network {
        #[command(subcommand)]
        command: NetworkCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum WorkflowCommand {
    /// Add a new workflow from a JSON file.
    Add { file: PathBuf },
    /// Create a new immutable version of an existing workflow.
    Update { file: PathBuf },
    /// List workflows.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show a workflow version (latest by default).
    Show {
        name: String,
        #[arg(long)]
        version: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// List version numbers for a workflow.
    Versions {
        name: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct EnqueueArgs {
    pub workflow: String,
    #[arg(long)]
    pub version: Option<u32>,
    #[arg(long, value_name = "FILE", conflicts_with = "input_json")]
    pub input: Option<PathBuf>,
    #[arg(long, value_name = "JSON", conflicts_with = "input")]
    pub input_json: Option<String>,
    /// Unix timestamp in milliseconds; defaults to now.
    #[arg(long, value_name = "UNIX_MS")]
    pub at: Option<i64>,
    #[arg(long)]
    pub max_attempts: Option<u32>,
    #[arg(long)]
    pub timeout_ms: Option<u64>,
    #[arg(long)]
    pub account: Option<String>,
    #[arg(long)]
    pub persist_session: bool,
    #[arg(long)]
    pub idempotency_key: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Process tasks that are currently due (scheduled_at_ms <= now).
    #[arg(long)]
    pub due: bool,
    /// Maximum number of claims in this invocation.
    #[arg(long)]
    pub limit: Option<usize>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum TaskCommand {
    /// List tasks, newest first.
    List {
        #[arg(long, value_parser = parse_task_status)]
        status: Option<TaskStatus>,
        #[arg(long, default_value_t = DEFAULT_LIST_LIMIT)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Show a task with its execution history and artifact metadata.
    Show {
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// Cancel a queued task or request cancellation of a running task.
    Cancel { id: String },
    /// Manually retry a failed, cancelled, or interrupted task with a fresh execution.
    Retry { id: String },
}

#[derive(Debug, Args)]
pub struct LogsArgs {
    #[arg(long, default_value_t = DEFAULT_LIST_LIMIT)]
    pub limit: usize,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct StatsArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum AccountCommand {
    /// Create an account.
    Create {
        name: String,
        #[arg(long)]
        persist_session: bool,
    },
    /// List accounts without exposing snapshot contents.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show one account without exposing snapshot contents.
    Show {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Enable or disable session snapshot persistence for an account.
    SetPersist { name: String, value: String },
    /// Delete an account's stored opaque session snapshot.
    ClearSnapshot { name: String },
}

#[derive(Debug, Subcommand)]
pub enum ConnectorCommand {
    /// Store or replace a connector JSON object from a file.
    Set { name: String, file: PathBuf },
    /// Show a connector configuration.
    Get {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// List connector names.
    List {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum NetworkCommand {
    /// Show the persisted/effective trusted network configuration.
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Replace trusted network configuration from a JSON file.
    Set { file: PathBuf },
    /// Reset trusted network configuration to deny-all.
    Reset {
        #[arg(long)]
        json: bool,
    },
}

pub fn execute(
    cli: Cli,
    runtime: Option<&dyn Runtime>,
    secrets: &dyn SecretProvider,
) -> CoreResult<()> {
    let state_dir = resolve_state_dir(&cli)?;
    if let Command::Run(args) = &cli.command {
        validate_run_args(args)?;
        require_runtime(runtime)?;
    }
    let mut core = Core::open(state_dir, CoreConfig::default())?;
    match cli.command {
        Command::Workflow { command } => handle_workflow(&mut core, command),
        Command::Enqueue(args) => handle_enqueue(&mut core, args),
        Command::Run(args) => handle_run(&mut core, runtime, secrets, args),
        Command::Task { command } => handle_task(&mut core, command),
        Command::Logs(args) => handle_logs(&core, args),
        Command::Stats(args) => handle_stats(&core, args),
        Command::Doctor(args) => handle_doctor(&core, runtime.is_some(), args),
        Command::Account { command } => handle_account(&mut core, command),
        Command::Connector { command } => handle_connector(&mut core, command),
        Command::Network { command } => handle_network(&mut core, command),
    }
}

fn resolve_state_dir(cli: &Cli) -> CoreResult<PathBuf> {
    if let Some(path) = &cli.state_dir {
        return Ok(path.clone());
    }
    if let Some(path) = std::env::var_os("PRSOCIAL_STATE_DIR")
        && !path.is_empty()
    {
        return Ok(PathBuf::from(path));
    }
    if let Some(path) = std::env::var_os("XDG_DATA_HOME")
        && !path.is_empty()
    {
        return Ok(PathBuf::from(path).join("prsocial"));
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join(".local/share/prsocial"));
    }
    Err(CoreError::InvalidInput(
        "cannot determine state directory; pass --state-dir or set PRSOCIAL_STATE_DIR".to_owned(),
    ))
}

fn parse_task_status(value: &str) -> Result<TaskStatus, String> {
    TaskStatus::parse(value).ok_or_else(|| {
        format!(
            "invalid task status '{value}'; expected queued, running, succeeded, failed, cancelled, or interrupted"
        )
    })
}

fn read_json_file(path: &Path) -> CoreResult<Value> {
    let text = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

fn load_workflow(path: &Path) -> CoreResult<WorkflowDefinition> {
    let text = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

fn print_json(value: &Value) -> CoreResult<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn single_line(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn task_json(task: &Task) -> Value {
    json!({
        "id": task.id,
        "workflow_id": task.workflow_id,
        "workflow_version_id": task.workflow_version_id,
        "input_json": task.input_json,
        "status": task.status.as_str(),
        "max_attempts": task.max_attempts,
        "auto_attempts_used": task.auto_attempts_used,
        "current_execution_id": task.current_execution_id,
        "scheduled_at_ms": task.scheduled_at_ms,
        "timeout_ms": task.timeout_ms,
        "account_name": task.account_name,
        "persist_session": task.persist_session,
        "side_effect_started": task.side_effect_started,
        "cancel_requested": task.cancel_requested,
        "idempotency_key": task.idempotency_key,
        "last_error": task.last_error,
        "created_at_ms": task.created_at_ms,
        "updated_at_ms": task.updated_at_ms,
        "finished_at_ms": task.finished_at_ms,
    })
}

fn execution_json(execution: &ExecutionRecord) -> Value {
    json!({
        "id": execution.id,
        "task_id": execution.task_id,
        "attempt_number": execution.attempt_number,
        "status": execution.status.as_str(),
        "side_effect_started": execution.side_effect_started,
        "started_at_ms": execution.started_at_ms,
        "finished_at_ms": execution.finished_at_ms,
        "error": execution.error,
    })
}

fn artifact_json(artifact: &ArtifactMeta) -> Value {
    json!({
        "id": artifact.id,
        "execution_id": artifact.execution_id,
        "task_id": artifact.task_id,
        "kind": artifact.kind.as_str(),
        "file_name": artifact.file_name,
        "bytes": artifact.bytes,
        "created_at_ms": artifact.created_at_ms,
    })
}

fn account_json(account: &Account) -> Value {
    json!({
        "name": account.name,
        "persist_session": account.persist_session,
        "has_snapshot_updated_at_ms": account.snapshot_updated_at_ms.is_some(),
        "snapshot_updated_at_ms": account.snapshot_updated_at_ms,
        "created_at_ms": account.created_at_ms,
        "updated_at_ms": account.updated_at_ms,
    })
}

fn workflow_json(workflow: &Workflow) -> Value {
    json!({
        "id": workflow.id,
        "name": workflow.name,
        "created_at_ms": workflow.created_at_ms,
        "updated_at_ms": workflow.updated_at_ms,
    })
}

fn workflow_version_json(version: &WorkflowVersion) -> Value {
    json!({
        "id": version.id,
        "workflow_id": version.workflow_id,
        "name": version.workflow_name,
        "version": version.version,
        "created_at_ms": version.created_at_ms,
        "definition": version.definition,
    })
}

fn log_json(log: &ExecutionLog) -> Value {
    json!({
        "execution_id": log.execution_id,
        "task_id": log.task_id,
        "workflow_name": log.workflow_name,
        "task_status": log.task_status,
        "attempt_number": log.attempt_number,
        "status": log.status.as_str(),
        "side_effect_started": log.side_effect_started,
        "started_at_ms": log.started_at_ms,
        "finished_at_ms": log.finished_at_ms,
        "error": log.error,
    })
}

fn stats_json(stats: &Stats) -> Value {
    json!({
        "workflows": stats.workflows,
        "workflow_versions": stats.workflow_versions,
        "tasks_by_status": stats.tasks_by_status,
        "executions_by_status": stats.executions_by_status,
        "artifacts": stats.artifacts,
        "accounts": stats.accounts,
    })
}

fn handle_workflow(core: &mut Core, command: WorkflowCommand) -> CoreResult<()> {
    match command {
        WorkflowCommand::Add { file } => {
            let definition = load_workflow(&file)?;
            let version = core.add_workflow(definition)?;
            println!(
                "workflow '{}' version {} created ({})",
                version.workflow_name, version.version, version.id
            );
            Ok(())
        }
        WorkflowCommand::Update { file } => {
            let definition = load_workflow(&file)?;
            let version = core.update_workflow(definition)?;
            println!(
                "workflow '{}' version {} created ({})",
                version.workflow_name, version.version, version.id
            );
            Ok(())
        }
        WorkflowCommand::List { json: as_json } => {
            let workflows = core.list_workflows()?;
            if as_json {
                return print_json(&Value::Array(workflows.iter().map(workflow_json).collect()));
            }
            for workflow in workflows {
                println!(
                    "{}\tupdated_at_ms={}\tcreated_at_ms={}\tid={}",
                    workflow.name, workflow.updated_at_ms, workflow.created_at_ms, workflow.id
                );
            }
            Ok(())
        }
        WorkflowCommand::Show {
            name,
            version,
            json: as_json,
        } => {
            let version = core.get_workflow_version(&name, version)?;
            if as_json {
                return print_json(&workflow_version_json(&version));
            }
            println!(
                "workflow '{}' version {} id={} created_at_ms={}",
                version.workflow_name, version.version, version.id, version.created_at_ms
            );
            println!("{}", serde_json::to_string_pretty(&version.definition)?);
            Ok(())
        }
        WorkflowCommand::Versions {
            name,
            json: as_json,
        } => {
            let versions = core.list_workflow_versions(&name)?;
            if as_json {
                return print_json(&json!(versions));
            }
            for version in versions {
                println!("{version}");
            }
            Ok(())
        }
    }
}

fn handle_enqueue(core: &mut Core, args: EnqueueArgs) -> CoreResult<()> {
    let input = if let Some(path) = &args.input {
        read_json_file(path)?
    } else if let Some(text) = &args.input_json {
        serde_json::from_str(text)?
    } else {
        json!({})
    };
    let outcome = core.enqueue_task(EnqueueTask {
        workflow_name: args.workflow,
        version: args.version,
        input,
        scheduled_at_ms: args.at,
        max_attempts: args.max_attempts,
        timeout_ms: args.timeout_ms,
        account: args.account,
        persist_session: args.persist_session,
        idempotency_key: args.idempotency_key,
    })?;
    if args.json {
        return print_json(&json!({
            "created": outcome.created,
            "task": task_json(&outcome.task),
        }));
    }
    if outcome.created {
        println!(
            "task {} queued (workflow version {}, scheduled_at_ms={})",
            outcome.task.id, outcome.task.workflow_version_id, outcome.task.scheduled_at_ms
        );
    } else {
        println!(
            "task {} already exists for idempotency key (status {})",
            outcome.task.id, outcome.task.status
        );
    }
    Ok(())
}

fn validate_run_args(args: &RunArgs) -> CoreResult<()> {
    if !args.due {
        return Err(CoreError::InvalidInput(
            "only 'prsocial run --due' is supported; pass --due to process due tasks".to_owned(),
        ));
    }
    Ok(())
}

fn require_runtime(runtime: Option<&dyn Runtime>) -> CoreResult<&dyn Runtime> {
    runtime.ok_or_else(|| {
        CoreError::InvalidInput(
            "runtime unavailable: prsocial-runtime crate is not linked into this build".to_owned(),
        )
    })
}

fn handle_run(
    core: &mut Core,
    runtime: Option<&dyn Runtime>,
    secrets: &dyn SecretProvider,
    args: RunArgs,
) -> CoreResult<()> {
    validate_run_args(&args)?;
    let runtime = require_runtime(runtime)?;
    let summary = {
        let mut worker = Worker::new(core, runtime, secrets)?;
        worker.run_due(args.limit)?
    };
    if args.json {
        return print_json(&json!({
            "recovered": summary.recovered,
            "claimed": summary.claimed,
            "succeeded": summary.succeeded,
            "failed": summary.failed,
            "cancelled": summary.cancelled,
            "requeued": summary.requeued,
        }));
    }
    println!(
        "recovered={} claimed={} succeeded={} failed={} cancelled={} requeued={}",
        summary.recovered,
        summary.claimed,
        summary.succeeded,
        summary.failed,
        summary.cancelled,
        summary.requeued
    );
    Ok(())
}

fn handle_task(core: &mut Core, command: TaskCommand) -> CoreResult<()> {
    match command {
        TaskCommand::List {
            status,
            limit,
            json: as_json,
        } => {
            let tasks = core.list_tasks(status, limit)?;
            if as_json {
                return print_json(&Value::Array(tasks.iter().map(task_json).collect()));
            }
            for task in tasks {
                let error = task
                    .last_error
                    .as_deref()
                    .map(single_line)
                    .unwrap_or_default();
                println!(
                    "{}\t{}\tattempts={}/{}\tscheduled_at_ms={}\t{}",
                    task.id,
                    task.status,
                    task.auto_attempts_used,
                    task.max_attempts,
                    task.scheduled_at_ms,
                    error
                );
            }
            Ok(())
        }
        TaskCommand::Show { id, json: as_json } => {
            let task = core.get_task(&id)?;
            let executions = core.list_task_executions(&task.id)?;
            let artifacts = core.list_task_artifacts(&task.id)?;
            if as_json {
                return print_json(&json!({
                    "task": task_json(&task),
                    "executions": executions.iter().map(execution_json).collect::<Vec<_>>(),
                    "artifacts": artifacts.iter().map(artifact_json).collect::<Vec<_>>(),
                }));
            }
            println!("task {}", task.id);
            println!("  status: {}", task.status);
            println!(
                "  attempts: {}/{}",
                task.auto_attempts_used, task.max_attempts
            );
            println!("  workflow_id: {}", task.workflow_id);
            println!("  workflow_version_id: {}", task.workflow_version_id);
            println!("  scheduled_at_ms: {}", task.scheduled_at_ms);
            println!("  timeout_ms: {}", task.timeout_ms);
            if let Some(account) = &task.account_name {
                println!(
                    "  account: {account} persist_session={}",
                    task.persist_session
                );
            }
            println!(
                "  side_effect_started={} cancel_requested={}",
                task.side_effect_started, task.cancel_requested
            );
            if let Some(execution) = &task.current_execution_id {
                println!("  current_execution_id: {execution}");
            }
            if let Some(key) = &task.idempotency_key {
                println!("  idempotency_key: {key}");
            }
            if let Some(error) = &task.last_error {
                println!("  last_error: {}", single_line(error));
            }
            println!("executions:");
            for execution in executions {
                println!(
                    "  {} attempt={} status={} side_effect_started={} started_at_ms={} finished_at_ms={:?} error={}",
                    execution.id,
                    execution.attempt_number,
                    execution.status.as_str(),
                    execution.side_effect_started,
                    execution.started_at_ms,
                    execution.finished_at_ms,
                    execution
                        .error
                        .as_deref()
                        .map(single_line)
                        .unwrap_or_default()
                );
            }
            println!("artifacts:");
            for artifact in artifacts {
                println!(
                    "  {} kind={} file={} bytes={} execution={} created_at_ms={}",
                    artifact.id,
                    artifact.kind.as_str(),
                    artifact.file_name,
                    artifact.bytes,
                    artifact.execution_id,
                    artifact.created_at_ms
                );
            }
            Ok(())
        }
        TaskCommand::Cancel { id } => {
            let task = core.request_cancel(&id)?;
            println!(
                "task {} status={} cancel_requested={}",
                task.id, task.status, task.cancel_requested
            );
            Ok(())
        }
        TaskCommand::Retry { id } => {
            let task = core.manual_retry(&id)?;
            println!(
                "task {} queued for manual retry; a fresh execution id will be created on claim",
                task.id
            );
            Ok(())
        }
    }
}

fn handle_logs(core: &Core, args: LogsArgs) -> CoreResult<()> {
    let logs = core.list_execution_logs(args.limit)?;
    if args.json {
        return print_json(&Value::Array(logs.iter().map(log_json).collect()));
    }
    for log in logs {
        println!(
            "{}\ttask={}\tworkflow={}\tattempt={}\tstatus={}\tside_effect_started={}\tstarted_at_ms={}\tfinished_at_ms={:?}\terror={}",
            log.execution_id,
            log.task_id,
            log.workflow_name,
            log.attempt_number,
            log.status.as_str(),
            log.side_effect_started,
            log.started_at_ms,
            log.finished_at_ms,
            log.error.as_deref().map(single_line).unwrap_or_default()
        );
    }
    Ok(())
}

fn handle_stats(core: &Core, args: StatsArgs) -> CoreResult<()> {
    let stats = core.stats()?;
    if args.json {
        return print_json(&stats_json(&stats));
    }
    println!("workflows: {}", stats.workflows);
    println!("workflow_versions: {}", stats.workflow_versions);
    println!("artifacts: {}", stats.artifacts);
    println!("accounts: {}", stats.accounts);
    for (status, count) in &stats.tasks_by_status {
        println!("tasks[{status}]: {count}");
    }
    for (status, count) in &stats.executions_by_status {
        println!("executions[{status}]: {count}");
    }
    Ok(())
}

fn handle_doctor(core: &Core, runtime_available: bool, args: DoctorArgs) -> CoreResult<()> {
    let integrity = core.integrity_check()?;
    let schema_version = core.schema_version()?;
    let worker_lock_available = core.worker_lock_available()?;
    let stats = core.stats()?;
    let healthy = integrity == "ok";
    if args.json {
        return print_json(&json!({
            "healthy": healthy,
            "integrity_check": integrity,
            "schema_version": schema_version,
            "worker_lock_available": worker_lock_available,
            "runtime_available": runtime_available,
            "state_dir": core.state_dir().display().to_string(),
            "db_path": core.db_path().display().to_string(),
            "artifacts_root": core.artifacts_root().display().to_string(),
            "stats": stats_json(&stats),
        }));
    }
    println!("healthy: {healthy}");
    println!("integrity_check: {integrity}");
    println!("schema_version: {schema_version}");
    println!("worker_lock_available: {worker_lock_available}");
    println!("runtime_available: {runtime_available}");
    println!("state_dir: {}", core.state_dir().display());
    println!("db_path: {}", core.db_path().display());
    println!("artifacts_root: {}", core.artifacts_root().display());
    println!(
        "workflows={} versions={} tasks={} artifacts={} accounts={}",
        stats.workflows,
        stats.workflow_versions,
        stats.tasks_by_status.values().sum::<u64>(),
        stats.artifacts,
        stats.accounts
    );
    Ok(())
}

fn handle_account(core: &mut Core, command: AccountCommand) -> CoreResult<()> {
    match command {
        AccountCommand::Create {
            name,
            persist_session,
        } => {
            let account = core.create_account(&name, persist_session)?;
            println!(
                "account '{}' created persist_session={}",
                account.name, account.persist_session
            );
            Ok(())
        }
        AccountCommand::List { json: as_json } => {
            let accounts = core.list_accounts()?;
            if as_json {
                return print_json(&Value::Array(accounts.iter().map(account_json).collect()));
            }
            for account in accounts {
                println!(
                    "{}\tpersist_session={}\thas_snapshot={}\tupdated_at_ms={}",
                    account.name,
                    account.persist_session,
                    account.snapshot_updated_at_ms.is_some(),
                    account.updated_at_ms
                );
            }
            Ok(())
        }
        AccountCommand::Show {
            name,
            json: as_json,
        } => {
            let account = core.get_account(&name)?;
            if as_json {
                return print_json(&account_json(&account));
            }
            println!("name: {}", account.name);
            println!("persist_session: {}", account.persist_session);
            println!("has_snapshot: {}", account.snapshot_updated_at_ms.is_some());
            println!(
                "snapshot_updated_at_ms: {:?}",
                account.snapshot_updated_at_ms
            );
            println!("created_at_ms: {}", account.created_at_ms);
            println!("updated_at_ms: {}", account.updated_at_ms);
            Ok(())
        }
        AccountCommand::SetPersist { name, value } => {
            let persist = match value.as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(CoreError::InvalidInput(
                        "persist value must be true or false".to_owned(),
                    ));
                }
            };
            let account = core.set_account_persist(&name, persist)?;
            println!(
                "account '{}' persist_session={}",
                account.name, account.persist_session
            );
            Ok(())
        }
        AccountCommand::ClearSnapshot { name } => {
            let account = core.clear_account_snapshot(&name)?;
            println!("account '{}' snapshot cleared", account.name);
            Ok(())
        }
    }
}

fn handle_connector(core: &mut Core, command: ConnectorCommand) -> CoreResult<()> {
    match command {
        ConnectorCommand::Set { name, file } => {
            let value = read_json_file(&file)?;
            if !value.is_object() {
                return Err(CoreError::InvalidInput(
                    "connector configuration must be a JSON object".to_owned(),
                ));
            }
            let canonical = serde_json::to_string(&value)?;
            core.set_connector(&name, &canonical)?;
            println!("connector '{name}' saved");
            Ok(())
        }
        ConnectorCommand::Get { name, json: _ } => {
            let value = core.get_connector(&name)?;
            print_json(&value)
        }
        ConnectorCommand::List { json: as_json } => {
            let names = core.list_connectors()?;
            if as_json {
                return print_json(&json!(names));
            }
            for name in names {
                println!("{name}");
            }
            Ok(())
        }
    }
}

fn handle_network(core: &mut Core, command: NetworkCommand) -> CoreResult<()> {
    match command {
        NetworkCommand::Show { json: as_json } => {
            let config = core.trusted_network_config();
            if as_json {
                return print_json(&serde_json::to_value(config)?);
            }
            println!("schemes: {:?}", config.schemes);
            println!("allowed_hosts: {:?}", config.allowed_hosts);
            println!("allowed_ports: {:?}", config.allowed_ports);
            println!("max_redirects: {}", config.max_redirects);
            println!("max_response_bytes: {}", config.max_response_bytes);
            println!("default_allow_public: {}", config.default_allow_public);
            println!(
                "allow_private_addresses: {}",
                config.allow_private_addresses
            );
            Ok(())
        }
        NetworkCommand::Set { file } => {
            let text = fs::read_to_string(&file)?;
            let config: TrustedNetworkConfig = serde_json::from_str(&text)?;
            let policy = core.set_trusted_network_config(config)?;
            println!(
                "trusted network configuration saved: schemes={:?} hosts={} ports={:?} default_allow_public={} allow_private_addresses={}",
                policy.schemes,
                policy.allowed_hosts.len(),
                policy.allowed_ports,
                policy.default_allow_public,
                policy.allow_private_addresses
            );
            Ok(())
        }
        NetworkCommand::Reset { json: as_json } => {
            let policy = core.set_trusted_network_config(TrustedNetworkConfig::default())?;
            if as_json {
                return print_json(&serde_json::to_value(core.trusted_network_config())?);
            }
            println!(
                "trusted network configuration reset to deny-all (schemes={} hosts={} ports={} default_allow_public={} allow_private_addresses={})",
                policy.schemes.len(),
                policy.allowed_hosts.len(),
                policy.allowed_ports.len(),
                policy.default_allow_public,
                policy.allow_private_addresses
            );
            Ok(())
        }
    }
}
