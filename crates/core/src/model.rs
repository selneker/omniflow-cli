use std::collections::BTreeMap;
use std::fmt;

use prsocial_contracts::ArtifactKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
}

impl TaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "queued" => Some(Self::Queued),
            "running" => Some(Self::Running),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            "interrupted" => Some(Self::Interrupted),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::Interrupted
        )
    }
}

impl fmt::Display for TaskStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExecutionStatus {
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
}

impl ExecutionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "running" => Some(Self::Running),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            "interrupted" => Some(Self::Interrupted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Workflow {
    pub id: String,
    pub name: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct WorkflowVersion {
    pub id: String,
    pub workflow_id: String,
    pub workflow_name: String,
    pub version: u32,
    pub definition: crate::workflow::WorkflowDefinition,
    pub definition_json: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct Task {
    pub id: String,
    pub workflow_id: String,
    pub workflow_version_id: String,
    pub input_json: String,
    pub status: TaskStatus,
    pub max_attempts: u32,
    pub auto_attempts_used: u32,
    pub current_execution_id: Option<String>,
    pub scheduled_at_ms: i64,
    pub timeout_ms: u64,
    pub account_name: Option<String>,
    pub persist_session: bool,
    pub side_effect_started: bool,
    pub cancel_requested: bool,
    pub idempotency_key: Option<String>,
    pub last_error: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub finished_at_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct ExecutionRecord {
    pub id: String,
    pub task_id: String,
    pub attempt_number: i64,
    pub status: ExecutionStatus,
    pub side_effect_started: bool,
    pub started_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ExecutionLog {
    pub execution_id: String,
    pub task_id: String,
    pub workflow_name: String,
    pub task_status: String,
    pub attempt_number: i64,
    pub status: ExecutionStatus,
    pub side_effect_started: bool,
    pub started_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ArtifactMeta {
    pub id: String,
    pub execution_id: String,
    pub task_id: String,
    pub kind: ArtifactKind,
    pub file_name: String,
    pub bytes: u64,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone)]
pub struct Account {
    pub name: String,
    pub persist_session: bool,
    pub snapshot_updated_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub workflows: u64,
    pub workflow_versions: u64,
    pub tasks_by_status: BTreeMap<String, u64>,
    pub executions_by_status: BTreeMap<String, u64>,
    pub artifacts: u64,
    pub accounts: u64,
}

#[derive(Debug, Clone)]
pub struct EnqueueTask {
    pub workflow_name: String,
    pub version: Option<u32>,
    pub input: serde_json::Value,
    pub scheduled_at_ms: Option<i64>,
    pub max_attempts: Option<u32>,
    pub timeout_ms: Option<u64>,
    pub account: Option<String>,
    pub persist_session: bool,
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EnqueueOutcome {
    pub task: Task,
    pub created: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RunSummary {
    pub recovered: usize,
    pub claimed: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub cancelled: usize,
    pub requeued: usize,
}
