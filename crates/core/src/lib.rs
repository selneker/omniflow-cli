//! PR.SOCIAL CLI Core Engine: SQLite persistence, immutable workflow versions,
//! queue/scheduler, single-worker execution, fail-closed recovery, artifacts,
//! opaque session snapshots, and Core-side secret expansion.

pub mod config;
pub mod db;
pub mod engine;
pub mod error;
pub mod model;
pub mod template;
pub mod workflow;

pub use config::{CoreConfig, DEFAULT_MAX_ATTEMPTS, DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS};
pub use db::{Core, now_ms};
pub use engine::{QueueManager, Worker};
pub use error::{CoreError, CoreResult};
pub use model::{
    Account, ArtifactMeta, EnqueueOutcome, EnqueueTask, ExecutionLog, ExecutionRecord,
    ExecutionStatus, RunSummary, Stats, Task, TaskStatus, Workflow, WorkflowVersion,
};
pub use template::{
    EnvSecretProvider, MapSecretProvider, Rendered, SecretProvider, TemplateContext,
    render_template,
};
pub use workflow::{
    AssertStep, BrowserStep, ExtractRuleSpec, ExtractStep, HttpMethodName, HttpStep, SleepStep,
    StepAction, StepDefinition, WorkflowDefinition,
};
