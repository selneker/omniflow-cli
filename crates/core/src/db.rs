use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prsocial_contracts::{
    ArtifactKind, ArtifactPolicy, ArtifactRef, MAX_SESSION_SNAPSHOT_BYTES, NetworkPolicy,
    RuntimeError, SessionSnapshot, TrustedNetworkConfig,
};
use rusqlite::types::Type;
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};
use uuid::Uuid;

use crate::config::{CoreConfig, MAX_TIMEOUT_MS};
use crate::error::{CoreError, CoreResult};
use crate::model::{
    Account, ArtifactMeta, EnqueueOutcome, EnqueueTask, ExecutionLog, ExecutionRecord,
    ExecutionStatus, Stats, Task, TaskStatus, Workflow, WorkflowVersion,
};
use crate::workflow::{WorkflowDefinition, is_identifier};

const MIGRATION_1: &str = r#"
CREATE TABLE workflows (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE workflow_versions (
    id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL REFERENCES workflows(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    definition_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    UNIQUE(workflow_id, version)
);

CREATE TABLE accounts (
    name TEXT PRIMARY KEY,
    persist_session INTEGER NOT NULL DEFAULT 0,
    session_snapshot BLOB,
    snapshot_updated_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE tasks (
    id TEXT PRIMARY KEY,
    workflow_id TEXT NOT NULL REFERENCES workflows(id),
    workflow_version_id TEXT NOT NULL REFERENCES workflow_versions(id),
    input_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('queued','running','succeeded','failed','cancelled','interrupted')),
    max_attempts INTEGER NOT NULL CHECK(max_attempts >= 1),
    auto_attempts_used INTEGER NOT NULL DEFAULT 0,
    current_execution_id TEXT,
    scheduled_at_ms INTEGER NOT NULL,
    timeout_ms INTEGER NOT NULL CHECK(timeout_ms > 0),
    account_name TEXT REFERENCES accounts(name),
    persist_session INTEGER NOT NULL DEFAULT 0,
    side_effect_started INTEGER NOT NULL DEFAULT 0,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    idempotency_key TEXT UNIQUE,
    last_error TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER
);

CREATE INDEX idx_tasks_due ON tasks(status, scheduled_at_ms, id);
CREATE INDEX idx_tasks_workflow ON tasks(workflow_id);

CREATE TABLE task_executions (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    attempt_number INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('running','succeeded','failed','cancelled','interrupted')),
    side_effect_started INTEGER NOT NULL DEFAULT 0,
    started_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    error TEXT,
    UNIQUE(task_id, attempt_number)
);

CREATE INDEX idx_executions_task ON task_executions(task_id, attempt_number);

CREATE TABLE artifacts (
    id TEXT PRIMARY KEY,
    execution_id TEXT NOT NULL REFERENCES task_executions(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    file_name TEXT NOT NULL,
    bytes INTEGER NOT NULL CHECK(bytes >= 0),
    created_at_ms INTEGER NOT NULL,
    UNIQUE(execution_id, file_name)
);

CREATE INDEX idx_artifacts_task ON artifacts(task_id);

CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE connectors (
    name TEXT PRIMARY KEY,
    config_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
"#;

pub struct Core {
    pub(crate) state_dir: PathBuf,
    pub(crate) db_path: PathBuf,
    pub(crate) artifacts_root: PathBuf,
    pub(crate) conn: Connection,
    pub(crate) config: CoreConfig,
    pub(crate) trusted_network: NetworkPolicy,
    pub(crate) trusted_config: TrustedNetworkConfig,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
        })
}

fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", Uuid::new_v4().simple())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> CoreResult<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> CoreResult<()> {
    Ok(())
}

impl Core {
    pub fn open(state_dir: impl AsRef<Path>, config: CoreConfig) -> CoreResult<Self> {
        config
            .trusted_network
            .validate()
            .map_err(|err| CoreError::Policy(err.to_string()))?;
        if config.default_timeout_ms == 0 || config.default_timeout_ms > MAX_TIMEOUT_MS {
            return Err(CoreError::InvalidInput(format!(
                "default timeout must be 1..={MAX_TIMEOUT_MS} ms"
            )));
        }
        if config.default_max_attempts == 0 {
            return Err(CoreError::InvalidInput(
                "default max attempts must be at least 1".to_owned(),
            ));
        }

        fs::create_dir_all(state_dir.as_ref())?;
        let state_dir = state_dir.as_ref().canonicalize()?;
        set_mode(&state_dir, 0o700)?;

        let artifacts_path = state_dir.join("artifacts");
        if let Ok(meta) = fs::symlink_metadata(&artifacts_path)
            && (meta.file_type().is_symlink() || !meta.is_dir())
        {
            return Err(CoreError::InvalidInput(
                "artifacts path must be a real directory inside the state directory".to_owned(),
            ));
        }
        fs::create_dir_all(&artifacts_path)?;
        let artifacts_root = artifacts_path.canonicalize()?;
        if artifacts_root != artifacts_path {
            return Err(CoreError::InvalidInput(
                "artifacts path must not escape the state directory".to_owned(),
            ));
        }
        set_mode(&artifacts_root, 0o700)?;

        let db_path = state_dir.join("prsocial.db");
        for path in [
            db_path.clone(),
            state_dir.join("prsocial.db-wal"),
            state_dir.join("prsocial.db-shm"),
            state_dir.join("prsocial.db-journal"),
        ] {
            if let Ok(meta) = fs::symlink_metadata(&path)
                && (meta.file_type().is_symlink() || !meta.is_file())
            {
                return Err(CoreError::InvalidInput(
                    "database paths must be regular files inside the state directory".to_owned(),
                ));
            }
        }
        let mut conn = Connection::open(&db_path)?;
        if db_path.canonicalize()? != db_path {
            return Err(CoreError::InvalidInput(
                "database path must not escape the state directory".to_owned(),
            ));
        }
        conn.busy_timeout(Duration::from_millis(5_000))?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;

        migrate(&mut conn)?;

        set_mode(&db_path, 0o600)?;
        for sidecar in [
            state_dir.join("prsocial.db-wal"),
            state_dir.join("prsocial.db-shm"),
            state_dir.join("prsocial.db-journal"),
        ] {
            if sidecar.exists() {
                set_mode(&sidecar, 0o600)?;
            }
        }

        let stored = query_setting(&conn, "trusted_network_policy")?;
        let (trusted_network, trusted_config) = match stored {
            Some(json) => {
                let config: TrustedNetworkConfig = serde_json::from_str(&json)?;
                let policy = config
                    .clone()
                    .into_policy()
                    .map_err(|err| CoreError::Policy(err.to_string()))?;
                (policy, config)
            }
            None => (
                config.trusted_network.clone(),
                trusted_config_from_policy(&config.trusted_network),
            ),
        };

        Ok(Self {
            state_dir,
            db_path,
            artifacts_root,
            conn,
            config,
            trusted_network,
            trusted_config,
        })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn artifacts_root(&self) -> &Path {
        &self.artifacts_root
    }

    pub fn config(&self) -> &CoreConfig {
        &self.config
    }

    pub fn trusted_network(&self) -> &NetworkPolicy {
        &self.trusted_network
    }

    pub fn trusted_network_config(&self) -> &TrustedNetworkConfig {
        &self.trusted_config
    }

    pub fn set_trusted_network_config(
        &mut self,
        config: TrustedNetworkConfig,
    ) -> CoreResult<NetworkPolicy> {
        let policy = config
            .clone()
            .into_policy()
            .map_err(|err| CoreError::Policy(err.to_string()))?;
        let json = serde_json::to_string(&config)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO settings(key, value_json, updated_at_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at_ms=excluded.updated_at_ms",
            params!["trusted_network_policy", json, now_ms()],
        )?;
        tx.commit()?;
        self.trusted_network = policy.clone();
        self.trusted_config = config;
        Ok(policy)
    }

    pub fn integrity_check(&self) -> CoreResult<String> {
        let result: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        Ok(result)
    }

    pub fn schema_version(&self) -> CoreResult<u32> {
        let version: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )?;
        Ok(u32::try_from(version).unwrap_or(0))
    }

    /// Non-destructive probe used by diagnostics: true when no worker holds
    /// the local lock at the moment of the call.
    pub fn worker_lock_available(&self) -> CoreResult<bool> {
        let path = self.state_dir.join("worker.lock");
        if let Ok(meta) = fs::symlink_metadata(&path)
            && (meta.file_type().is_symlink() || !meta.is_file())
        {
            return Err(CoreError::InvalidInput(
                "worker lock path must be a regular file".to_owned(),
            ));
        }
        let mut options = fs::OpenOptions::new();
        options.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path)?;
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => {
                let _ = fs2::FileExt::unlock(&file);
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(err) => Err(CoreError::Io(err)),
        }
    }

    pub fn list_execution_logs(&self, limit: usize) -> CoreResult<Vec<ExecutionLog>> {
        let limit = i64::try_from(limit.min(10_000)).unwrap_or(10_000);
        let mut stmt = self.conn.prepare(
            "SELECT e.id, e.task_id, w.name, t.status, e.attempt_number, e.status,
                    e.side_effect_started, e.started_at_ms, e.finished_at_ms, e.error
             FROM task_executions e
             JOIN tasks t ON t.id = e.task_id
             JOIN workflows w ON w.id = t.workflow_id
             ORDER BY e.started_at_ms DESC, e.id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            let status: String = row.get(5)?;
            let status = parse_execution_status(&status)?;
            Ok(ExecutionLog {
                execution_id: row.get(0)?,
                task_id: row.get(1)?,
                workflow_name: row.get(2)?,
                task_status: row.get(3)?,
                attempt_number: row.get(4)?,
                status,
                side_effect_started: row.get::<_, i64>(6)? != 0,
                started_at_ms: row.get(7)?,
                finished_at_ms: row.get(8)?,
                error: row.get(9)?,
            })
        })?;
        let mut logs = Vec::new();
        for row in rows {
            logs.push(row?);
        }
        Ok(logs)
    }

    pub fn stats(&self) -> CoreResult<Stats> {
        let mut stats = Stats {
            workflows: count(&self.conn, "SELECT COUNT(*) FROM workflows")?,
            workflow_versions: count(&self.conn, "SELECT COUNT(*) FROM workflow_versions")?,
            artifacts: count(&self.conn, "SELECT COUNT(*) FROM artifacts")?,
            accounts: count(&self.conn, "SELECT COUNT(*) FROM accounts")?,
            tasks_by_status: BTreeMap::new(),
            executions_by_status: BTreeMap::new(),
        };
        let mut stmt = self
            .conn
            .prepare("SELECT status, COUNT(*) FROM tasks GROUP BY status")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (status, value) = row?;
            stats
                .tasks_by_status
                .insert(status, u64::try_from(value).unwrap_or(0));
        }
        let mut stmt = self
            .conn
            .prepare("SELECT status, COUNT(*) FROM task_executions GROUP BY status")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (status, value) = row?;
            stats
                .executions_by_status
                .insert(status, u64::try_from(value).unwrap_or(0));
        }
        Ok(stats)
    }

    pub fn set_connector(&mut self, name: &str, config_json: &str) -> CoreResult<()> {
        if !is_identifier(name) {
            return Err(CoreError::InvalidInput(
                "connector name must be alphanumeric, '_' or '-'".to_owned(),
            ));
        }
        let value: serde_json::Value = serde_json::from_str(config_json)?;
        if !value.is_object() {
            return Err(CoreError::InvalidInput(
                "connector configuration must be a JSON object".to_owned(),
            ));
        }
        let canonical = serde_json::to_string(&value)?;
        let now = now_ms();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO connectors(name, config_json, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?3)
             ON CONFLICT(name) DO UPDATE SET config_json=excluded.config_json, updated_at_ms=excluded.updated_at_ms",
            params![name, canonical, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_connector(&self, name: &str) -> CoreResult<serde_json::Value> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT config_json FROM connectors WHERE name=?1",
                [name],
                |row| row.get(0),
            )
            .optional()?;
        let json = json.ok_or_else(|| CoreError::NotFound(format!("connector '{name}'")))?;
        Ok(serde_json::from_str(&json)?)
    }

    pub fn list_connectors(&self) -> CoreResult<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name FROM connectors ORDER BY name ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut names = Vec::new();
        for row in rows {
            names.push(row?);
        }
        Ok(names)
    }

    // ----- workflows -----

    pub fn add_workflow(
        &mut self,
        mut definition: WorkflowDefinition,
    ) -> CoreResult<WorkflowVersion> {
        definition.validate()?;
        let name = definition.name.trim().to_owned();
        definition.name = name.clone();
        let json = serde_json::to_string(&definition)?;
        let now = now_ms();
        let workflow_id = new_id("wf");
        let version_id = new_id("wfv");

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: Option<String> = tx
            .query_row("SELECT id FROM workflows WHERE name=?1", [&name], |row| {
                row.get(0)
            })
            .optional()?;
        if exists.is_some() {
            return Err(CoreError::Conflict(format!(
                "workflow '{name}' already exists; update it to create a new version"
            )));
        }
        tx.execute(
            "INSERT INTO workflows(id, name, created_at_ms, updated_at_ms) VALUES (?1, ?2, ?3, ?3)",
            params![workflow_id, name, now],
        )?;
        tx.execute(
            "INSERT INTO workflow_versions(id, workflow_id, version, definition_json, created_at_ms)
             VALUES (?1, ?2, 1, ?3, ?4)",
            params![version_id, workflow_id, json, now],
        )?;
        tx.commit()?;

        Ok(WorkflowVersion {
            id: version_id,
            workflow_id,
            workflow_name: name,
            version: 1,
            definition,
            definition_json: json,
            created_at_ms: now,
        })
    }

    pub fn update_workflow(
        &mut self,
        mut definition: WorkflowDefinition,
    ) -> CoreResult<WorkflowVersion> {
        definition.validate()?;
        let name = definition.name.trim().to_owned();
        definition.name = name.clone();
        let json = serde_json::to_string(&definition)?;
        let now = now_ms();
        let version_id = new_id("wfv");

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let workflow_id: Option<String> = tx
            .query_row("SELECT id FROM workflows WHERE name=?1", [&name], |row| {
                row.get(0)
            })
            .optional()?;
        let workflow_id =
            workflow_id.ok_or_else(|| CoreError::NotFound(format!("workflow '{name}'")))?;
        let latest: i64 = tx.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM workflow_versions WHERE workflow_id=?1",
            [&workflow_id],
            |row| row.get(0),
        )?;
        let version = u32::try_from(latest + 1)
            .map_err(|_| CoreError::InvalidInput("workflow version overflow".to_owned()))?;
        tx.execute(
            "INSERT INTO workflow_versions(id, workflow_id, version, definition_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![version_id, workflow_id, version, json, now],
        )?;
        tx.execute(
            "UPDATE workflows SET updated_at_ms=?1 WHERE id=?2",
            params![now, workflow_id],
        )?;
        tx.commit()?;

        Ok(WorkflowVersion {
            id: version_id,
            workflow_id,
            workflow_name: name,
            version,
            definition,
            definition_json: json,
            created_at_ms: now,
        })
    }

    pub fn get_workflow(&self, name: &str) -> CoreResult<Workflow> {
        self.conn
            .query_row(
                "SELECT id, name, created_at_ms, updated_at_ms FROM workflows WHERE name=?1",
                [name],
                |row| {
                    Ok(Workflow {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        created_at_ms: row.get(2)?,
                        updated_at_ms: row.get(3)?,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound(format!("workflow '{name}'")))
    }

    pub fn list_workflows(&self) -> CoreResult<Vec<Workflow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, created_at_ms, updated_at_ms FROM workflows ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(Workflow {
                id: row.get(0)?,
                name: row.get(1)?,
                created_at_ms: row.get(2)?,
                updated_at_ms: row.get(3)?,
            })
        })?;
        let mut workflows = Vec::new();
        for row in rows {
            workflows.push(row?);
        }
        Ok(workflows)
    }

    pub fn list_workflow_versions(&self, name: &str) -> CoreResult<Vec<u32>> {
        let workflow = self.get_workflow(name)?;
        let mut stmt = self.conn.prepare(
            "SELECT version FROM workflow_versions WHERE workflow_id=?1 ORDER BY version ASC",
        )?;
        let rows = stmt.query_map([workflow.id], |row| row.get::<_, i64>(0))?;
        let mut versions = Vec::new();
        for row in rows {
            versions.push(u32::try_from(row?).unwrap_or(0));
        }
        Ok(versions)
    }

    pub fn get_workflow_version(
        &self,
        name: &str,
        version: Option<u32>,
    ) -> CoreResult<WorkflowVersion> {
        let workflow = self.get_workflow(name)?;
        let version_row: Option<(String, i64, String, i64)> = if let Some(version) = version {
            self.conn
                .query_row(
                    "SELECT id, version, definition_json, created_at_ms FROM workflow_versions
                     WHERE workflow_id=?1 AND version=?2",
                    params![workflow.id, i64::from(version)],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?
        } else {
            self.conn
                .query_row(
                    "SELECT id, version, definition_json, created_at_ms FROM workflow_versions
                     WHERE workflow_id=?1 ORDER BY version DESC LIMIT 1",
                    [&workflow.id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?
        };
        let (id, version, definition_json, created_at_ms) = version_row.ok_or_else(|| {
            CoreError::NotFound(format!(
                "workflow '{}' version {}",
                name,
                version.map_or_else(|| "latest".to_owned(), |v| v.to_string())
            ))
        })?;
        let definition: WorkflowDefinition = serde_json::from_str(&definition_json)?;
        Ok(WorkflowVersion {
            id,
            workflow_id: workflow.id,
            workflow_name: workflow.name,
            version: u32::try_from(version)
                .map_err(|_| CoreError::InvalidInput("invalid workflow version".to_owned()))?,
            definition,
            definition_json,
            created_at_ms,
        })
    }

    pub fn get_workflow_version_by_id(&self, id: &str) -> CoreResult<WorkflowVersion> {
        self.conn
            .query_row(
                "SELECT v.id, v.workflow_id, w.name, v.version, v.definition_json, v.created_at_ms
                 FROM workflow_versions v JOIN workflows w ON w.id = v.workflow_id
                 WHERE v.id=?1",
                [id],
                |row| {
                    let definition_json: String = row.get(4)?;
                    let version: i64 = row.get(3)?;
                    let definition: WorkflowDefinition = serde_json::from_str(&definition_json)
                        .map_err(|err| {
                            rusqlite::Error::FromSqlConversionFailure(4, Type::Text, Box::new(err))
                        })?;
                    Ok(WorkflowVersion {
                        id: row.get(0)?,
                        workflow_id: row.get(1)?,
                        workflow_name: row.get(2)?,
                        version: u32::try_from(version).unwrap_or(0),
                        definition,
                        definition_json,
                        created_at_ms: row.get(5)?,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound(format!("workflow version '{id}'")))
    }

    // ----- tasks and queue -----

    pub fn enqueue_task(&mut self, request: EnqueueTask) -> CoreResult<EnqueueOutcome> {
        if let Some(key) = request.idempotency_key.as_deref()
            && key.is_empty()
        {
            return Err(CoreError::InvalidInput(
                "idempotency key must not be empty".to_owned(),
            ));
        }
        if request.persist_session && request.account.is_none() {
            return Err(CoreError::InvalidInput(
                "persist_session requires an account".to_owned(),
            ));
        }
        let now = now_ms();
        let scheduled_at_ms = request.scheduled_at_ms.unwrap_or(now);
        let max_attempts = request
            .max_attempts
            .unwrap_or(self.config.default_max_attempts);
        if max_attempts == 0 {
            return Err(CoreError::InvalidInput(
                "max_attempts must be at least 1".to_owned(),
            ));
        }
        let timeout_ms = request.timeout_ms.unwrap_or(self.config.default_timeout_ms);
        if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
            return Err(CoreError::InvalidInput(format!(
                "timeout must be 1..={MAX_TIMEOUT_MS} ms"
            )));
        }
        let input_json = serde_json::to_string(&request.input)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some(key) = request.idempotency_key.as_deref()
            && let Some(existing) = query_task_by_idempotency(&tx, key)?
        {
            tx.commit()?;
            return Ok(EnqueueOutcome {
                task: existing,
                created: false,
            });
        }

        let workflow: Option<(String, String)> = tx
            .query_row(
                "SELECT id, name FROM workflows WHERE name=?1",
                [&request.workflow_name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (workflow_id, workflow_name) = workflow
            .ok_or_else(|| CoreError::NotFound(format!("workflow '{}'", request.workflow_name)))?;

        let version_id: String = if let Some(version) = request.version {
            tx.query_row(
                "SELECT id FROM workflow_versions WHERE workflow_id=?1 AND version=?2",
                params![workflow_id, i64::from(version)],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound(format!("workflow '{workflow_name}' v{version}")))?
        } else {
            tx.query_row(
                "SELECT id FROM workflow_versions WHERE workflow_id=?1 ORDER BY version DESC LIMIT 1",
                [&workflow_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound(format!("workflow '{workflow_name}' has no version")))?
        };

        if let Some(account) = request.account.as_deref() {
            let found: Option<String> = tx
                .query_row(
                    "SELECT name FROM accounts WHERE name=?1",
                    [account],
                    |row| row.get(0),
                )
                .optional()?;
            if found.is_none() {
                return Err(CoreError::NotFound(format!("account '{account}'")));
            }
        }

        let task_id = new_id("task");
        tx.execute(
            "INSERT INTO tasks(
                id, workflow_id, workflow_version_id, input_json, status, max_attempts,
                auto_attempts_used, current_execution_id, scheduled_at_ms, timeout_ms,
                account_name, persist_session, side_effect_started, cancel_requested,
                idempotency_key, last_error, created_at_ms, updated_at_ms, finished_at_ms
             ) VALUES (
                ?1, ?2, ?3, ?4, 'queued', ?5, 0, NULL, ?6, ?7, ?8, ?9, 0, 0, ?10, NULL, ?11, ?11, NULL
             )",
            params![
                task_id,
                workflow_id,
                version_id,
                input_json,
                i64::from(max_attempts),
                scheduled_at_ms,
                i64::try_from(timeout_ms).unwrap_or(i64::MAX),
                request.account,
                i64::from(request.persist_session),
                request.idempotency_key,
                now
            ],
        )?;
        tx.commit()?;

        Ok(EnqueueOutcome {
            task: self.get_task(&task_id)?,
            created: true,
        })
    }

    pub fn get_task(&self, id: &str) -> CoreResult<Task> {
        query_task(&self.conn, id)?.ok_or_else(|| CoreError::NotFound(format!("task '{id}'")))
    }

    pub fn list_tasks(&self, status: Option<TaskStatus>, limit: usize) -> CoreResult<Vec<Task>> {
        let limit = i64::try_from(limit.min(10_000)).unwrap_or(10_000);
        let status = status.map(TaskStatus::as_str);
        let mut stmt = self.conn.prepare(
            "SELECT id, workflow_id, workflow_version_id, input_json, status, max_attempts,
                    auto_attempts_used, current_execution_id, scheduled_at_ms, timeout_ms,
                    account_name, persist_session, side_effect_started, cancel_requested,
                    idempotency_key, last_error, created_at_ms, updated_at_ms, finished_at_ms
             FROM tasks
             WHERE (?1 IS NULL OR status = ?1)
             ORDER BY created_at_ms DESC, id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![status, limit], task_from_row)?;
        let mut tasks = Vec::new();
        for row in rows {
            tasks.push(row?);
        }
        Ok(tasks)
    }

    pub fn list_task_executions(&self, task_id: &str) -> CoreResult<Vec<ExecutionRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, task_id, attempt_number, status, side_effect_started,
                    started_at_ms, finished_at_ms, error
             FROM task_executions WHERE task_id=?1 ORDER BY attempt_number ASC",
        )?;
        let rows = stmt.query_map([task_id], execution_from_row)?;
        let mut executions = Vec::new();
        for row in rows {
            executions.push(row?);
        }
        Ok(executions)
    }

    pub fn get_execution(&self, id: &str) -> CoreResult<ExecutionRecord> {
        query_execution(&self.conn, id)?
            .ok_or_else(|| CoreError::NotFound(format!("execution '{id}'")))
    }

    pub fn request_cancel(&mut self, task_id: &str) -> CoreResult<Task> {
        let now = now_ms();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let task = query_task(&tx, task_id)?
            .ok_or_else(|| CoreError::NotFound(format!("task '{task_id}'")))?;
        match task.status {
            TaskStatus::Queued => {
                tx.execute(
                    "UPDATE tasks SET status='cancelled', cancel_requested=1, last_error='cancelled',
                        finished_at_ms=?1, updated_at_ms=?1
                     WHERE id=?2 AND status='queued'",
                    params![now, task_id],
                )?;
            }
            TaskStatus::Running => {
                tx.execute(
                    "UPDATE tasks SET cancel_requested=1, updated_at_ms=?1
                     WHERE id=?2 AND status='running'",
                    params![now, task_id],
                )?;
            }
            TaskStatus::Succeeded
            | TaskStatus::Failed
            | TaskStatus::Cancelled
            | TaskStatus::Interrupted => {
                return Err(CoreError::Conflict(format!(
                    "task '{task_id}' is already terminal ({})",
                    task.status
                )));
            }
        }
        tx.commit()?;
        self.get_task(task_id)
    }

    pub fn manual_retry(&mut self, task_id: &str) -> CoreResult<Task> {
        let now = now_ms();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let task = query_task(&tx, task_id)?
            .ok_or_else(|| CoreError::NotFound(format!("task '{task_id}'")))?;
        if !matches!(
            task.status,
            TaskStatus::Failed | TaskStatus::Cancelled | TaskStatus::Interrupted
        ) {
            return Err(CoreError::Conflict(format!(
                "task '{task_id}' cannot be manually retried from {}",
                task.status
            )));
        }
        tx.execute(
            "UPDATE tasks
             SET status='queued', auto_attempts_used=0, side_effect_started=0,
                 cancel_requested=0, current_execution_id=NULL, finished_at_ms=NULL,
                 last_error=NULL, scheduled_at_ms=?1, updated_at_ms=?1
             WHERE id=?2 AND status=?3",
            params![now, task_id, task.status.as_str()],
        )?;
        tx.commit()?;
        self.get_task(task_id)
    }

    pub fn claim_next_due(&mut self, now: i64) -> CoreResult<Option<(Task, ExecutionRecord)>> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let task_id: Option<String> = tx
            .query_row(
                "SELECT id FROM tasks
                 WHERE status='queued' AND scheduled_at_ms <= ?1
                 ORDER BY scheduled_at_ms ASC, created_at_ms ASC, id ASC
                 LIMIT 1",
                [now],
                |row| row.get(0),
            )
            .optional()?;
        let Some(task_id) = task_id else {
            tx.commit()?;
            return Ok(None);
        };

        let execution_id = new_id("exec");
        let attempt_number: i64 = tx.query_row(
            "SELECT COALESCE(MAX(attempt_number), 0) + 1 FROM task_executions WHERE task_id=?1",
            [&task_id],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT INTO task_executions(
                id, task_id, attempt_number, status, side_effect_started, started_at_ms,
                finished_at_ms, error
             ) VALUES (?1, ?2, ?3, 'running', 0, ?4, NULL, NULL)",
            params![execution_id, task_id, attempt_number, now],
        )?;
        let changed = tx.execute(
            "UPDATE tasks
             SET status='running', current_execution_id=?1,
                 auto_attempts_used=auto_attempts_used + 1,
                 side_effect_started=0, cancel_requested=0, last_error=NULL,
                 updated_at_ms=?2
             WHERE id=?3 AND status='queued'",
            params![execution_id, now, task_id],
        )?;
        if changed != 1 {
            return Err(CoreError::Conflict(
                "task changed while claiming".to_owned(),
            ));
        }
        tx.commit()?;

        let task = self.get_task(&task_id)?;
        let execution = self.get_execution(&execution_id)?;
        Ok(Some((task, execution)))
    }

    pub fn recover_interrupted(&mut self, now: i64) -> CoreResult<usize> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE task_executions
             SET status='interrupted', finished_at_ms=?1, error='worker crashed or terminated'
             WHERE status='running'",
            [now],
        )?;
        let tasks = tx.execute(
            "UPDATE tasks
             SET status='interrupted', current_execution_id=NULL,
                 finished_at_ms=?1, updated_at_ms=?1,
                 last_error='worker crashed or terminated'
             WHERE status='running'",
            [now],
        )?;
        tx.commit()?;
        Ok(tasks)
    }

    pub fn mark_side_effect_started(
        &mut self,
        task_id: &str,
        execution_id: &str,
        now: i64,
    ) -> CoreResult<bool> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let execution_changed = tx.execute(
            "UPDATE task_executions SET side_effect_started=1
             WHERE id=?1 AND task_id=?2 AND status='running'",
            params![execution_id, task_id],
        )?;
        let task_changed = tx.execute(
            "UPDATE tasks SET side_effect_started=1, updated_at_ms=?1
             WHERE id=?2 AND current_execution_id=?3 AND status='running'",
            params![now, task_id, execution_id],
        )?;
        if execution_changed == 1 && task_changed == 1 {
            tx.commit()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn finish_execution(
        &mut self,
        task_id: &str,
        execution_id: &str,
        execution_status: ExecutionStatus,
        task_status: TaskStatus,
        error: Option<&str>,
        now: i64,
    ) -> CoreResult<Option<TaskStatus>> {
        if !matches!(
            execution_status,
            ExecutionStatus::Succeeded
                | ExecutionStatus::Failed
                | ExecutionStatus::Cancelled
                | ExecutionStatus::Interrupted
        ) {
            return Err(CoreError::InvalidInput(
                "finish_execution requires a terminal execution status".to_owned(),
            ));
        }
        if !matches!(
            task_status,
            TaskStatus::Succeeded | TaskStatus::Failed | TaskStatus::Cancelled | TaskStatus::Queued
        ) {
            return Err(CoreError::InvalidInput(
                "finish_execution requires succeeded, failed, cancelled, or queued task status"
                    .to_owned(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let fence: Option<(String, Option<String>, i64)> = tx
            .query_row(
                "SELECT status, current_execution_id, cancel_requested FROM tasks WHERE id=?1",
                [task_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((status, current, cancel_requested)) = fence else {
            return Ok(None);
        };
        if status != "running" || current.as_deref() != Some(execution_id) {
            return Ok(None);
        }
        // If cancellation was committed while the attempt was running, it
        // wins over a simultaneous success/failure/requeue finalization.
        let (execution_status, task_status, error) =
            if cancel_requested != 0 && task_status != TaskStatus::Cancelled {
                (
                    ExecutionStatus::Cancelled,
                    TaskStatus::Cancelled,
                    Some("cancelled".to_owned()),
                )
            } else {
                (execution_status, task_status, error.map(truncate_error))
            };
        let changed_exec = tx.execute(
            "UPDATE task_executions
             SET status=?1, finished_at_ms=?2, error=?3
             WHERE id=?4 AND task_id=?5 AND status='running'",
            params![execution_status.as_str(), now, error, execution_id, task_id],
        )?;
        if changed_exec != 1 {
            return Ok(None);
        }
        let changed_task = match task_status {
            TaskStatus::Queued => tx.execute(
                "UPDATE tasks
                 SET status='queued', current_execution_id=NULL, finished_at_ms=NULL,
                     updated_at_ms=?1, last_error=?2, side_effect_started=0,
                     cancel_requested=0, scheduled_at_ms=?1
                 WHERE id=?3 AND status='running' AND current_execution_id=?4",
                params![now, error, task_id, execution_id],
            )?,
            TaskStatus::Succeeded => tx.execute(
                "UPDATE tasks
                 SET status='succeeded', current_execution_id=NULL, finished_at_ms=?1,
                     updated_at_ms=?1, last_error=NULL, cancel_requested=0
                 WHERE id=?2 AND status='running' AND current_execution_id=?3",
                params![now, task_id, execution_id],
            )?,
            TaskStatus::Failed => tx.execute(
                "UPDATE tasks
                 SET status='failed', current_execution_id=NULL, finished_at_ms=?1,
                     updated_at_ms=?1, last_error=?2, cancel_requested=0
                 WHERE id=?3 AND status='running' AND current_execution_id=?4",
                params![now, error, task_id, execution_id],
            )?,
            TaskStatus::Cancelled => tx.execute(
                "UPDATE tasks
                 SET status='cancelled', current_execution_id=NULL, finished_at_ms=?1,
                     updated_at_ms=?1, last_error=?2, cancel_requested=1
                 WHERE id=?3 AND status='running' AND current_execution_id=?4",
                params![now, error, task_id, execution_id],
            )?,
            _ => 0,
        };
        if changed_task != 1 {
            return Ok(None);
        }
        tx.commit()?;
        Ok(Some(task_status))
    }

    // ----- accounts and opaque session snapshots -----

    pub fn create_account(&mut self, name: &str, persist_session: bool) -> CoreResult<Account> {
        if !is_identifier(name) {
            return Err(CoreError::InvalidInput(
                "account name must be alphanumeric, '_' or '-'".to_owned(),
            ));
        }
        let now = now_ms();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: Option<String> = tx
            .query_row("SELECT name FROM accounts WHERE name=?1", [name], |row| {
                row.get(0)
            })
            .optional()?;
        if exists.is_some() {
            return Err(CoreError::Conflict(format!(
                "account '{name}' already exists"
            )));
        }
        tx.execute(
            "INSERT INTO accounts(name, persist_session, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?3)",
            params![name, i64::from(persist_session), now],
        )?;
        tx.commit()?;
        self.get_account(name)
    }

    pub fn set_account_persist(&mut self, name: &str, persist: bool) -> CoreResult<Account> {
        let now = now_ms();
        let changed = self.conn.execute(
            "UPDATE accounts SET persist_session=?1, updated_at_ms=?2 WHERE name=?3",
            params![i64::from(persist), now, name],
        )?;
        if changed != 1 {
            return Err(CoreError::NotFound(format!("account '{name}'")));
        }
        self.get_account(name)
    }

    pub fn get_account(&self, name: &str) -> CoreResult<Account> {
        self.conn
            .query_row(
                "SELECT name, persist_session, snapshot_updated_at_ms, created_at_ms, updated_at_ms
                 FROM accounts WHERE name=?1",
                [name],
                |row| {
                    Ok(Account {
                        name: row.get(0)?,
                        persist_session: row.get::<_, i64>(1)? != 0,
                        snapshot_updated_at_ms: row.get(2)?,
                        created_at_ms: row.get(3)?,
                        updated_at_ms: row.get(4)?,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound(format!("account '{name}'")))
    }

    pub fn list_accounts(&self) -> CoreResult<Vec<Account>> {
        let mut stmt = self.conn.prepare(
            "SELECT name, persist_session, snapshot_updated_at_ms, created_at_ms, updated_at_ms
             FROM accounts ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(Account {
                name: row.get(0)?,
                persist_session: row.get::<_, i64>(1)? != 0,
                snapshot_updated_at_ms: row.get(2)?,
                created_at_ms: row.get(3)?,
                updated_at_ms: row.get(4)?,
            })
        })?;
        let mut accounts = Vec::new();
        for row in rows {
            accounts.push(row?);
        }
        Ok(accounts)
    }

    pub fn load_account_snapshot(&self, name: &str) -> CoreResult<Option<SessionSnapshot>> {
        let row: Option<Option<Vec<u8>>> = self
            .conn
            .query_row(
                "SELECT session_snapshot FROM accounts WHERE name=?1",
                [name],
                |row| row.get(0),
            )
            .optional()?;
        let row = row.ok_or_else(|| CoreError::NotFound(format!("account '{name}'")))?;
        let Some(bytes) = row else {
            return Ok(None);
        };
        if bytes.len() > MAX_SESSION_SNAPSHOT_BYTES {
            return Err(CoreError::InvalidInput(format!(
                "stored snapshot for account '{name}' exceeds the 4 MiB limit"
            )));
        }
        Ok(Some(
            SessionSnapshot::from_bytes(bytes).map_err(CoreError::Runtime)?,
        ))
    }

    pub fn clear_account_snapshot(&mut self, name: &str) -> CoreResult<Account> {
        let now = now_ms();
        let changed = self.conn.execute(
            "UPDATE accounts
             SET session_snapshot=NULL, snapshot_updated_at_ms=NULL, updated_at_ms=?1
             WHERE name=?2",
            params![now, name],
        )?;
        if changed != 1 {
            return Err(CoreError::NotFound(format!("account '{name}'")));
        }
        self.get_account(name)
    }

    pub fn save_account_snapshot_fenced(
        &mut self,
        account: &str,
        task_id: &str,
        execution_id: &str,
        snapshot: &SessionSnapshot,
        now: i64,
    ) -> CoreResult<bool> {
        if snapshot.len() > MAX_SESSION_SNAPSHOT_BYTES {
            return Err(CoreError::Runtime(RuntimeError::TooLarge));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let running: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT status, current_execution_id FROM tasks WHERE id=?1",
                [task_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((status, current_execution_id)) = running else {
            return Ok(false);
        };
        if status != "running" || current_execution_id.as_deref() != Some(execution_id) {
            return Ok(false);
        }
        let changed = tx.execute(
            "UPDATE accounts
             SET session_snapshot=?1, snapshot_updated_at_ms=?2, updated_at_ms=?2
             WHERE name=?3",
            params![snapshot.as_bytes(), now, account],
        )?;
        if changed != 1 {
            return Ok(false);
        }
        tx.commit()?;
        Ok(true)
    }

    // ----- artifacts -----

    pub fn prepare_execution_artifacts(&self, execution_id: &str) -> CoreResult<ArtifactPolicy> {
        if !is_identifier(execution_id) {
            return Err(CoreError::Artifact(
                "execution id cannot be used as an artifact directory name".to_owned(),
            ));
        }
        let dir = self.artifacts_root.join(execution_id);
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(CoreError::Conflict(format!(
                    "artifact directory already exists for execution '{execution_id}'"
                )));
            }
            Err(err) => return Err(CoreError::Io(err)),
        }
        set_mode(&dir, 0o700)?;
        let canonical = dir.canonicalize()?;
        if !canonical.starts_with(&self.artifacts_root) || canonical != dir {
            return Err(CoreError::Artifact(
                "artifact directory escaped the Core artifacts root".to_owned(),
            ));
        }
        let policy = ArtifactPolicy::new(canonical).map_err(CoreError::Runtime)?;
        Ok(policy)
    }

    pub fn record_artifact(
        &mut self,
        task_id: &str,
        execution_id: &str,
        artifact: &ArtifactRef,
        policy: &ArtifactPolicy,
        now: i64,
    ) -> CoreResult<ArtifactMeta> {
        artifact.validate(policy).map_err(CoreError::Runtime)?;
        let canonical_dir = policy.execution_dir.canonicalize()?;
        if canonical_dir != policy.execution_dir
            || !canonical_dir.starts_with(&self.artifacts_root)
            || canonical_dir == self.artifacts_root
        {
            return Err(CoreError::Artifact(
                "artifact policy directory is not the canonical execution directory".to_owned(),
            ));
        }
        let file_path = canonical_dir.join(&artifact.file_name);
        let metadata = fs::symlink_metadata(&file_path).map_err(|err| {
            CoreError::Artifact(format!(
                "artifact '{}' is missing: {err}",
                artifact.file_name
            ))
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(CoreError::Artifact(
                "artifact must be a regular file, not a symlink or directory".to_owned(),
            ));
        }
        let canonical_file = file_path.canonicalize()?;
        if canonical_file.parent() != Some(canonical_dir.as_path()) {
            return Err(CoreError::Artifact(
                "artifact file escaped the execution directory".to_owned(),
            ));
        }
        let actual_bytes = metadata.len();
        if actual_bytes != artifact.bytes {
            return Err(CoreError::Artifact(
                "artifact size does not match the returned reference".to_owned(),
            ));
        }
        if actual_bytes > policy.max_file_bytes {
            return Err(CoreError::Artifact(
                "artifact exceeds the per-file size limit".to_owned(),
            ));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let task_fence: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT status, current_execution_id FROM tasks WHERE id=?1",
                [task_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match task_fence {
            Some((status, current))
                if status == "running" && current.as_deref() == Some(execution_id) => {}
            _ => {
                return Err(CoreError::Conflict(
                    "execution fence lost while recording artifact".to_owned(),
                ));
            }
        }
        let exec_status: Option<String> = tx
            .query_row(
                "SELECT status FROM task_executions WHERE id=?1 AND task_id=?2",
                params![execution_id, task_id],
                |row| row.get(0),
            )
            .optional()?;
        if exec_status.as_deref() != Some("running") {
            return Err(CoreError::Conflict(
                "execution is no longer running while recording artifact".to_owned(),
            ));
        }

        let (count, total): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(bytes), 0) FROM artifacts WHERE execution_id=?1",
            [execution_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let next_count = u64::try_from(count).unwrap_or(u64::MAX).saturating_add(1);
        if next_count > u64::from(policy.max_files) {
            return Err(CoreError::Artifact(
                "artifact count exceeds the per-execution limit".to_owned(),
            ));
        }
        let next_total = u64::try_from(total)
            .unwrap_or(u64::MAX)
            .saturating_add(actual_bytes);
        if next_total > policy.max_total_bytes {
            return Err(CoreError::Artifact(
                "artifact total bytes exceed the per-execution limit".to_owned(),
            ));
        }

        let id = new_id("art");
        tx.execute(
            "INSERT INTO artifacts(id, execution_id, task_id, kind, file_name, bytes, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                execution_id,
                task_id,
                artifact.kind.as_str(),
                artifact.file_name,
                i64::try_from(actual_bytes).unwrap_or(i64::MAX),
                now
            ],
        )?;
        tx.commit()?;

        Ok(ArtifactMeta {
            id,
            execution_id: execution_id.to_owned(),
            task_id: task_id.to_owned(),
            kind: artifact.kind,
            file_name: artifact.file_name.clone(),
            bytes: actual_bytes,
            created_at_ms: now,
        })
    }

    pub fn list_task_artifacts(&self, task_id: &str) -> CoreResult<Vec<ArtifactMeta>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, execution_id, task_id, kind, file_name, bytes, created_at_ms
             FROM artifacts WHERE task_id=?1 ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([task_id], |row| {
            let kind: String = row.get(3)?;
            Ok(ArtifactMeta {
                id: row.get(0)?,
                execution_id: row.get(1)?,
                task_id: row.get(2)?,
                kind: artifact_kind_from_str(&kind),
                file_name: row.get(4)?,
                bytes: u64::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                created_at_ms: row.get(6)?,
            })
        })?;
        let mut artifacts = Vec::new();
        for row in rows {
            artifacts.push(row?);
        }
        Ok(artifacts)
    }
}

fn migrate(conn: &mut Connection) -> CoreResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at_ms INTEGER NOT NULL
        );",
    )?;
    let current: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    if current < 1 {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(MIGRATION_1)?;
        tx.execute(
            "INSERT INTO schema_migrations(version, applied_at_ms) VALUES (1, ?1)",
            [now_ms()],
        )?;
        tx.commit()?;
    }
    Ok(())
}

fn count(conn: &Connection, sql: &str) -> CoreResult<u64> {
    let value: i64 = conn.query_row(sql, [], |row| row.get(0))?;
    Ok(u64::try_from(value).unwrap_or(0))
}

fn query_setting(conn: &Connection, key: &str) -> CoreResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT value_json FROM settings WHERE key=?1",
            [key],
            |row| row.get(0),
        )
        .optional()?)
}

fn trusted_config_from_policy(policy: &NetworkPolicy) -> TrustedNetworkConfig {
    TrustedNetworkConfig {
        schemes: policy.schemes.clone(),
        allowed_hosts: policy.allowed_hosts.clone(),
        allowed_ports: policy.allowed_ports.clone(),
        max_redirects: policy.max_redirects,
        max_response_bytes: policy.max_response_bytes,
        default_allow_public: policy.default_allow_public,
        allow_private_addresses: policy.allow_private_addresses,
    }
}

fn query_task(conn: &Connection, id: &str) -> CoreResult<Option<Task>> {
    Ok(conn
        .query_row(
            "SELECT id, workflow_id, workflow_version_id, input_json, status, max_attempts,
                    auto_attempts_used, current_execution_id, scheduled_at_ms, timeout_ms,
                    account_name, persist_session, side_effect_started, cancel_requested,
                    idempotency_key, last_error, created_at_ms, updated_at_ms, finished_at_ms
             FROM tasks WHERE id=?1",
            [id],
            task_from_row,
        )
        .optional()?)
}

fn query_task_by_idempotency(conn: &Connection, key: &str) -> CoreResult<Option<Task>> {
    Ok(conn
        .query_row(
            "SELECT id, workflow_id, workflow_version_id, input_json, status, max_attempts,
                    auto_attempts_used, current_execution_id, scheduled_at_ms, timeout_ms,
                    account_name, persist_session, side_effect_started, cancel_requested,
                    idempotency_key, last_error, created_at_ms, updated_at_ms, finished_at_ms
             FROM tasks WHERE idempotency_key=?1",
            [key],
            task_from_row,
        )
        .optional()?)
}

fn query_execution(conn: &Connection, id: &str) -> CoreResult<Option<ExecutionRecord>> {
    Ok(conn
        .query_row(
            "SELECT id, task_id, attempt_number, status, side_effect_started,
                    started_at_ms, finished_at_ms, error
             FROM task_executions WHERE id=?1",
            [id],
            execution_from_row,
        )
        .optional()?)
}

fn task_from_row(row: &Row<'_>) -> rusqlite::Result<Task> {
    let status: String = row.get("status")?;
    let status = parse_task_status(&status)?;
    let timeout: i64 = row.get("timeout_ms")?;
    let max_attempts: i64 = row.get("max_attempts")?;
    let used: i64 = row.get("auto_attempts_used")?;
    Ok(Task {
        id: row.get("id")?,
        workflow_id: row.get("workflow_id")?,
        workflow_version_id: row.get("workflow_version_id")?,
        input_json: row.get("input_json")?,
        status,
        max_attempts: u32::try_from(max_attempts).unwrap_or(0),
        auto_attempts_used: u32::try_from(used).unwrap_or(0),
        current_execution_id: row.get("current_execution_id")?,
        scheduled_at_ms: row.get("scheduled_at_ms")?,
        timeout_ms: u64::try_from(timeout).unwrap_or(0),
        account_name: row.get("account_name")?,
        persist_session: row.get::<_, i64>("persist_session")? != 0,
        side_effect_started: row.get::<_, i64>("side_effect_started")? != 0,
        cancel_requested: row.get::<_, i64>("cancel_requested")? != 0,
        idempotency_key: row.get("idempotency_key")?,
        last_error: row.get("last_error")?,
        created_at_ms: row.get("created_at_ms")?,
        updated_at_ms: row.get("updated_at_ms")?,
        finished_at_ms: row.get("finished_at_ms")?,
    })
}

fn execution_from_row(row: &Row<'_>) -> rusqlite::Result<ExecutionRecord> {
    let status: String = row.get("status")?;
    let status = parse_execution_status(&status)?;
    Ok(ExecutionRecord {
        id: row.get("id")?,
        task_id: row.get("task_id")?,
        attempt_number: row.get("attempt_number")?,
        status,
        side_effect_started: row.get::<_, i64>("side_effect_started")? != 0,
        started_at_ms: row.get("started_at_ms")?,
        finished_at_ms: row.get("finished_at_ms")?,
        error: row.get("error")?,
    })
}

fn parse_task_status(value: &str) -> rusqlite::Result<TaskStatus> {
    TaskStatus::parse(value).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unknown task status '{value}'"),
            )),
        )
    })
}

fn parse_execution_status(value: &str) -> rusqlite::Result<ExecutionStatus> {
    ExecutionStatus::parse(value).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unknown execution status '{value}'"),
            )),
        )
    })
}

fn artifact_kind_from_str(value: &str) -> ArtifactKind {
    match value {
        "screenshot" => ArtifactKind::Screenshot,
        "download" => ArtifactKind::Download,
        "extract" => ArtifactKind::Extract,
        _ => ArtifactKind::Other,
    }
}

fn truncate_error(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !ch.is_control() || *ch == '\n' || *ch == '\t')
        .take(2_000)
        .collect()
}
