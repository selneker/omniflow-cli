use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ArtifactRef, BrowserClickRequest, BrowserExtractRequest, BrowserExtractRule,
    BrowserFillRequest, BrowserNavigateRequest, BrowserPressRequest, BrowserSession,
    BrowserWaitRequest, BrowserWaitTarget, CancelSignal, ExecContext, ExtractRequest, ExtractRule,
    Header, HttpRequest, Runtime, RuntimeError, RuntimeLimits, SessionSnapshot,
};
use rusqlite::Connection;
use serde_json::{Value, json};

use crate::db::{Core, now_ms};
use crate::error::{CoreError, CoreResult};
use crate::model::{
    EnqueueOutcome, ExecutionRecord, ExecutionStatus, RunSummary, Task, TaskStatus,
};
use crate::template::{SecretProvider, TemplateContext, render_template};
use crate::workflow::{BrowserStep, StepAction, StepDefinition, WorkflowDefinition};

struct WorkerLock {
    file: File,
}

impl WorkerLock {
    fn acquire(path: &Path) -> CoreResult<Self> {
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(CoreError::Conflict(
                "worker lock path must not be a symlink".to_owned(),
            ));
        }
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        if !file.metadata()?.file_type().is_file() {
            return Err(CoreError::Conflict(
                "worker lock path must be a regular file".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(Self { file }),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => Err(CoreError::LockBusy),
            Err(err) => Err(CoreError::Io(err)),
        }
    }
}

impl Drop for WorkerLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

pub struct Worker<'a> {
    core: &'a mut Core,
    runtime: &'a dyn Runtime,
    secrets: &'a dyn SecretProvider,
    _lock: WorkerLock,
    recovered: usize,
    #[cfg(test)]
    pre_finalize_hook: Option<Box<dyn Fn() + Send + Sync>>,
}

impl<'a> Worker<'a> {
    /// Acquires the single local worker lock and performs fail-closed recovery:
    /// any `running` task found under the lock is from a terminated worker and
    /// becomes terminal `Interrupted` (never auto-retried).
    pub fn new(
        core: &'a mut Core,
        runtime: &'a dyn Runtime,
        secrets: &'a dyn SecretProvider,
    ) -> CoreResult<Self> {
        let lock_path = core.state_dir().join("worker.lock");
        let lock = WorkerLock::acquire(&lock_path)?;
        let recovered = core.recover_interrupted(now_ms())?;
        Ok(Self {
            core,
            runtime,
            secrets,
            _lock: lock,
            recovered,
            #[cfg(test)]
            pre_finalize_hook: None,
        })
    }

    pub fn recovered(&self) -> usize {
        self.recovered
    }

    #[cfg(test)]
    fn set_pre_finalize_hook(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        self.pre_finalize_hook = Some(Box::new(hook));
    }

    pub fn run_due(&mut self, limit: Option<usize>) -> CoreResult<RunSummary> {
        let mut summary = RunSummary {
            recovered: self.recovered,
            ..RunSummary::default()
        };
        let mut processed = 0usize;
        loop {
            if let Some(limit) = limit
                && processed >= limit
            {
                break;
            }
            let now = now_ms();
            let Some((task, execution)) = self.core.claim_next_due(now)? else {
                break;
            };
            summary.claimed += 1;
            processed += 1;
            match self.execute_claimed(&task, &execution)? {
                AttemptOutcome::Succeeded => summary.succeeded += 1,
                AttemptOutcome::Failed => summary.failed += 1,
                AttemptOutcome::Cancelled => summary.cancelled += 1,
                AttemptOutcome::Requeued => summary.requeued += 1,
            }
        }
        Ok(summary)
    }

    fn execute_claimed(
        &mut self,
        task: &Task,
        execution: &ExecutionRecord,
    ) -> CoreResult<AttemptOutcome> {
        let version = match self
            .core
            .get_workflow_version_by_id(&task.workflow_version_id)
        {
            Ok(version) => version,
            Err(err) => {
                return self.finalize_failure(task, execution, err, false);
            }
        };
        let input: Value = match serde_json::from_str(&task.input_json) {
            Ok(input) => input,
            Err(err) => {
                return self.finalize_failure(
                    task,
                    execution,
                    CoreError::InvalidInput(format!("task input is not valid JSON: {err}")),
                    false,
                );
            }
        };
        let network = match self
            .core
            .trusted_network()
            .narrow_with(&version.definition.network)
        {
            Ok(policy) => policy,
            Err(err) => {
                return self.finalize_failure(task, execution, CoreError::Runtime(err), false);
            }
        };
        let artifacts = match self.core.prepare_execution_artifacts(&execution.id) {
            Ok(artifacts) => artifacts,
            Err(err) => {
                return self.finalize_failure(task, execution, err, false);
            }
        };
        let cancel = match make_cancel_signal(&self.core.db_path, &task.id) {
            Ok(cancel) => cancel,
            Err(err) => {
                return self.finalize_failure(task, execution, err, false);
            }
        };
        let duration = Duration::from_millis(task.timeout_ms);
        let Some(deadline) = Instant::now().checked_add(duration) else {
            return self.finalize_failure(
                task,
                execution,
                CoreError::InvalidInput("task timeout overflows Instant".to_owned()),
                false,
            );
        };
        let ctx = ExecContext::new(
            deadline,
            network,
            artifacts,
            RuntimeLimits::default(),
            cancel,
        );

        let context = TemplateContext::new(input);
        let (result, side_effect_started) =
            self.run_steps(task, execution, &version.definition, &ctx, context);
        let result = result.and_then(|()| ctx.check().map_err(CoreError::Runtime));
        match result {
            Ok(()) => self.finish_attempt(
                task,
                execution,
                ExecutionStatus::Succeeded,
                TaskStatus::Succeeded,
                None,
                "execution fence lost while finalizing success",
            ),
            Err(err) => self.handle_failure(task, execution, &ctx, err, side_effect_started),
        }
    }

    fn run_steps(
        &mut self,
        task: &Task,
        execution: &ExecutionRecord,
        definition: &WorkflowDefinition,
        ctx: &ExecContext,
        mut context: TemplateContext,
    ) -> (CoreResult<()>, bool) {
        let mut side_effect_started = false;
        for step in &definition.steps {
            if let Err(err) = ctx.check() {
                return (Err(CoreError::Runtime(err)), side_effect_started);
            }
            match self.execute_step(
                task,
                execution,
                step,
                ctx,
                &mut context,
                &mut side_effect_started,
            ) {
                Ok(output) => {
                    context.insert_step_output(&step.id, output);
                }
                Err(err) => return (Err(err), side_effect_started),
            }
        }
        (Ok(()), side_effect_started)
    }

    fn execute_step(
        &mut self,
        task: &Task,
        execution: &ExecutionRecord,
        step: &StepDefinition,
        ctx: &ExecContext,
        context: &mut TemplateContext,
        side_effect_started: &mut bool,
    ) -> CoreResult<Value> {
        let mut rendered_vars = Vec::with_capacity(step.variables.len());
        for (name, template) in &step.variables {
            let rendered = render_template(template, context, self.secrets)?;
            rendered_vars.push((name.clone(), rendered));
        }
        for (name, rendered) in rendered_vars {
            context.vars.insert(name, rendered);
        }

        match &step.action {
            StepAction::Http(http_step) => {
                let url = render_template(&http_step.url, context, self.secrets)?
                    .expose()
                    .to_owned();
                let mut headers = Vec::with_capacity(http_step.headers.len());
                for (name, template) in &http_step.headers {
                    let value = render_template(template, context, self.secrets)?;
                    headers.push(Header::new(name.clone(), value.into_secret_string()));
                }
                let body = match &http_step.body {
                    Some(template) => {
                        Some(render_template(template, context, self.secrets)?.into_secret_bytes())
                    }
                    None => None,
                };
                let method = http_step.method.into();
                if step.action.is_side_effecting() {
                    self.mark_side_effect(task, execution, side_effect_started)?;
                }
                let response = self.runtime.http(
                    ctx,
                    HttpRequest {
                        method,
                        url,
                        headers,
                        body,
                    },
                )?;
                if response.body.len() as u64 > ctx.network.max_response_bytes {
                    return Err(CoreError::Runtime(RuntimeError::TooLarge));
                }
                let text = String::from_utf8_lossy(&response.body);
                Ok(json!({
                    "status": response.status,
                    "final_url": response.final_url,
                    "body": text,
                    "body_bytes": response.body.len(),
                }))
            }
            StepAction::Browser(browser_step) => {
                let output = self.execute_browser_step(
                    task,
                    execution,
                    browser_step,
                    step,
                    ctx,
                    context,
                    side_effect_started,
                )?;
                Ok(output)
            }
            StepAction::Extract(extract_step) => {
                let source = context
                    .steps
                    .get(&extract_step.source_step)
                    .ok_or_else(|| {
                        CoreError::InvalidInput(format!(
                            "extract step '{}' references unknown step '{}'",
                            step.id, extract_step.source_step
                        ))
                    })?;
                let html = source
                    .get("body")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        CoreError::InvalidInput(format!(
                            "extract step '{}' source '{}' has no HTML body",
                            step.id, extract_step.source_step
                        ))
                    })?
                    .to_owned();
                let mut rules = Vec::with_capacity(extract_step.rules.len());
                for rule in &extract_step.rules {
                    let selector = render_template(&rule.selector, context, self.secrets)?
                        .expose()
                        .to_owned();
                    rules.push(ExtractRule {
                        name: rule.name.clone(),
                        selector,
                    });
                }
                let response = self.runtime.extract(ctx, ExtractRequest { html, rules })?;
                let mut total = 0usize;
                for values in response.values.values() {
                    total = total.saturating_add(values.len());
                    if total > ctx.limits.max_extract_results {
                        return Err(CoreError::Runtime(RuntimeError::TooLarge));
                    }
                    for value in values {
                        if value.len() > ctx.limits.max_extract_value_bytes {
                            return Err(CoreError::Runtime(RuntimeError::TooLarge));
                        }
                    }
                }
                let mut first = serde_json::Map::new();
                for (name, values) in &response.values {
                    first.insert(
                        name.clone(),
                        Value::String(values.first().cloned().unwrap_or_default()),
                    );
                }
                Ok(json!({
                    "values": response.values,
                    "first": first,
                }))
            }
            StepAction::Assert(assert_step) => {
                let actual = render_template(&assert_step.actual, context, self.secrets)?;
                if let Some(expected_template) = &assert_step.equals {
                    let expected = render_template(expected_template, context, self.secrets)?;
                    if actual.expose() != expected.expose() {
                        return Err(CoreError::Assertion(format!(
                            "step '{}' equals comparison failed",
                            step.id
                        )));
                    }
                } else if let Some(needle_template) = &assert_step.contains {
                    let needle = render_template(needle_template, context, self.secrets)?;
                    if !actual.expose().contains(needle.expose()) {
                        return Err(CoreError::Assertion(format!(
                            "step '{}' contains comparison failed",
                            step.id
                        )));
                    }
                } else if assert_step.not_empty {
                    if actual.expose().is_empty() {
                        return Err(CoreError::Assertion(format!(
                            "step '{}' not_empty check failed",
                            step.id
                        )));
                    }
                } else {
                    return Err(CoreError::InvalidInput(format!(
                        "assert step '{}' has no comparison",
                        step.id
                    )));
                }
                Ok(json!({"passed": true}))
            }
            StepAction::Sleep(sleep_step) => {
                let target = Instant::now() + Duration::from_millis(sleep_step.millis);
                loop {
                    ctx.check()?;
                    let now = Instant::now();
                    if now >= target {
                        break;
                    }
                    let until_target = target.saturating_duration_since(now);
                    let until_deadline = ctx.remaining();
                    if until_deadline.is_zero() {
                        return Err(CoreError::Runtime(RuntimeError::DeadlineExceeded));
                    }
                    let chunk = until_target
                        .min(until_deadline)
                        .min(Duration::from_millis(10));
                    std::thread::sleep(chunk);
                }
                ctx.check()?;
                Ok(json!({"slept_ms": sleep_step.millis}))
            }
        }
    }

    fn execute_browser_actions(
        &mut self,
        browser_step: &BrowserStep,
        step_id: &str,
        ctx: &ExecContext,
        session: &BrowserSession,
        context: &TemplateContext,
    ) -> CoreResult<Option<Value>> {
        let mut values = BTreeMap::new();
        let mut first = serde_json::Map::new();
        let mut total_results = 0usize;
        let mut extracted = false;
        for action in &browser_step.actions {
            ctx.check()?;
            match action {
                crate::workflow::BrowserAction::Click(action) => {
                    let selector = render_template(&action.selector, context, self.secrets)?
                        .expose()
                        .to_owned();
                    let request = BrowserClickRequest { selector };
                    request.validate()?;
                    self.runtime.browser_click(ctx, session, request)?;
                    ctx.check()?;
                }
                crate::workflow::BrowserAction::Fill(action) => {
                    let selector = render_template(&action.selector, context, self.secrets)?
                        .expose()
                        .to_owned();
                    let value =
                        render_template(&action.value, context, self.secrets)?.into_secret_string();
                    let request = BrowserFillRequest { selector, value };
                    request.validate()?;
                    self.runtime.browser_fill(ctx, session, request)?;
                    ctx.check()?;
                }
                crate::workflow::BrowserAction::Press(action) => {
                    let selector = match &action.selector {
                        Some(selector) => Some(
                            render_template(selector, context, self.secrets)?
                                .expose()
                                .to_owned(),
                        ),
                        None => None,
                    };
                    let request = BrowserPressRequest {
                        key: action.key.clone(),
                        modifiers: action.modifiers.iter().copied().map(Into::into).collect(),
                        selector,
                    };
                    request.validate()?;
                    self.runtime.browser_press(ctx, session, request)?;
                    ctx.check()?;
                }
                crate::workflow::BrowserAction::Wait(action) => {
                    let target = match &action.target {
                        crate::workflow::BrowserWaitTarget::Selector(target) => {
                            BrowserWaitTarget::Selector(
                                render_template(&target.selector, context, self.secrets)?
                                    .expose()
                                    .to_owned(),
                            )
                        }
                        crate::workflow::BrowserWaitTarget::Navigation => {
                            BrowserWaitTarget::Navigation
                        }
                    };
                    let request = BrowserWaitRequest {
                        target,
                        condition: action.condition.into(),
                        timeout_ms: action.timeout_ms,
                    };
                    request.validate()?;
                    let result = self.runtime.browser_wait_for(ctx, session, request)?;
                    ctx.check()?;
                    if !result.satisfied {
                        return Err(CoreError::Assertion(format!(
                            "browser wait timed out in step '{step_id}'"
                        )));
                    }
                }
                crate::workflow::BrowserAction::Extract(action) => {
                    let mut rules = Vec::with_capacity(action.rules.len());
                    for rule in &action.rules {
                        let selector = render_template(&rule.selector, context, self.secrets)?
                            .expose()
                            .to_owned();
                        rules.push(BrowserExtractRule {
                            name: rule.name.clone(),
                            selector,
                            mode: rule.mode.into(),
                            attribute: rule.attribute.clone(),
                        });
                    }
                    let request = BrowserExtractRequest { rules };
                    request.validate()?;
                    let response = self.runtime.browser_extract(ctx, session, request)?;
                    ctx.check()?;
                    extracted = true;
                    for (name, rule_values) in response.values {
                        total_results = total_results.saturating_add(rule_values.len());
                        if total_results > ctx.limits.max_extract_results {
                            return Err(CoreError::Runtime(RuntimeError::TooLarge));
                        }
                        for value in &rule_values {
                            if value.len() > ctx.limits.max_extract_value_bytes {
                                return Err(CoreError::Runtime(RuntimeError::TooLarge));
                            }
                        }
                        first.insert(
                            name.clone(),
                            Value::String(rule_values.first().cloned().unwrap_or_default()),
                        );
                        values.insert(name, rule_values);
                    }
                }
            }
        }
        Ok(extracted.then(|| {
            json!({
                "values": values,
                "first": first,
            })
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_browser_step(
        &mut self,
        task: &Task,
        execution: &ExecutionRecord,
        browser_step: &BrowserStep,
        step: &StepDefinition,
        ctx: &ExecContext,
        context: &TemplateContext,
        side_effect_started: &mut bool,
    ) -> CoreResult<Value> {
        let url = render_template(&browser_step.url, context, self.secrets)?
            .expose()
            .to_owned();
        let snapshot = if task.persist_session {
            let account = task.account_name.as_deref().ok_or_else(|| {
                CoreError::InvalidInput("persist_session requires an account".to_owned())
            })?;
            self.core.load_account_snapshot(account)?
        } else {
            None
        };
        self.mark_side_effect(task, execution, side_effect_started)?;
        let session = self.runtime.browser_open(ctx, snapshot)?;
        let result: CoreResult<Value> = (|| {
            let navigation =
                self.runtime
                    .browser_navigate(ctx, &session, BrowserNavigateRequest { url })?;
            let extract =
                self.execute_browser_actions(browser_step, &step.id, ctx, &session, context)?;
            let screenshot = if browser_step.screenshot {
                let artifact: ArtifactRef = self.runtime.browser_screenshot(ctx, &session)?;
                let meta = self.core.record_artifact(
                    &task.id,
                    &execution.id,
                    &artifact,
                    &ctx.artifacts,
                    now_ms(),
                )?;
                json!({
                    "id": meta.id,
                    "kind": meta.kind.as_str(),
                    "file_name": meta.file_name,
                    "bytes": meta.bytes,
                })
            } else {
                Value::Null
            };
            if task.persist_session {
                let account = task.account_name.as_deref().ok_or_else(|| {
                    CoreError::InvalidInput("persist_session requires an account".to_owned())
                })?;
                let snapshot: SessionSnapshot = self.runtime.browser_snapshot(ctx, &session)?;
                let saved = self.core.save_account_snapshot_fenced(
                    account,
                    &task.id,
                    &execution.id,
                    &snapshot,
                    now_ms(),
                )?;
                if !saved {
                    return Err(CoreError::Conflict(
                        "execution fence lost while saving session snapshot".to_owned(),
                    ));
                }
            }
            let mut output = json!({
                "step": step.id,
                "final_url": navigation.final_url,
                "status": navigation.status,
                "title": navigation.title,
                "screenshot": screenshot,
            });
            if let Some(extract) = extract
                && let Value::Object(map) = &mut output
            {
                map.insert("extract".to_owned(), extract);
            }
            Ok(output)
        })();
        let close_result = self.runtime.browser_close(ctx, &session);
        match (result, close_result) {
            (Ok(value), Ok(())) => Ok(value),
            (Ok(_), Err(err)) => Err(CoreError::Runtime(err)),
            (Err(err), _) => Err(err),
        }
    }

    fn mark_side_effect(
        &mut self,
        task: &Task,
        execution: &ExecutionRecord,
        side_effect_started: &mut bool,
    ) -> CoreResult<()> {
        if !*side_effect_started {
            let marked = self
                .core
                .mark_side_effect_started(&task.id, &execution.id, now_ms())?;
            if !marked {
                return Err(CoreError::Conflict(
                    "execution fence lost before side-effecting step".to_owned(),
                ));
            }
            *side_effect_started = true;
        }
        Ok(())
    }

    fn handle_failure(
        &mut self,
        task: &Task,
        execution: &ExecutionRecord,
        ctx: &ExecContext,
        err: CoreError,
        side_effect_started: bool,
    ) -> CoreResult<AttemptOutcome> {
        if ctx.is_cancelled() || matches!(err, CoreError::Runtime(RuntimeError::Cancelled)) {
            return self.finish_attempt(
                task,
                execution,
                ExecutionStatus::Cancelled,
                TaskStatus::Cancelled,
                Some("cancelled"),
                "execution fence lost while finalizing cancellation",
            );
        }
        if matches!(err, CoreError::Runtime(RuntimeError::DeadlineExceeded))
            || ctx.remaining().is_zero()
        {
            return self.finalize_failure(
                task,
                execution,
                CoreError::Runtime(RuntimeError::DeadlineExceeded),
                false,
            );
        }
        let retryable = is_retryable_error(&err) && !side_effect_started;
        self.finalize_failure(task, execution, err, retryable)
    }

    fn finalize_failure(
        &mut self,
        task: &Task,
        execution: &ExecutionRecord,
        err: CoreError,
        retryable: bool,
    ) -> CoreResult<AttemptOutcome> {
        let message = err.to_string();
        if retryable && task.auto_attempts_used < task.max_attempts {
            self.finish_attempt(
                task,
                execution,
                ExecutionStatus::Failed,
                TaskStatus::Queued,
                Some(&message),
                "execution fence lost while requeueing retry",
            )
        } else {
            self.finish_attempt(
                task,
                execution,
                ExecutionStatus::Failed,
                TaskStatus::Failed,
                Some(&message),
                "execution fence lost while finalizing failure",
            )
        }
    }

    fn finish_attempt(
        &mut self,
        task: &Task,
        execution: &ExecutionRecord,
        execution_status: ExecutionStatus,
        task_status: TaskStatus,
        error: Option<&str>,
        fence_error: &str,
    ) -> CoreResult<AttemptOutcome> {
        #[cfg(test)]
        if let Some(hook) = &self.pre_finalize_hook {
            hook();
        }
        let actual = self.core.finish_execution(
            &task.id,
            &execution.id,
            execution_status,
            task_status,
            error,
            now_ms(),
        )?;
        match actual {
            Some(TaskStatus::Succeeded) => Ok(AttemptOutcome::Succeeded),
            Some(TaskStatus::Failed) => Ok(AttemptOutcome::Failed),
            Some(TaskStatus::Cancelled) => Ok(AttemptOutcome::Cancelled),
            Some(TaskStatus::Queued) => Ok(AttemptOutcome::Requeued),
            Some(_) | None => Err(CoreError::Conflict(fence_error.to_owned())),
        }
    }
}

enum AttemptOutcome {
    Succeeded,
    Failed,
    Cancelled,
    Requeued,
}

fn is_retryable_error(err: &CoreError) -> bool {
    matches!(
        err,
        CoreError::Runtime(
            RuntimeError::Transport { .. }
                | RuntimeError::Protocol { .. }
                | RuntimeError::Internal { .. }
        )
    )
}

fn make_cancel_signal(db_path: &Path, task_id: &str) -> CoreResult<CancelSignal> {
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(Duration::from_millis(1_000))?;
    let conn = Arc::new(Mutex::new(conn));
    let task_id = task_id.to_owned();
    Ok(CancelSignal::new(move || {
        let Ok(conn) = conn.lock() else {
            return false;
        };
        conn.query_row(
            "SELECT cancel_requested FROM tasks WHERE id=?1",
            [&task_id],
            |row| row.get::<_, i64>(0),
        )
        .map(|value| value != 0)
        .unwrap_or(false)
    }))
}

/// Convenience helper for embedding/tests that enqueues then runs due tasks.
pub struct QueueManager;

impl QueueManager {
    pub fn enqueue(
        core: &mut Core,
        request: crate::model::EnqueueTask,
    ) -> CoreResult<EnqueueOutcome> {
        core.enqueue_task(request)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use prsocial_contracts::{
        ArtifactRef, BrowserNavigateRequest, BrowserNavigation, BrowserSession, ExecContext,
        ExtractRequest, ExtractResponse, HttpRequest, HttpResponse, Runtime, RuntimeError,
        SessionSnapshot,
    };
    use serde_json::json;

    use super::*;
    use crate::config::CoreConfig;
    use crate::model::EnqueueTask;
    use crate::template::MapSecretProvider;

    struct CancelRaceRuntime {
        fail_http: bool,
    }

    impl Runtime for CancelRaceRuntime {
        fn http(
            &self,
            ctx: &ExecContext,
            _request: HttpRequest,
        ) -> Result<HttpResponse, RuntimeError> {
            ctx.check()?;
            if self.fail_http {
                Err(RuntimeError::transport("reset", "connection reset"))
            } else {
                Ok(HttpResponse {
                    status: 200,
                    final_url: "https://example.com/".to_owned(),
                    headers: Vec::new(),
                    body: Vec::new(),
                })
            }
        }

        fn extract(
            &self,
            _ctx: &ExecContext,
            _request: ExtractRequest,
        ) -> Result<ExtractResponse, RuntimeError> {
            Err(RuntimeError::Unsupported)
        }

        fn browser_open(
            &self,
            _ctx: &ExecContext,
            _snapshot: Option<SessionSnapshot>,
        ) -> Result<BrowserSession, RuntimeError> {
            Err(RuntimeError::Unsupported)
        }

        fn browser_navigate(
            &self,
            _ctx: &ExecContext,
            _session: &BrowserSession,
            _request: BrowserNavigateRequest,
        ) -> Result<BrowserNavigation, RuntimeError> {
            Err(RuntimeError::Unsupported)
        }

        fn browser_screenshot(
            &self,
            _ctx: &ExecContext,
            _session: &BrowserSession,
        ) -> Result<ArtifactRef, RuntimeError> {
            Err(RuntimeError::Unsupported)
        }

        fn browser_snapshot(
            &self,
            _ctx: &ExecContext,
            _session: &BrowserSession,
        ) -> Result<SessionSnapshot, RuntimeError> {
            Err(RuntimeError::Unsupported)
        }

        fn browser_close(
            &self,
            _ctx: &ExecContext,
            _session: &BrowserSession,
        ) -> Result<(), RuntimeError> {
            Err(RuntimeError::Unsupported)
        }
    }

    fn add_http_get_workflow(core: &mut Core) {
        let definition: WorkflowDefinition = serde_json::from_value(json!({
            "name": "wf",
            "steps": [{"id": "get", "type": "http", "method": "get", "url": "https://example.com/"}]
        }))
        .unwrap();
        core.add_workflow(definition).unwrap();
    }

    fn cancel_before_finalize(
        max_attempts: Option<u32>,
        fail_http: bool,
    ) -> (RunSummary, TaskStatus, ExecutionStatus) {
        let dir = tempfile::tempdir().unwrap();
        let mut core = Core::open(dir.path(), CoreConfig::default()).unwrap();
        add_http_get_workflow(&mut core);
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
        let runtime = CancelRaceRuntime { fail_http };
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
}
