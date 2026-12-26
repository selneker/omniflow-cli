#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ArtifactKind, ArtifactRef, BrowserCapabilities, BrowserClickRequest, BrowserExtractMode,
    BrowserExtractRequest, BrowserExtractResponse, BrowserFillRequest, BrowserHttpsEnforcement,
    BrowserNavigateRequest, BrowserNavigation, BrowserNetworkEnforcement, BrowserOperation,
    BrowserPressRequest, BrowserSchemeEnforcement, BrowserSession, BrowserWaitRequest,
    BrowserWaitResult, ExtractRequest, ExtractResponse, Header, HostRule, HttpMethod, HttpRequest,
    HttpResponse, NetworkPolicy, NetworkScheme, Runtime, RuntimeError, SessionSnapshot,
    TrustedNetworkConfig,
};
use prsocial_core::{
    Core, CoreConfig, EnqueueTask, ExecutionRecord, RunSummary, Task, Worker, WorkflowDefinition,
};
use serde_json::Value;

pub fn example_config() -> CoreConfig {
    let trusted = TrustedNetworkConfig {
        schemes: [NetworkScheme::Https].into_iter().collect(),
        allowed_hosts: vec![HostRule::new("example.com", true).unwrap()],
        allowed_ports: [443].into_iter().collect(),
        max_redirects: 2,
        max_response_bytes: 1024 * 1024,
        default_allow_public: false,
        allow_private_addresses: false,
    };
    CoreConfig::default().with_trusted_network(trusted.into_policy().unwrap())
}

pub fn parse_workflow(value: Value) -> WorkflowDefinition {
    serde_json::from_value(value).expect("valid workflow JSON")
}

pub fn simple_http_workflow(method: &str, url: &str) -> WorkflowDefinition {
    parse_workflow(serde_json::json!({
        "name": "wf",
        "steps": [{"id": "get", "type": "http", "method": method, "url": url}]
    }))
}

pub fn add_workflow(core: &mut Core, value: Value) -> prsocial_core::WorkflowVersion {
    core.add_workflow(parse_workflow(value))
        .expect("add workflow")
}

pub fn enqueue_default(core: &mut Core, workflow: &str) -> Task {
    core.enqueue_task(EnqueueTask {
        workflow_name: workflow.to_owned(),
        version: None,
        input: serde_json::json!({}),
        scheduled_at_ms: None,
        max_attempts: None,
        timeout_ms: None,
        account: None,
        persist_session: false,
        idempotency_key: None,
    })
    .expect("enqueue")
    .task
}

pub fn run_all(
    core: &mut Core,
    runtime: &dyn Runtime,
    secrets: &dyn prsocial_core::SecretProvider,
) -> RunSummary {
    let mut worker = Worker::new(core, runtime, secrets).expect("worker");
    worker.run_due(None).expect("run due")
}

#[derive(Clone)]
pub struct ScreenshotPlan {
    pub file_name: String,
    pub bytes: Vec<u8>,
    pub reported_bytes: Option<u64>,
    pub write: bool,
    pub symlink: bool,
}

impl ScreenshotPlan {
    pub fn valid(file_name: &str, bytes: &[u8]) -> Self {
        Self {
            file_name: file_name.to_owned(),
            bytes: bytes.to_vec(),
            reported_bytes: None,
            write: true,
            symlink: false,
        }
    }
}

pub struct MockRuntime {
    http_delay_ms: Mutex<u64>,
    http_hook: Mutex<Option<std::sync::Arc<dyn Fn() + Send + Sync>>>,
    http_queue: Mutex<VecDeque<Result<HttpResponse, RuntimeError>>>,
    extract_result: Mutex<Option<Result<ExtractResponse, RuntimeError>>>,
    navigate_result: Mutex<Result<BrowserNavigation, RuntimeError>>,
    click_result: Mutex<Result<(), RuntimeError>>,
    fill_result: Mutex<Result<(), RuntimeError>>,
    press_result: Mutex<Result<(), RuntimeError>>,
    wait_result: Mutex<Result<BrowserWaitResult, RuntimeError>>,
    browser_extract_result: Mutex<Option<Result<BrowserExtractResponse, RuntimeError>>>,
    wait_delay_ms: Mutex<u64>,
    browser_action_hook: Mutex<Option<std::sync::Arc<dyn Fn() + Send + Sync>>>,
    screenshot_plan: Mutex<Option<Result<ScreenshotPlan, RuntimeError>>>,
    snapshot_result: Mutex<Result<SessionSnapshot, RuntimeError>>,
    close_result: Mutex<Result<(), RuntimeError>>,
    http_requests: Mutex<Vec<HttpRequest>>,
    extract_requests: Mutex<Vec<ExtractRequest>>,
    click_requests: Mutex<Vec<BrowserClickRequest>>,
    fill_requests: Mutex<Vec<BrowserFillRequest>>,
    press_requests: Mutex<Vec<BrowserPressRequest>>,
    wait_requests: Mutex<Vec<BrowserWaitRequest>>,
    browser_extract_requests: Mutex<Vec<BrowserExtractRequest>>,
    browser_urls: Mutex<Vec<String>>,
    opened_snapshots: Mutex<Vec<Option<Vec<u8>>>>,
    networks: Mutex<Vec<NetworkPolicy>>,
    browser_action_networks: Mutex<Vec<NetworkPolicy>>,
    calls: Mutex<Vec<String>>,
}

impl Default for MockRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl MockRuntime {
    pub fn new() -> Self {
        Self {
            http_delay_ms: Mutex::new(0),
            http_hook: Mutex::new(None),
            http_queue: Mutex::new(VecDeque::new()),
            extract_result: Mutex::new(None),
            navigate_result: Mutex::new(Ok(BrowserNavigation {
                final_url: "https://example.com/final".to_owned(),
                status: Some(200),
                title: Some("Example".to_owned()),
            })),
            click_result: Mutex::new(Ok(())),
            fill_result: Mutex::new(Ok(())),
            press_result: Mutex::new(Ok(())),
            wait_result: Mutex::new(Ok(BrowserWaitResult { satisfied: true })),
            browser_extract_result: Mutex::new(None),
            wait_delay_ms: Mutex::new(0),
            browser_action_hook: Mutex::new(None),
            screenshot_plan: Mutex::new(None),
            snapshot_result: Mutex::new(Ok(
                SessionSnapshot::from_bytes(b"snapshot-v1".to_vec()).unwrap()
            )),
            close_result: Mutex::new(Ok(())),
            http_requests: Mutex::new(Vec::new()),
            extract_requests: Mutex::new(Vec::new()),
            click_requests: Mutex::new(Vec::new()),
            fill_requests: Mutex::new(Vec::new()),
            press_requests: Mutex::new(Vec::new()),
            wait_requests: Mutex::new(Vec::new()),
            browser_extract_requests: Mutex::new(Vec::new()),
            browser_urls: Mutex::new(Vec::new()),
            opened_snapshots: Mutex::new(Vec::new()),
            networks: Mutex::new(Vec::new()),
            browser_action_networks: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
        }
    }

    pub fn push_http(&self, result: Result<HttpResponse, RuntimeError>) {
        self.http_queue.lock().unwrap().push_back(result);
    }

    pub fn set_http_delay_ms(&self, delay_ms: u64) {
        *self.http_delay_ms.lock().unwrap() = delay_ms;
    }

    pub fn set_http_hook(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.http_hook.lock().unwrap() = Some(std::sync::Arc::new(hook));
    }

    pub fn set_extract(&self, result: Result<ExtractResponse, RuntimeError>) {
        *self.extract_result.lock().unwrap() = Some(result);
    }

    pub fn set_navigate(&self, result: Result<BrowserNavigation, RuntimeError>) {
        *self.navigate_result.lock().unwrap() = result;
    }

    pub fn set_click(&self, result: Result<(), RuntimeError>) {
        *self.click_result.lock().unwrap() = result;
    }

    pub fn set_fill(&self, result: Result<(), RuntimeError>) {
        *self.fill_result.lock().unwrap() = result;
    }

    pub fn set_press(&self, result: Result<(), RuntimeError>) {
        *self.press_result.lock().unwrap() = result;
    }

    pub fn set_wait(&self, result: Result<BrowserWaitResult, RuntimeError>) {
        *self.wait_result.lock().unwrap() = result;
    }

    pub fn set_browser_extract(&self, result: Result<BrowserExtractResponse, RuntimeError>) {
        *self.browser_extract_result.lock().unwrap() = Some(result);
    }

    pub fn set_wait_delay_ms(&self, delay_ms: u64) {
        *self.wait_delay_ms.lock().unwrap() = delay_ms;
    }

    pub fn set_browser_action_hook(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.browser_action_hook.lock().unwrap() = Some(std::sync::Arc::new(hook));
    }

    pub fn set_screenshot(&self, result: Result<ScreenshotPlan, RuntimeError>) {
        *self.screenshot_plan.lock().unwrap() = Some(result);
    }

    pub fn set_snapshot(&self, result: Result<SessionSnapshot, RuntimeError>) {
        *self.snapshot_result.lock().unwrap() = result;
    }

    pub fn set_close(&self, result: Result<(), RuntimeError>) {
        *self.close_result.lock().unwrap() = result;
    }

    pub fn http_requests(&self) -> Vec<HttpRequest> {
        self.http_requests.lock().unwrap().clone()
    }

    pub fn extract_requests(&self) -> Vec<ExtractRequest> {
        self.extract_requests.lock().unwrap().clone()
    }

    pub fn click_requests(&self) -> Vec<BrowserClickRequest> {
        self.click_requests.lock().unwrap().clone()
    }

    pub fn fill_requests(&self) -> Vec<BrowserFillRequest> {
        self.fill_requests.lock().unwrap().clone()
    }

    pub fn press_requests(&self) -> Vec<BrowserPressRequest> {
        self.press_requests.lock().unwrap().clone()
    }

    pub fn wait_requests(&self) -> Vec<BrowserWaitRequest> {
        self.wait_requests.lock().unwrap().clone()
    }

    pub fn browser_extract_requests(&self) -> Vec<BrowserExtractRequest> {
        self.browser_extract_requests.lock().unwrap().clone()
    }

    pub fn browser_action_networks(&self) -> Vec<NetworkPolicy> {
        self.browser_action_networks.lock().unwrap().clone()
    }

    pub fn browser_urls(&self) -> Vec<String> {
        self.browser_urls.lock().unwrap().clone()
    }

    pub fn opened_snapshots(&self) -> Vec<Option<Vec<u8>>> {
        self.opened_snapshots.lock().unwrap().clone()
    }

    pub fn networks(&self) -> Vec<NetworkPolicy> {
        self.networks.lock().unwrap().clone()
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn run_browser_action_hook(&self) {
        let hook = self.browser_action_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
    }
}

impl Runtime for MockRuntime {
    fn http(
        &self,
        ctx: &prsocial_contracts::ExecContext,
        request: HttpRequest,
    ) -> Result<HttpResponse, RuntimeError> {
        ctx.check()?;
        let hook = self.http_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
        let delay = *self.http_delay_ms.lock().unwrap();
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
        self.http_requests.lock().unwrap().push(request);
        self.networks.lock().unwrap().push(ctx.network.clone());
        self.calls.lock().unwrap().push("http".to_owned());
        if let Some(result) = self.http_queue.lock().unwrap().pop_front() {
            result
        } else {
            Ok(HttpResponse {
                status: 200,
                final_url: "https://example.com/".to_owned(),
                headers: vec![Header::new("content-type", "text/html".into())],
                body: b"<h1>Hello</h1>".to_vec(),
            })
        }
    }

    fn extract(
        &self,
        ctx: &prsocial_contracts::ExecContext,
        request: ExtractRequest,
    ) -> Result<ExtractResponse, RuntimeError> {
        ctx.check()?;
        self.extract_requests.lock().unwrap().push(request.clone());
        self.calls.lock().unwrap().push("extract".to_owned());
        if let Some(result) = self.extract_result.lock().unwrap().take() {
            result
        } else {
            let mut values = BTreeMap::new();
            for rule in request.rules {
                values.insert(rule.name, vec!["Hello".to_owned()]);
            }
            Ok(ExtractResponse { values })
        }
    }

    fn browser_capabilities(&self) -> BrowserCapabilities {
        BrowserCapabilities {
            available: true,
            network_policy_enforced: true,
            network_enforcement: BrowserNetworkEnforcement {
                http: BrowserSchemeEnforcement {
                    destination: true,
                    response_size: true,
                    redirect_limit: true,
                },
                https: BrowserHttpsEnforcement {
                    connect_authority: true,
                    origin_destination: true,
                    response_size: true,
                    redirect_limit: true,
                },
            },
            operations: [
                BrowserOperation::Open,
                BrowserOperation::Navigate,
                BrowserOperation::Click,
                BrowserOperation::Fill,
                BrowserOperation::Press,
                BrowserOperation::WaitFor,
                BrowserOperation::Extract,
                BrowserOperation::Screenshot,
                BrowserOperation::Snapshot,
                BrowserOperation::Close,
            ]
            .into_iter()
            .collect(),
            extract_modes: [
                BrowserExtractMode::Text,
                BrowserExtractMode::Html,
                BrowserExtractMode::Value,
                BrowserExtractMode::Attribute,
            ]
            .into_iter()
            .collect(),
        }
    }

    fn browser_open(
        &self,
        ctx: &prsocial_contracts::ExecContext,
        snapshot: Option<SessionSnapshot>,
    ) -> Result<BrowserSession, RuntimeError> {
        ctx.check()?;
        self.opened_snapshots
            .lock()
            .unwrap()
            .push(snapshot.map(|snapshot| snapshot.into_bytes()));
        self.networks.lock().unwrap().push(ctx.network.clone());
        self.calls.lock().unwrap().push("browser_open".to_owned());
        Ok(BrowserSession::from_runtime_token("mock-session"))
    }

    fn browser_navigate(
        &self,
        ctx: &prsocial_contracts::ExecContext,
        _session: &BrowserSession,
        request: BrowserNavigateRequest,
    ) -> Result<BrowserNavigation, RuntimeError> {
        ctx.check()?;
        self.browser_urls.lock().unwrap().push(request.url);
        self.calls
            .lock()
            .unwrap()
            .push("browser_navigate".to_owned());
        self.navigate_result.lock().unwrap().clone()
    }

    fn browser_click(
        &self,
        ctx: &prsocial_contracts::ExecContext,
        _session: &BrowserSession,
        request: BrowserClickRequest,
    ) -> Result<(), RuntimeError> {
        ctx.check()?;
        self.click_requests.lock().unwrap().push(request);
        self.browser_action_networks
            .lock()
            .unwrap()
            .push(ctx.network.clone());
        self.calls.lock().unwrap().push("browser_click".to_owned());
        self.run_browser_action_hook();
        self.click_result.lock().unwrap().clone()
    }

    fn browser_fill(
        &self,
        ctx: &prsocial_contracts::ExecContext,
        _session: &BrowserSession,
        request: BrowserFillRequest,
    ) -> Result<(), RuntimeError> {
        ctx.check()?;
        self.fill_requests.lock().unwrap().push(request);
        self.browser_action_networks
            .lock()
            .unwrap()
            .push(ctx.network.clone());
        self.calls.lock().unwrap().push("browser_fill".to_owned());
        self.run_browser_action_hook();
        self.fill_result.lock().unwrap().clone()
    }

    fn browser_press(
        &self,
        ctx: &prsocial_contracts::ExecContext,
        _session: &BrowserSession,
        request: BrowserPressRequest,
    ) -> Result<(), RuntimeError> {
        ctx.check()?;
        self.press_requests.lock().unwrap().push(request);
        self.browser_action_networks
            .lock()
            .unwrap()
            .push(ctx.network.clone());
        self.calls.lock().unwrap().push("browser_press".to_owned());
        self.run_browser_action_hook();
        self.press_result.lock().unwrap().clone()
    }

    fn browser_wait_for(
        &self,
        ctx: &prsocial_contracts::ExecContext,
        _session: &BrowserSession,
        request: BrowserWaitRequest,
    ) -> Result<BrowserWaitResult, RuntimeError> {
        ctx.check()?;
        self.wait_requests.lock().unwrap().push(request);
        self.browser_action_networks
            .lock()
            .unwrap()
            .push(ctx.network.clone());
        self.calls
            .lock()
            .unwrap()
            .push("browser_wait_for".to_owned());
        self.run_browser_action_hook();
        let delay_ms = *self.wait_delay_ms.lock().unwrap();
        if delay_ms > 0 {
            let target = Instant::now() + Duration::from_millis(delay_ms);
            loop {
                ctx.check()?;
                let now = Instant::now();
                if now >= target {
                    break;
                }
                let until_target = target.saturating_duration_since(now);
                let until_deadline = ctx.remaining();
                if until_deadline.is_zero() {
                    return Err(RuntimeError::DeadlineExceeded);
                }
                std::thread::sleep(
                    until_target
                        .min(until_deadline)
                        .min(Duration::from_millis(5)),
                );
            }
        }
        ctx.check()?;
        self.wait_result.lock().unwrap().clone()
    }

    fn browser_extract(
        &self,
        ctx: &prsocial_contracts::ExecContext,
        _session: &BrowserSession,
        request: BrowserExtractRequest,
    ) -> Result<BrowserExtractResponse, RuntimeError> {
        ctx.check()?;
        self.browser_extract_requests
            .lock()
            .unwrap()
            .push(request.clone());
        self.browser_action_networks
            .lock()
            .unwrap()
            .push(ctx.network.clone());
        self.calls
            .lock()
            .unwrap()
            .push("browser_extract".to_owned());
        self.run_browser_action_hook();
        ctx.check()?;
        if let Some(result) = self.browser_extract_result.lock().unwrap().take() {
            return result;
        }
        let values = request
            .rules
            .into_iter()
            .map(|rule| {
                let value = format!("{}:{}", rule.name, rule.selector);
                (rule.name, vec![value])
            })
            .collect();
        Ok(BrowserExtractResponse { values })
    }

    fn browser_screenshot(
        &self,
        ctx: &prsocial_contracts::ExecContext,
        _session: &BrowserSession,
    ) -> Result<ArtifactRef, RuntimeError> {
        ctx.check()?;
        self.calls
            .lock()
            .unwrap()
            .push("browser_screenshot".to_owned());
        let plan = self
            .screenshot_plan
            .lock()
            .unwrap()
            .take()
            .transpose()?
            .unwrap_or_else(|| ScreenshotPlan::valid("shot.png", b"png-bytes"));
        let path = ctx.artifacts.execution_dir.join(&plan.file_name);
        if plan.write {
            if plan.symlink {
                #[cfg(unix)]
                {
                    let real_name = format!("real-{}", plan.file_name);
                    let real_path = ctx.artifacts.execution_dir.join(real_name);
                    std::fs::write(&real_path, &plan.bytes).unwrap();
                    if path.exists() {
                        let _ = std::fs::remove_file(&path);
                    }
                    std::os::unix::fs::symlink(real_path, &path).unwrap();
                }
            } else if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
                std::fs::write(&path, &plan.bytes).unwrap();
            }
        }
        Ok(ArtifactRef {
            kind: ArtifactKind::Screenshot,
            file_name: plan.file_name,
            bytes: plan.reported_bytes.unwrap_or(plan.bytes.len() as u64),
        })
    }

    fn browser_snapshot(
        &self,
        ctx: &prsocial_contracts::ExecContext,
        _session: &BrowserSession,
    ) -> Result<SessionSnapshot, RuntimeError> {
        ctx.check()?;
        self.calls
            .lock()
            .unwrap()
            .push("browser_snapshot".to_owned());
        self.snapshot_result.lock().unwrap().clone()
    }

    fn browser_close(
        &self,
        ctx: &prsocial_contracts::ExecContext,
        _session: &BrowserSession,
    ) -> Result<(), RuntimeError> {
        self.calls.lock().unwrap().push("browser_close".to_owned());
        let _ = ctx.remaining();
        self.close_result.lock().unwrap().clone()
    }
}

pub fn future_exec_ctx_for_tests() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

pub fn header_value(request: &HttpRequest, name: &str) -> Option<String> {
    request
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.expose_secret().to_owned())
}

pub fn method_get() -> HttpMethod {
    HttpMethod::Get
}

#[allow(dead_code)]
pub fn execution_ids(core: &Core, task_id: &str) -> Vec<String> {
    core.list_task_executions(task_id)
        .unwrap()
        .into_iter()
        .map(|execution: ExecutionRecord| execution.id)
        .collect()
}
