#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ArtifactKind, ArtifactRef, BrowserNavigateRequest, BrowserNavigation, BrowserSession,
    ExtractRequest, ExtractResponse, Header, HostRule, HttpMethod, HttpRequest, HttpResponse,
    NetworkPolicy, NetworkScheme, Runtime, RuntimeError, SessionSnapshot, TrustedNetworkConfig,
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
    screenshot_plan: Mutex<Option<Result<ScreenshotPlan, RuntimeError>>>,
    snapshot_result: Mutex<Result<SessionSnapshot, RuntimeError>>,
    close_result: Mutex<Result<(), RuntimeError>>,
    http_requests: Mutex<Vec<HttpRequest>>,
    extract_requests: Mutex<Vec<ExtractRequest>>,
    browser_urls: Mutex<Vec<String>>,
    opened_snapshots: Mutex<Vec<Option<Vec<u8>>>>,
    networks: Mutex<Vec<NetworkPolicy>>,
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
            screenshot_plan: Mutex::new(None),
            snapshot_result: Mutex::new(Ok(
                SessionSnapshot::from_bytes(b"snapshot-v1".to_vec()).unwrap()
            )),
            close_result: Mutex::new(Ok(())),
            http_requests: Mutex::new(Vec::new()),
            extract_requests: Mutex::new(Vec::new()),
            browser_urls: Mutex::new(Vec::new()),
            opened_snapshots: Mutex::new(Vec::new()),
            networks: Mutex::new(Vec::new()),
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
