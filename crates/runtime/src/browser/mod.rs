pub(crate) mod proxy;

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use headless_chrome::browser::tab::{ModifierKey, NoElementFound};
use headless_chrome::protocol::cdp::{Network, Page};
use headless_chrome::types::RemoteError;
use headless_chrome::util::Timeout as WaitTimeout;
use headless_chrome::{Browser, Element, Tab};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use prsocial_contracts::{
    ArtifactKind, ArtifactRef, BrowserClickRequest, BrowserExtractMode, BrowserExtractRequest,
    BrowserExtractResponse, BrowserFillRequest, BrowserKeyModifier, BrowserNavigateRequest,
    BrowserNavigation, BrowserPressRequest, BrowserWaitCondition, BrowserWaitRequest,
    BrowserWaitResult, BrowserWaitTarget, ExecContext, MAX_ARTIFACT_BYTES,
    MAX_ARTIFACT_TOTAL_BYTES, MAX_ARTIFACTS_PER_EXECUTION, NetworkPolicy, RuntimeError,
    SessionSnapshot, is_safe_artifact_file_name,
};
use serde_json::Value as JsonValue;
use tempfile::TempDir;

use self::proxy::PolicyProxy;

const LAUNCH_TIMEOUT: Duration = Duration::from_secs(20);
const BROWSER_ACTION_TIMEOUT: Duration = Duration::from_secs(30);
// headless_chrome uses this as its idle event-loop timeout and CDP call timeout.
// Real operation deadlines are enforced by with_watchdog killing the process group.
const BROWSER_IDLE_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

const FILL_JS: &str = r#"function(value) {
    if (!('value' in this)) {
        return false;
    }
    this.focus();
    const descriptor = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(this), 'value');
    if (descriptor && typeof descriptor.set === 'function') {
        descriptor.set.call(this, value);
    } else {
        this.value = value;
    }
    this.dispatchEvent(new Event('input', { bubbles: true }));
    this.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
}"#;

const VISIBLE_JS: &str = r#"function() {
    if (typeof this.checkVisibility === 'function') {
        return !!this.checkVisibility();
    }
    const rect = this.getBoundingClientRect();
    const style = window.getComputedStyle(this);
    return !!(rect.width || rect.height)
        && style.display !== 'none'
        && style.visibility !== 'hidden'
        && style.opacity !== '0';
}"#;

const TEXT_JS: &str = r#"function() {
    return typeof this.innerText === 'string' ? this.innerText : '';
}"#;

const HTML_JS: &str = r#"function() {
    return typeof this.innerHTML === 'string' ? this.innerHTML : '';
}"#;

const VALUE_JS: &str = r#"function() {
    return this.value == null ? '' : String(this.value);
}"#;

const ATTRIBUTE_JS: &str = r#"function(name) {
    return this.getAttribute(name);
}"#;

pub(crate) struct BrowserHandle {
    _browser: Browser,
    tab: Arc<Tab>,
    _proxy: PolicyProxy,
    process: ProcessGuard,
    _profile: TempDir,
    policy: NetworkPolicy,
}

impl BrowserHandle {
    pub(crate) fn open(
        binary: &Path,
        ctx: &ExecContext,
        snapshot: Option<&SessionSnapshot>,
        allow_no_sandbox: bool,
        enforcement_verified: bool,
    ) -> Result<Self, RuntimeError> {
        ctx.check()?;
        ctx.network.validate()?;
        if !enforcement_verified {
            return Err(RuntimeError::policy(
                "browser-policy",
                "browser network-policy enforcement is not verified; launch refused",
            ));
        }
        if !binary.is_file() {
            return Err(RuntimeError::Unsupported);
        }

        let proxy = PolicyProxy::start(ctx.network.clone())?;
        let profile = tempfile::Builder::new()
            .prefix("prsocial-chrome-")
            .tempdir()
            .map_err(|_| RuntimeError::internal("browser", "could not create browser profile"))?;
        let mut command = Command::new(binary);
        command
            .arg("--headless")
            .arg("--remote-debugging-port=0")
            .arg("--remote-debugging-address=127.0.0.1")
            .arg(format!("--user-data-dir={}", profile.path().display()))
            .arg(format!("--proxy-server={}", proxy.url()))
            .arg("--proxy-bypass-list=<-loopback>")
            .arg("--disable-quic")
            .arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
            .arg("--dns-prefetch-disable")
            .arg("--disable-background-networking")
            .arg("--disable-component-update")
            .arg("--disable-sync")
            .arg("--disable-default-apps")
            .arg("--disable-extensions")
            .arg("--disable-dev-shm-usage")
            .arg("--disable-gpu")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-popup-blocking")
            .arg("--disable-prompt-on-repost")
            .arg("--password-store=basic")
            .arg("--use-mock-keychain")
            .arg("--metrics-recording-only")
            .arg("--disable-features=TranslateUI,BlinkGenPropertyTrees")
            .arg("--window-size=1280,800")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if allow_no_sandbox {
            command.arg("--no-sandbox").arg("--disable-setuid-sandbox");
        }
        command.process_group(0);
        let child = command
            .spawn()
            .map_err(|_| RuntimeError::internal("browser", "could not start browser"))?;
        let process = ProcessGuard::new(child, ctx.limits.shutdown_grace);
        let process_control = process.control();

        let port_file = profile.path().join("DevToolsActivePort");
        let deadline = Instant::now() + LAUNCH_TIMEOUT.min(ctx.remaining());
        let ws_url = loop {
            ctx.check()?;
            let process_exited = process
                .child_exited()
                .map_err(|_| RuntimeError::internal("browser", "browser process status failed"))?;
            if process_exited {
                return Err(RuntimeError::internal(
                    "browser",
                    "browser exited before DevTools endpoint was ready",
                ));
            }
            if let Ok(contents) = std::fs::read_to_string(&port_file) {
                let mut lines = contents.lines();
                if let (Some(port), Some(path)) = (lines.next(), lines.next()) {
                    if let Ok(port) = port.trim().parse::<u16>() {
                        if path.starts_with("/devtools/browser/") {
                            break format!("ws://127.0.0.1:{port}{}", path.trim());
                        }
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(RuntimeError::transport(
                    "browser-launch",
                    "browser DevTools endpoint did not become ready",
                ));
            }
            thread::sleep(Duration::from_millis(25));
        };

        ctx.check()?;
        let browser = finish_guarded(
            ctx,
            with_watchdog(&process_control, ctx, || {
                Browser::connect_with_timeout(ws_url, BROWSER_IDLE_TIMEOUT)
                    .map_err(|_| RuntimeError::protocol("browser", "could not connect to browser"))
            }),
        )?;
        let tab = finish_guarded(
            ctx,
            with_watchdog(&process_control, ctx, || {
                browser
                    .new_tab()
                    .map_err(|_| RuntimeError::protocol("browser", "could not create browser tab"))
            }),
        )?;
        let mut handle = Self {
            _browser: browser,
            tab,
            _proxy: proxy,
            process,
            _profile: profile,
            policy: ctx.network.clone(),
        };
        if let Some(snapshot) = snapshot {
            let process_control = handle.process.control();
            finish_guarded(
                ctx,
                with_watchdog(&process_control, ctx, || handle.import_cookies(snapshot)),
            )?;
        }
        Ok(handle)
    }

    pub(crate) fn navigate(
        &mut self,
        ctx: &ExecContext,
        request: BrowserNavigateRequest,
    ) -> Result<BrowserNavigation, RuntimeError> {
        ctx.check()?;
        self.ensure_policy(ctx)?;
        let target = crate::policy::validate_browser_url(&request.url, &ctx.network)?;
        let scheme = target.url.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(RuntimeError::policy(
                "browser-navigate",
                "browser navigation supports only http and https",
            ));
        }
        let timeout = action_timeout(ctx)?;
        self.tab.set_default_timeout(timeout);
        let tab = Arc::clone(&self.tab);
        let process = self.process.control();
        let result = with_watchdog(&process, ctx, || {
            tab.navigate_to(target.url.as_str())
                .map_err(|_| RuntimeError::transport("browser-navigate", "navigation failed"))?;
            tab.wait_until_navigated()
                .map_err(|_| RuntimeError::transport("browser-navigate", "navigation timed out"))?;
            Ok(())
        });
        finish_guarded(ctx, result)?;
        let final_url = tab.get_url();
        let title = tab.get_title().ok();
        Ok(BrowserNavigation {
            final_url,
            status: None,
            title,
        })
    }

    pub(crate) fn click(
        &mut self,
        ctx: &ExecContext,
        request: BrowserClickRequest,
    ) -> Result<(), RuntimeError> {
        ctx.check()?;
        self.ensure_policy(ctx)?;
        request.validate()?;
        let timeout = action_timeout(ctx)?;
        self.tab.set_default_timeout(timeout);
        let tab = Arc::clone(&self.tab);
        let process = self.process.control();
        let result = with_watchdog(&process, ctx, || {
            let element = find_exact(&tab, &request.selector, ctx)?;
            element
                .click()
                .map_err(|_| map_action_error(ctx, "browser-click"))?;
            Ok(())
        });
        finish_guarded(ctx, result)
    }

    pub(crate) fn fill(
        &mut self,
        ctx: &ExecContext,
        request: BrowserFillRequest,
    ) -> Result<(), RuntimeError> {
        ctx.check()?;
        self.ensure_policy(ctx)?;
        request.validate()?;
        let timeout = action_timeout(ctx)?;
        self.tab.set_default_timeout(timeout);
        let tab = Arc::clone(&self.tab);
        let process = self.process.control();
        let result = with_watchdog(&process, ctx, || {
            let element = find_exact(&tab, &request.selector, ctx)?;
            let object = element
                .call_js_fn(
                    FILL_JS,
                    vec![JsonValue::String(request.value.expose_secret().to_owned())],
                    false,
                )
                .map_err(|_| map_action_error(ctx, "browser-fill"))?;
            if object.value.and_then(|value| value.as_bool()) != Some(true) {
                return Err(RuntimeError::invalid(
                    "fill-target",
                    "element cannot be filled",
                ));
            }
            Ok(())
        });
        finish_guarded(ctx, result)
    }

    pub(crate) fn press(
        &mut self,
        ctx: &ExecContext,
        request: BrowserPressRequest,
    ) -> Result<(), RuntimeError> {
        ctx.check()?;
        self.ensure_policy(ctx)?;
        request.validate()?;
        let timeout = action_timeout(ctx)?;
        self.tab.set_default_timeout(timeout);
        let tab = Arc::clone(&self.tab);
        let process = self.process.control();
        let key = if request.key == "Space" {
            " ".to_owned()
        } else {
            request.key.clone()
        };
        let modifiers: Vec<ModifierKey> = request
            .modifiers
            .iter()
            .map(|modifier| match modifier {
                BrowserKeyModifier::Alt => ModifierKey::Alt,
                BrowserKeyModifier::Control => ModifierKey::Ctrl,
                BrowserKeyModifier::Meta => ModifierKey::Meta,
                BrowserKeyModifier::Shift => ModifierKey::Shift,
            })
            .collect();
        let selector = request.selector.clone();
        let result = with_watchdog(&process, ctx, || {
            if let Some(selector) = selector.as_deref() {
                let element = find_exact(&tab, selector, ctx)?;
                element
                    .focus()
                    .map_err(|_| map_action_error(ctx, "browser-press"))?;
            }
            let modifiers = if modifiers.is_empty() {
                None
            } else {
                Some(modifiers.as_slice())
            };
            tab.press_key_with_modifiers(&key, modifiers)
                .map_err(|_| map_action_error(ctx, "browser-press"))?;
            Ok(())
        });
        finish_guarded(ctx, result)
    }

    pub(crate) fn wait_for(
        &mut self,
        ctx: &ExecContext,
        request: BrowserWaitRequest,
    ) -> Result<BrowserWaitResult, RuntimeError> {
        ctx.check()?;
        self.ensure_policy(ctx)?;
        request.validate()?;
        let budget = request.wait_budget(ctx)?;
        self.tab.set_default_timeout(budget);
        let tab = Arc::clone(&self.tab);
        let process = self.process.control();
        let result = with_watchdog(&process, ctx, || match &request.target {
            BrowserWaitTarget::Navigation => wait_navigation(&tab, ctx),
            BrowserWaitTarget::Selector(selector) => {
                wait_selector(&tab, selector, request.condition, ctx, budget)
            }
        });
        finish_guarded(ctx, result)
    }

    pub(crate) fn extract(
        &mut self,
        ctx: &ExecContext,
        request: BrowserExtractRequest,
    ) -> Result<BrowserExtractResponse, RuntimeError> {
        ctx.check()?;
        self.ensure_policy(ctx)?;
        request.validate()?;
        let timeout = action_timeout(ctx)?;
        self.tab.set_default_timeout(timeout);
        let tab = Arc::clone(&self.tab);
        let process = self.process.control();
        let result = with_watchdog(&process, ctx, || extract_from_tab(&tab, ctx, &request));
        finish_guarded(ctx, result)
    }

    pub(crate) fn screenshot(&mut self, ctx: &ExecContext) -> Result<ArtifactRef, RuntimeError> {
        ctx.check()?;
        self.ensure_policy(ctx)?;
        let timeout = action_timeout(ctx)?;
        self.tab.set_default_timeout(timeout);
        let tab = Arc::clone(&self.tab);
        let process = self.process.control();
        let result = with_watchdog(&process, ctx, || {
            tab.capture_screenshot(Page::CaptureScreenshotFormatOption::Png, None, None, true)
                .map_err(|_| RuntimeError::protocol("browser-screenshot", "screenshot failed"))
        });
        let bytes = finish_guarded(ctx, result)?;
        let file_name = write_artifact(ctx, &bytes, "png")?;
        Ok(ArtifactRef {
            kind: ArtifactKind::Screenshot,
            file_name,
            bytes: bytes.len() as u64,
        })
    }

    pub(crate) fn snapshot(&mut self, ctx: &ExecContext) -> Result<SessionSnapshot, RuntimeError> {
        ctx.check()?;
        self.ensure_policy(ctx)?;
        let timeout = action_timeout(ctx)?;
        self.tab.set_default_timeout(timeout);
        let tab = Arc::clone(&self.tab);
        let process = self.process.control();
        let result = with_watchdog(&process, ctx, || {
            tab.get_cookies()
                .map_err(|_| RuntimeError::protocol("browser-session", "cookie snapshot failed"))
        });
        let cookies = finish_guarded(ctx, result)?;
        let bytes = serde_json::to_vec(&cookies).map_err(|_| {
            RuntimeError::internal("browser-session", "cookie serialization failed")
        })?;
        SessionSnapshot::from_bytes(bytes)
    }

    pub(crate) fn close(&mut self, ctx: &ExecContext) -> Result<(), RuntimeError> {
        let check = ctx.check();
        self.process.terminate();
        check
    }

    fn ensure_policy(&self, ctx: &ExecContext) -> Result<(), RuntimeError> {
        if ctx.network != self.policy {
            return Err(RuntimeError::policy(
                "browser-policy",
                "network policy cannot change during a browser session",
            ));
        }
        Ok(())
    }

    fn import_cookies(&mut self, snapshot: &SessionSnapshot) -> Result<(), RuntimeError> {
        if snapshot.as_bytes().is_empty() {
            return Ok(());
        }
        let cookies: Vec<Network::Cookie> = serde_json::from_slice(snapshot.as_bytes())
            .map_err(|_| RuntimeError::protocol("browser-session", "invalid browser snapshot"))?;
        let params: Vec<Network::CookieParam> = cookies
            .into_iter()
            .map(|cookie| Network::CookieParam {
                name: cookie.name,
                value: cookie.value,
                url: None,
                domain: Some(cookie.domain),
                path: Some(cookie.path),
                secure: Some(cookie.secure),
                http_only: Some(cookie.http_only),
                same_site: cookie.same_site,
                expires: if cookie.session {
                    None
                } else {
                    Some(cookie.expires)
                },
                priority: Some(cookie.priority),
                same_party: Some(cookie.same_party),
                source_scheme: Some(cookie.source_scheme),
                source_port: Some(cookie.source_port),
                partition_key: cookie.partition_key,
            })
            .collect();
        self.tab
            .set_cookies(params)
            .map_err(|_| RuntimeError::protocol("browser-session", "could not import cookies"))?;
        Ok(())
    }
}

impl Drop for BrowserHandle {
    fn drop(&mut self) {
        self.process.terminate();
    }
}

#[derive(Clone)]
struct ProcessControl {
    inner: Arc<ProcessGroup>,
}

struct ProcessGuard {
    control: ProcessControl,
}

struct ProcessGroup {
    pgid: i32,
    child: Mutex<Child>,
    grace: Duration,
    finished: Mutex<bool>,
}

impl ProcessGuard {
    fn new(child: Child, grace: Duration) -> Self {
        let pgid = child.id() as i32;
        Self {
            control: ProcessControl {
                inner: Arc::new(ProcessGroup {
                    pgid,
                    child: Mutex::new(child),
                    grace,
                    finished: Mutex::new(false),
                }),
            },
        }
    }

    fn control(&self) -> ProcessControl {
        self.control.clone()
    }

    fn child_exited(&self) -> std::io::Result<bool> {
        let mut child = lock_unpoisoned(&self.control.inner.child);
        Ok(child.try_wait()?.is_some())
    }

    fn terminate(&self) -> bool {
        self.control.inner.terminate()
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let _ = self.control.inner.terminate();
    }
}

impl ProcessControl {
    fn terminate(&self) -> bool {
        self.inner.terminate()
    }
}

impl ProcessGroup {
    fn terminate(&self) -> bool {
        let mut finished = lock_unpoisoned(&self.finished);
        if *finished {
            return !group_exists(self.pgid);
        }
        let mut child = lock_unpoisoned(&self.child);
        let grace_deadline = Instant::now() + self.grace;
        signal_group(self.pgid, Signal::SIGTERM);
        loop {
            let child_done = child
                .try_wait()
                .map(|status| status.is_some())
                .unwrap_or(true);
            if child_done && !group_exists(self.pgid) {
                *finished = true;
                return true;
            }
            if Instant::now() >= grace_deadline {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        signal_group(self.pgid, Signal::SIGKILL);
        let kill_deadline = Instant::now() + self.grace.max(Duration::from_millis(500));
        loop {
            let child_done = child
                .try_wait()
                .map(|status| status.is_some())
                .unwrap_or(true);
            if child_done && !group_exists(self.pgid) {
                *finished = true;
                return true;
            }
            if Instant::now() >= kill_deadline {
                let child_done = child
                    .try_wait()
                    .map(|status| status.is_some())
                    .unwrap_or(true);
                let gone = !group_exists(self.pgid);
                *finished = true;
                return child_done && gone;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn signal_group(pgid: i32, signal: Signal) {
    // pgid is the process group created by CommandExt::process_group(0) for the
    // child this Runtime spawned; only that owned group is signalled.
    let _ = killpg(Pid::from_raw(pgid), signal);
}

fn group_exists(pgid: i32) -> bool {
    match killpg(Pid::from_raw(pgid), None) {
        Ok(()) => true,
        Err(nix::errno::Errno::ESRCH) => false,
        Err(_) => true,
    }
}

fn with_watchdog<F, T>(
    process: &ProcessControl,
    ctx: &ExecContext,
    action: F,
) -> Result<T, RuntimeError>
where
    F: FnOnce() -> Result<T, RuntimeError>,
{
    let done = Arc::new(AtomicBool::new(false));
    let thread_done = Arc::clone(&done);
    let deadline = ctx.deadline;
    let process = process.clone();
    thread::scope(|scope| {
        let handle = scope.spawn(move || {
            while !thread_done.load(Ordering::Acquire) {
                if Instant::now() >= deadline || ctx.is_cancelled() {
                    let _ = process.terminate();
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
        });
        let result = action();
        done.store(true, Ordering::Release);
        let _ = handle.join();
        result
    })
}

fn finish_guarded<T>(
    ctx: &ExecContext,
    result: Result<T, RuntimeError>,
) -> Result<T, RuntimeError> {
    match result {
        Ok(value) => {
            ctx.check()?;
            Ok(value)
        }
        Err(error) => {
            ctx.check()?;
            Err(error)
        }
    }
}

fn action_timeout(ctx: &ExecContext) -> Result<Duration, RuntimeError> {
    let timeout = BROWSER_ACTION_TIMEOUT.min(ctx.remaining());
    if timeout.is_zero() {
        Err(RuntimeError::DeadlineExceeded)
    } else {
        Ok(timeout)
    }
}

fn map_action_error(ctx: &ExecContext, code: &str) -> RuntimeError {
    if let Err(stop) = ctx.check() {
        return stop;
    }
    RuntimeError::protocol(code, "browser action failed")
}

fn find_exact<'a>(
    tab: &'a Tab,
    selector: &str,
    ctx: &ExecContext,
) -> Result<Element<'a>, RuntimeError> {
    let mut elements = query_elements(tab, selector, ctx)?;
    if elements.len() != 1 {
        return Err(RuntimeError::invalid(
            "element-match",
            "selector must match exactly one element",
        ));
    }
    elements.pop().ok_or_else(|| {
        RuntimeError::invalid("element-match", "selector must match exactly one element")
    })
}

fn query_elements<'a>(
    tab: &'a Tab,
    selector: &str,
    ctx: &ExecContext,
) -> Result<Vec<Element<'a>>, RuntimeError> {
    match tab.find_elements(selector) {
        Ok(elements) => Ok(elements),
        Err(error) => {
            ctx.check()?;
            if error.downcast_ref::<NoElementFound>().is_some() {
                return Ok(Vec::new());
            }
            if error.downcast_ref::<RemoteError>().is_some() {
                Err(RuntimeError::invalid(
                    "invalid-selector",
                    "selector is not valid CSS",
                ))
            } else {
                Err(RuntimeError::protocol(
                    "browser-selector",
                    "browser element lookup failed",
                ))
            }
        }
    }
}

fn wait_navigation(tab: &Tab, ctx: &ExecContext) -> Result<BrowserWaitResult, RuntimeError> {
    // headless_chrome treats "not currently navigating" as already complete, so
    // a NavigationComplete wait with no active navigation succeeds immediately.
    match tab.wait_until_navigated() {
        Ok(_) => Ok(BrowserWaitResult { satisfied: true }),
        Err(error) => {
            ctx.check()?;
            if error.downcast_ref::<WaitTimeout>().is_some() {
                Ok(BrowserWaitResult { satisfied: false })
            } else {
                Err(RuntimeError::protocol(
                    "browser-wait",
                    "navigation wait failed",
                ))
            }
        }
    }
}

fn wait_selector(
    tab: &Tab,
    selector: &str,
    condition: BrowserWaitCondition,
    ctx: &ExecContext,
    budget: Duration,
) -> Result<BrowserWaitResult, RuntimeError> {
    let local_deadline = Instant::now() + budget;
    loop {
        ctx.check()?;
        if selector_condition(tab, selector, condition, ctx)? {
            return Ok(BrowserWaitResult { satisfied: true });
        }
        ctx.check()?;
        let now = Instant::now();
        if now >= local_deadline {
            return Ok(BrowserWaitResult { satisfied: false });
        }
        thread::sleep((local_deadline - now).min(Duration::from_millis(25)));
    }
}

fn selector_condition(
    tab: &Tab,
    selector: &str,
    condition: BrowserWaitCondition,
    ctx: &ExecContext,
) -> Result<bool, RuntimeError> {
    match condition {
        BrowserWaitCondition::Attached => Ok(!query_elements(tab, selector, ctx)?.is_empty()),
        BrowserWaitCondition::Detached => Ok(query_elements(tab, selector, ctx)?.is_empty()),
        BrowserWaitCondition::Visible => {
            for element in query_elements(tab, selector, ctx)? {
                if element_visible(&element, ctx)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        BrowserWaitCondition::Hidden => {
            for element in query_elements(tab, selector, ctx)? {
                if element_visible(&element, ctx)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        BrowserWaitCondition::NavigationComplete => Err(RuntimeError::invalid(
            "invalid-wait-target",
            "selector waits cannot await navigation",
        )),
    }
}

fn element_visible(element: &Element<'_>, ctx: &ExecContext) -> Result<bool, RuntimeError> {
    match element.call_js_fn(VISIBLE_JS, Vec::new(), false) {
        Ok(object) => Ok(object.value.and_then(|v| v.as_bool()).unwrap_or(false)),
        Err(error) => {
            ctx.check()?;
            if error.downcast_ref::<RemoteError>().is_some() {
                // Element detached between query and visibility check.
                Ok(false)
            } else {
                Err(RuntimeError::protocol(
                    "browser-wait",
                    "visibility check failed",
                ))
            }
        }
    }
}

fn extract_from_tab(
    tab: &Tab,
    ctx: &ExecContext,
    request: &BrowserExtractRequest,
) -> Result<BrowserExtractResponse, RuntimeError> {
    let mut values = BTreeMap::new();
    let mut total_results = 0usize;
    for rule in &request.rules {
        ctx.check()?;
        let elements = query_elements(tab, &rule.selector, ctx)?;
        let mut rule_values = Vec::new();
        for element in elements {
            ctx.check()?;
            let extracted = match rule.mode {
                BrowserExtractMode::Text => {
                    Some(eval_js_string(&element, TEXT_JS, Vec::new(), ctx)?.unwrap_or_default())
                }
                BrowserExtractMode::Html => {
                    Some(eval_js_string(&element, HTML_JS, Vec::new(), ctx)?.unwrap_or_default())
                }
                BrowserExtractMode::Value => {
                    Some(eval_js_string(&element, VALUE_JS, Vec::new(), ctx)?.unwrap_or_default())
                }
                BrowserExtractMode::Attribute => {
                    let attribute = rule.attribute.as_deref().ok_or_else(|| {
                        RuntimeError::invalid(
                            "invalid-extract-rule",
                            "attribute extraction requires a non-empty attribute name",
                        )
                    })?;
                    eval_js_string(
                        &element,
                        ATTRIBUTE_JS,
                        vec![JsonValue::String(attribute.to_owned())],
                        ctx,
                    )?
                }
            };
            let Some(value) = extracted else {
                continue;
            };
            if total_results >= ctx.limits.max_extract_results {
                return Err(RuntimeError::TooLarge);
            }
            if value.len() > ctx.limits.max_extract_value_bytes {
                return Err(RuntimeError::TooLarge);
            }
            total_results += 1;
            rule_values.push(value);
        }
        values.insert(rule.name.clone(), rule_values);
    }
    Ok(BrowserExtractResponse { values })
}

fn eval_js_string(
    element: &Element<'_>,
    function: &str,
    args: Vec<JsonValue>,
    ctx: &ExecContext,
) -> Result<Option<String>, RuntimeError> {
    let object = element
        .call_js_fn(function, args, false)
        .map_err(|_| map_action_error(ctx, "browser-extract"))?;
    let Some(value) = object.value else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    value
        .as_str()
        .map(|text| Some(text.to_owned()))
        .ok_or_else(|| RuntimeError::protocol("browser-extract", "unexpected extraction result"))
}

fn write_artifact(
    ctx: &ExecContext,
    bytes: &[u8],
    extension: &str,
) -> Result<String, RuntimeError> {
    let policy = &ctx.artifacts;
    let max_file = policy.max_file_bytes.min(MAX_ARTIFACT_BYTES);
    let max_total = policy.max_total_bytes.min(MAX_ARTIFACT_TOTAL_BYTES);
    let max_files = policy.max_files.min(MAX_ARTIFACTS_PER_EXECUTION);
    if bytes.len() as u64 > max_file {
        return Err(RuntimeError::TooLarge);
    }
    let root = std::fs::canonicalize(&policy.execution_dir)
        .map_err(|_| RuntimeError::invalid("artifact-dir", "artifact directory is unavailable"))?;
    let (mut count, mut total) = (0u32, 0u64);
    let entries = std::fs::read_dir(&root)
        .map_err(|_| RuntimeError::invalid("artifact-dir", "artifact directory is unreadable"))?;
    for entry in entries.flatten() {
        if let Ok(metadata) = entry.metadata() {
            if metadata.is_file() {
                count = count.saturating_add(1);
                total = total.saturating_add(metadata.len());
            }
        }
    }
    if count >= max_files || total.saturating_add(bytes.len() as u64) > max_total {
        return Err(RuntimeError::TooLarge);
    }
    for index in 0..=max_files {
        let file_name = format!("screenshot-{index}.{extension}");
        if !is_safe_artifact_file_name(&file_name) {
            return Err(RuntimeError::internal("artifact", "invalid artifact name"));
        }
        let path: PathBuf = root.join(&file_name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                if file.write_all(bytes).is_err() {
                    let _ = std::fs::remove_file(&path);
                    return Err(RuntimeError::internal(
                        "artifact",
                        "could not write artifact",
                    ));
                }
                return Ok(file_name);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                return Err(RuntimeError::internal(
                    "artifact",
                    "could not create artifact",
                ));
            }
        }
    }
    Err(RuntimeError::TooLarge)
}

#[cfg(test)]
mod process_group_tests {
    use super::{ProcessGuard, group_exists};
    use nix::sys::signal::kill;
    use nix::unistd::Pid;
    use std::fs;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, Command};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    fn spawn_group(script: &str) -> (Child, tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let pid_path = dir.path().join("helper.pid");
        let mut command = Command::new("sh");
        command.arg("-c").arg(script).arg("sh").arg(&pid_path);
        command.process_group(0);
        let child = command.spawn().unwrap();
        (child, dir, pid_path)
    }

    fn read_pid(path: &Path) -> u32 {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(contents) = fs::read_to_string(path) {
                if let Ok(pid) = contents.trim().parse::<u32>() {
                    return pid;
                }
            }
            assert!(Instant::now() < deadline, "helper pid was not written");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn pid_alive(pid: u32) -> bool {
        match kill(Pid::from_raw(pid as i32), None) {
            Ok(()) => true,
            Err(nix::errno::Errno::ESRCH) => false,
            Err(_) => true,
        }
    }

    #[test]
    fn terminate_kills_helpers_after_leader_exited() {
        let (child, _dir, pid_path) = spawn_group("sleep 30 & echo $! > \"$1\"; exit 0");
        let guard = ProcessGuard::new(child, Duration::from_millis(300));
        let pgid = guard.control.inner.pgid;
        let helper = read_pid(&pid_path);
        assert!(pid_alive(helper));
        assert!(guard.terminate());
        assert!(!group_exists(pgid));
        assert!(!pid_alive(helper));
        assert!(guard.terminate());
    }

    #[test]
    fn terminate_escalates_to_sigkill_after_grace() {
        let (child, _dir, pid_path) =
            spawn_group("trap '' TERM; sleep 30 & echo $! > \"$1\"; wait");
        let guard = ProcessGuard::new(child, Duration::from_millis(150));
        let pgid = guard.control.inner.pgid;
        let helper = read_pid(&pid_path);
        let started = Instant::now();
        assert!(guard.terminate());
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(!group_exists(pgid));
        assert!(!pid_alive(helper));
    }

    #[test]
    fn concurrent_termination_is_idempotent() {
        let (child, _dir, _pid_path) = spawn_group("sleep 30");
        let guard = ProcessGuard::new(child, Duration::from_millis(200));
        let pgid = guard.control.inner.pgid;
        let control = guard.control();
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let control = control.clone();
                thread::spawn(move || control.terminate())
            })
            .collect();
        for handle in threads {
            assert!(handle.join().unwrap());
        }
        assert!(!group_exists(pgid));
        assert!(guard.terminate());
    }

    #[test]
    fn terminate_is_safe_after_natural_exit() {
        let (child, _dir, _pid_path) = spawn_group("exit 0");
        let guard = Arc::new(ProcessGuard::new(child, Duration::from_millis(200)));
        let deadline = Instant::now() + Duration::from_secs(2);
        while !guard.child_exited().unwrap() {
            assert!(Instant::now() < deadline, "child did not exit");
            thread::sleep(Duration::from_millis(10));
        }
        let pgid = guard.control.inner.pgid;
        assert!(guard.terminate());
        assert!(!group_exists(pgid));
        assert!(guard.terminate());
    }
}
