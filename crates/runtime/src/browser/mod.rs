#[cfg(all(
    test,
    feature = "browser-test-enforcement",
    prsocial_test_enforcement,
    debug_assertions
))]
mod enforcement_tests;
mod navigation;
pub(crate) mod proxy;

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use headless_chrome::browser::tab::{ModifierKey, NoElementFound};
use headless_chrome::protocol::cdp::{Network, Page};
use headless_chrome::types::RemoteError;
use headless_chrome::{Browser, Element, Tab};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use prsocial_contracts::{
    ArtifactKind, ArtifactRef, BrowserClickRequest, BrowserExtractMode, BrowserExtractRequest,
    BrowserExtractResponse, BrowserFillRequest, BrowserKeyModifier, BrowserNavigateRequest,
    BrowserNavigation, BrowserPressRequest, BrowserWaitCondition, BrowserWaitRequest,
    BrowserWaitResult, BrowserWaitTarget, ExecContext, MAX_ARTIFACT_BYTES,
    MAX_ARTIFACT_TOTAL_BYTES, MAX_ARTIFACTS_PER_EXECUTION, MAX_SESSION_SNAPSHOT_BYTES,
    NetworkPolicy, RuntimeError, SessionSnapshot, is_safe_artifact_file_name,
};
use serde_json::Value as JsonValue;
use tempfile::TempDir;

use self::navigation::NavigationTracker;
use self::proxy::{PolicyProxy, ProxyObserver};
use crate::limits::WORKER_SHUTDOWN_GRACE;
use crate::resources::{
    JoinStatus, RuntimeResources, SessionGeneration, SessionPermit, WorkerCategory, WorkerLease,
};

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
    browser: Option<Browser>,
    tab: Arc<Tab>,
    proxy: PolicyProxy,
    process: ProcessGuard,
    _profile: TempDir,
    policy: NetworkPolicy,
    navigation: Arc<NavigationTracker>,
    terminal: bool,
    resources: Arc<RuntimeResources>,
    session: SessionGeneration,
}

impl BrowserHandle {
    pub(crate) fn open(
        binary: &Path,
        ctx: &ExecContext,
        snapshot: Option<&SessionSnapshot>,
        allow_no_sandbox: bool,
        enforcement_verified: bool,
        permit: SessionPermit,
    ) -> Result<Self, RuntimeError> {
        Self::open_inner(
            binary,
            ctx,
            snapshot,
            allow_no_sandbox,
            enforcement_verified,
            None,
            permit,
        )
    }

    #[cfg(all(
        test,
        feature = "browser-test-enforcement",
        prsocial_test_enforcement,
        debug_assertions
    ))]
    pub(crate) fn open_with_observer(
        binary: &Path,
        ctx: &ExecContext,
        snapshot: Option<&SessionSnapshot>,
        allow_no_sandbox: bool,
        enforcement_verified: bool,
        observer: Arc<ProxyObserver>,
    ) -> Result<Self, RuntimeError> {
        let resources = RuntimeResources::isolated();
        let permit = SessionPermit::acquire(&resources)?;
        Self::open_inner(
            binary,
            ctx,
            snapshot,
            allow_no_sandbox,
            enforcement_verified,
            Some(observer),
            permit,
        )
    }

    fn open_inner(
        binary: &Path,
        ctx: &ExecContext,
        snapshot: Option<&SessionSnapshot>,
        allow_no_sandbox: bool,
        enforcement_verified: bool,
        observer: Option<Arc<ProxyObserver>>,
        permit: SessionPermit,
    ) -> Result<Self, RuntimeError> {
        ctx.check()?;
        ctx.network.validate()?;
        if !enforcement_verified {
            return Err(RuntimeError::policy(
                "browser-policy",
                "browser network-policy enforcement is not verified; launch refused",
            ));
        }
        if !crate::platform::is_executable_file(binary) {
            return Err(RuntimeError::Unsupported);
        }

        let mut proxy = PolicyProxy::start_inner(
            ctx.network.clone(),
            crate::browser::proxy::ProxyLimits::default(),
            observer,
            permit,
        )?;
        let resources = Arc::clone(proxy.resources());
        let session = proxy.session();
        let browser_lease = proxy.take_browser_lease().ok_or_else(|| {
            RuntimeError::internal("browser", "browser worker reservation is missing")
        })?;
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
        let (browser, tab, navigation) = match run_bounded(
            &resources,
            session,
            Some(browser_lease),
            &process_control,
            ctx,
            move || {
                let browser =
                    Browser::connect_with_timeout(ws_url, BROWSER_IDLE_TIMEOUT).map_err(|_| {
                        RuntimeError::protocol("browser", "could not connect to browser")
                    })?;
                let tab = browser.new_tab().map_err(|_| {
                    RuntimeError::protocol("browser", "could not create browser tab")
                })?;
                let navigation = NavigationTracker::attach(&tab)?;
                Ok((browser, tab, navigation))
            },
        ) {
            BoundedOutcome::Finished(result) => finish_guarded(ctx, result)?,
            BoundedOutcome::Aborted(error) => return Err(error),
        };
        let mut handle = Self {
            browser: Some(browser),
            tab,
            proxy,
            process,
            _profile: profile,
            policy: ctx.network.clone(),
            navigation,
            terminal: false,
            resources,
            session,
        };
        if let Some(snapshot) = snapshot {
            let snapshot = snapshot.clone();
            let tab = Arc::clone(&handle.tab);
            handle.run_cdp(ctx, move || import_cookies_to_tab(&tab, &snapshot))?;
        }
        Ok(handle)
    }

    fn run_cdp<T, F>(&mut self, ctx: &ExecContext, action: F) -> Result<T, RuntimeError>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, RuntimeError> + Send + 'static,
    {
        ctx.check()?;
        if self.terminal {
            return Err(RuntimeError::internal(
                "browser-session",
                "browser session is closed",
            ));
        }
        let process = self.process.control();
        match run_bounded(&self.resources, self.session, None, &process, ctx, action) {
            BoundedOutcome::Finished(result) => finish_guarded(ctx, result),
            BoundedOutcome::Aborted(error) => {
                self.terminal = true;
                let _ = self.process.terminate();
                drop(self.browser.take());
                Err(error)
            }
        }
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
        let navigation = Arc::clone(&self.navigation);
        let action_ctx = ctx.clone();
        let url = target.url.to_string();
        self.run_cdp(ctx, move || {
            let before = navigation.sequence();
            tab.navigate_to(&url)
                .map_err(|_| RuntimeError::transport("browser-navigate", "navigation failed"))?;
            navigation.wait_for_new_navigation(
                before,
                &action_ctx,
                timeout,
                action_ctx.network.max_redirects,
            )?;
            Ok(BrowserNavigation {
                final_url: tab.get_url(),
                status: None,
                title: tab.get_title().ok(),
            })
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
        let selector = request.selector;
        let action_ctx = ctx.clone();
        self.navigation.mark_interaction();
        self.run_cdp(ctx, move || {
            let element = find_exact(&tab, &selector, &action_ctx)?;
            element
                .click()
                .map_err(|_| map_action_error(&action_ctx, "browser-click"))?;
            Ok(())
        })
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
        let selector = request.selector;
        let value = request.value.expose_secret().to_owned();
        let action_ctx = ctx.clone();
        self.run_cdp(ctx, move || {
            let element = find_exact(&tab, &selector, &action_ctx)?;
            let object = element
                .call_js_fn(FILL_JS, vec![JsonValue::String(value)], false)
                .map_err(|_| map_action_error(&action_ctx, "browser-fill"))?;
            if object.value.and_then(|value| value.as_bool()) != Some(true) {
                return Err(RuntimeError::invalid(
                    "fill-target",
                    "element cannot be filled",
                ));
            }
            Ok(())
        })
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
        let action_ctx = ctx.clone();
        self.navigation.mark_interaction();
        self.run_cdp(ctx, move || {
            if let Some(selector) = selector.as_deref() {
                let element = find_exact(&tab, selector, &action_ctx)?;
                element
                    .focus()
                    .map_err(|_| map_action_error(&action_ctx, "browser-press"))?;
            }
            let modifiers = if modifiers.is_empty() {
                None
            } else {
                Some(modifiers.as_slice())
            };
            tab.press_key_with_modifiers(&key, modifiers)
                .map_err(|_| map_action_error(&action_ctx, "browser-press"))?;
            Ok(())
        })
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
        let navigation = Arc::clone(&self.navigation);
        let target = request.target.clone();
        let condition = request.condition;
        let action_ctx = ctx.clone();
        self.run_cdp(ctx, move || match target {
            BrowserWaitTarget::Navigation => navigation.wait_complete(&action_ctx, budget),
            BrowserWaitTarget::Selector(selector) => {
                wait_selector(&tab, &selector, condition, &action_ctx, budget)
            }
        })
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
        let action_ctx = ctx.clone();
        self.run_cdp(ctx, move || extract_from_tab(&tab, &action_ctx, &request))
    }

    pub(crate) fn screenshot(&mut self, ctx: &ExecContext) -> Result<ArtifactRef, RuntimeError> {
        ctx.check()?;
        self.ensure_policy(ctx)?;
        let timeout = action_timeout(ctx)?;
        self.tab.set_default_timeout(timeout);
        let tab = Arc::clone(&self.tab);
        let bytes = self.run_cdp(ctx, move || {
            tab.capture_screenshot(Page::CaptureScreenshotFormatOption::Png, None, None, true)
                .map_err(|_| RuntimeError::protocol("browser-screenshot", "screenshot failed"))
        })?;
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
        let mut cookies = self.run_cdp(ctx, move || {
            tab.get_cookies()
                .map_err(|_| RuntimeError::protocol("browser-session", "cookie snapshot failed"))
        })?;
        retain_live_cookies(&mut cookies);
        snapshot_from_cookies(&cookies, ctx)
    }

    pub(crate) fn close(&mut self, ctx: &ExecContext) -> Result<(), RuntimeError> {
        let check = ctx.check();
        let deadline = Instant::now() + ctx.limits.shutdown_grace.max(WORKER_SHUTDOWN_GRACE);
        self.shutdown_until(deadline);
        check
    }

    pub(crate) fn shutdown_until(&mut self, deadline: Instant) {
        self.terminal = true;
        let _ = self.process.terminate();
        drop(self.browser.take());
        self.proxy.shutdown_until(deadline);
        self.resources.cancel_session_workers(Some(self.session));
        let _ = self
            .resources
            .join_session_until(Some(self.session), deadline);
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
}

fn import_cookies_to_tab(tab: &Tab, snapshot: &SessionSnapshot) -> Result<(), RuntimeError> {
    if snapshot.as_bytes().is_empty() {
        return Ok(());
    }
    let mut cookies: Vec<Network::Cookie> = serde_json::from_slice(snapshot.as_bytes())
        .map_err(|_| RuntimeError::protocol("browser-session", "invalid browser snapshot"))?;
    retain_live_cookies(&mut cookies);
    let mut params = Vec::with_capacity(cookies.len());
    for cookie in cookies {
        let url = cookie_url(&cookie).ok_or_else(|| {
            RuntimeError::protocol("browser-session", "invalid cookie domain in snapshot")
        })?;
        params.push(Network::CookieParam {
            name: cookie.name,
            value: cookie.value,
            url: Some(url),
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
        });
    }
    if !params.is_empty() {
        tab.call_method(Network::SetCookies { cookies: params })
            .map_err(|_| RuntimeError::protocol("browser-session", "could not import cookies"))?;
    }
    Ok(())
}

fn cookie_url(cookie: &Network::Cookie) -> Option<String> {
    let host = cookie.domain.trim_start_matches('.').trim_end_matches('.');
    if host.is_empty()
        || host.contains('/')
        || host.contains('\0')
        || host.chars().any(char::is_whitespace)
    {
        return None;
    }
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let scheme = if cookie.secure { "https" } else { "http" };
    let path = if cookie.path.starts_with('/') {
        cookie.path.as_str()
    } else {
        "/"
    };
    Some(format!("{scheme}://{host}{path}"))
}

fn retain_live_cookies(cookies: &mut Vec<Network::Cookie>) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0);
    cookies.retain(|cookie| cookie.session || cookie.expires <= 0.0 || cookie.expires > now);
}

fn snapshot_from_cookies(
    cookies: &[Network::Cookie],
    ctx: &ExecContext,
) -> Result<SessionSnapshot, RuntimeError> {
    ctx.check()?;
    let mut writer = LimitedWriter {
        bytes: Vec::new(),
        limit: MAX_SESSION_SNAPSHOT_BYTES,
        exceeded: false,
        ctx: ctx.clone(),
        stop: None,
    };
    if serde_json::to_writer(&mut writer, cookies).is_err() {
        if let Some(stop) = writer.stop {
            return Err(stop);
        }
        if writer.exceeded {
            return Err(RuntimeError::TooLarge);
        }
        return Err(RuntimeError::internal(
            "browser-session",
            "cookie serialization failed",
        ));
    }
    ctx.check()?;
    SessionSnapshot::from_bytes(writer.bytes)
}

struct LimitedWriter {
    bytes: Vec<u8>,
    limit: usize,
    exceeded: bool,
    ctx: ExecContext,
    stop: Option<RuntimeError>,
}

impl Write for LimitedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Err(stop) = self.ctx.check() {
            self.stop = Some(stop);
            return Err(std::io::Error::other("browser operation stopped"));
        }
        if self.bytes.len().saturating_add(buf.len()) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other("session snapshot limit exceeded"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for BrowserHandle {
    fn drop(&mut self) {
        self.shutdown_until(Instant::now() + WORKER_SHUTDOWN_GRACE);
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

enum BoundedOutcome<T> {
    Finished(Result<T, RuntimeError>),
    Aborted(RuntimeError),
}

fn run_bounded<T, F>(
    resources: &Arc<RuntimeResources>,
    session: SessionGeneration,
    lease: Option<WorkerLease>,
    process: &ProcessControl,
    ctx: &ExecContext,
    action: F,
) -> BoundedOutcome<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, RuntimeError> + Send + 'static,
{
    let (tx, rx) = mpsc::sync_channel(1);
    let deadline = ctx.deadline;
    let spawned = match lease {
        Some(lease) => resources.spawn_worker_with_lease(lease, move |_token| {
            let result = action();
            let _ = tx.send(result);
        }),
        None => resources.spawn_worker(
            WorkerCategory::Browser,
            Some(session),
            Some(deadline),
            move |_token| {
                let result = action();
                let _ = tx.send(result);
            },
        ),
    };
    let worker = match spawned {
        Ok(worker) => worker,
        Err(error) => return BoundedOutcome::Aborted(error),
    };
    loop {
        match rx.try_recv() {
            Ok(result) => {
                finish_worker(&worker);
                return BoundedOutcome::Finished(result);
            }
            Err(TryRecvError::Disconnected) => {
                finish_worker(&worker);
                return BoundedOutcome::Finished(Err(RuntimeError::protocol(
                    "browser",
                    "browser operation worker stopped",
                )));
            }
            Err(TryRecvError::Empty) => {}
        }
        if Instant::now() >= ctx.deadline || ctx.is_cancelled() {
            let _ = process.terminate();
            let error = match ctx.check() {
                Err(stop) => stop,
                Ok(()) => RuntimeError::DeadlineExceeded,
            };
            worker.cancel();
            if worker.try_join() == JoinStatus::NotFinished {
                worker.mark_blocked();
            }
            return BoundedOutcome::Aborted(error);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn finish_worker(worker: &crate::resources::WorkerHandle) {
    if worker.join_until(Instant::now() + WORKER_SHUTDOWN_GRACE) != JoinStatus::Joined {
        worker.mark_blocked();
    }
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
    ctx.check()?;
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
        ctx.check()?;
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
        ctx.check()?;
        let file_name = format!("screenshot-{index}.{extension}");
        if !is_safe_artifact_file_name(&file_name) {
            return Err(RuntimeError::internal("artifact", "invalid artifact name"));
        }
        let path: PathBuf = root.join(&file_name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                let write_result = (|| -> Result<(), RuntimeError> {
                    for chunk in bytes.chunks(64 * 1024) {
                        ctx.check()?;
                        file.write_all(chunk).map_err(|_| {
                            RuntimeError::internal("artifact", "could not write artifact")
                        })?;
                    }
                    ctx.check()?;
                    Ok(())
                })();
                if let Err(error) = write_result {
                    drop(file);
                    let _ = std::fs::remove_file(&path);
                    return Err(error);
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
mod cancellation_unit_tests {
    use super::{LimitedWriter, write_artifact};
    use prsocial_contracts::{
        ArtifactPolicy, CancelSignal, ExecContext, NetworkPolicy, RuntimeError, RuntimeLimits,
    };
    use std::time::{Duration, Instant};

    fn context(
        dir: &std::path::Path,
        deadline: Instant,
        cancel: CancelSignal,
        limits: RuntimeLimits,
    ) -> ExecContext {
        ExecContext::new(
            deadline,
            NetworkPolicy::default(),
            ArtifactPolicy::new(dir).unwrap(),
            limits,
            cancel,
        )
    }

    #[test]
    fn artifact_write_honors_expiry_cancel_and_size_before_creating_file() {
        let dir = tempfile::tempdir().unwrap();
        let expired = context(
            dir.path(),
            Instant::now() - Duration::from_millis(1),
            CancelSignal::never(),
            RuntimeLimits::default(),
        );
        assert_eq!(
            write_artifact(&expired, b"abc", "png").unwrap_err(),
            RuntimeError::DeadlineExceeded
        );
        let cancelled = context(
            dir.path(),
            Instant::now() + Duration::from_secs(5),
            CancelSignal::new(|| true),
            RuntimeLimits::default(),
        );
        assert_eq!(
            write_artifact(&cancelled, b"abc", "png").unwrap_err(),
            RuntimeError::Cancelled
        );
        let limits = RuntimeLimits::default();
        let mut policy = ArtifactPolicy::new(dir.path()).unwrap();
        policy.max_file_bytes = 2;
        let mut ctx = context(
            dir.path(),
            Instant::now() + Duration::from_secs(5),
            CancelSignal::never(),
            limits,
        );
        ctx.artifacts = policy;
        assert_eq!(
            write_artifact(&ctx, b"abc", "png").unwrap_err(),
            RuntimeError::TooLarge
        );
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    #[test]
    fn limited_writer_enforces_limit_and_context() {
        let dir = tempfile::tempdir().unwrap();
        let live = context(
            dir.path(),
            Instant::now() + Duration::from_secs(5),
            CancelSignal::never(),
            RuntimeLimits::default(),
        );
        let mut writer = LimitedWriter {
            bytes: Vec::new(),
            limit: 3,
            exceeded: false,
            ctx: live,
            stop: None,
        };
        assert!(serde_json::to_writer(&mut writer, &"abcd").is_err());
        assert!(writer.exceeded);
        assert!(writer.bytes.len() <= 3);

        let expired = context(
            dir.path(),
            Instant::now() - Duration::from_millis(1),
            CancelSignal::never(),
            RuntimeLimits::default(),
        );
        let mut writer = LimitedWriter {
            bytes: Vec::new(),
            limit: 1024,
            exceeded: false,
            ctx: expired,
            stop: None,
        };
        assert!(serde_json::to_writer(&mut writer, &"ok").is_err());
        assert_eq!(writer.stop, Some(RuntimeError::DeadlineExceeded));
    }
    #[test]
    fn snapshot_from_cookies_enforces_size_limit() {
        use super::{retain_live_cookies, snapshot_from_cookies};
        use headless_chrome::protocol::cdp::Network;
        let dir = tempfile::tempdir().unwrap();
        let ctx = context(
            dir.path(),
            Instant::now() + Duration::from_secs(5),
            CancelSignal::never(),
            RuntimeLimits::default(),
        );
        let cookie = Network::Cookie {
            name: "big".to_owned(),
            value: "x".repeat(2 * 1024 * 1024),
            domain: "localhost".to_owned(),
            path: "/".to_owned(),
            expires: -1.0,
            size: 0,
            http_only: false,
            secure: false,
            session: true,
            same_site: None,
            priority: Network::CookiePriority::Medium,
            same_party: false,
            source_scheme: Network::CookieSourceScheme::NonSecure,
            source_port: 80,
            partition_key: None,
            partition_key_opaque: None,
        };
        let mut cookies = vec![cookie.clone(), cookie];
        retain_live_cookies(&mut cookies);
        assert_eq!(cookies.len(), 2);
        assert_eq!(
            snapshot_from_cookies(&cookies, &ctx).unwrap_err(),
            RuntimeError::TooLarge
        );
    }
    #[test]
    fn artifact_write_enforces_file_total_count_and_directory_confinement() {
        use super::write_artifact;
        let dir = tempfile::tempdir().unwrap();
        let base = context(
            dir.path(),
            Instant::now() + Duration::from_secs(5),
            CancelSignal::never(),
            RuntimeLimits::default(),
        );
        assert_eq!(
            write_artifact(&base, b"abc", "png").unwrap(),
            "screenshot-0.png"
        );
        assert_eq!(
            write_artifact(&base, b"def", "png").unwrap(),
            "screenshot-1.png"
        );

        let mut too_many = base.clone();
        too_many.artifacts.max_files = 1;
        assert_eq!(
            write_artifact(&too_many, b"ghi", "png").unwrap_err(),
            RuntimeError::TooLarge
        );
        assert!(!dir.path().join("screenshot-2.png").exists());

        let mut too_large = base.clone();
        too_large.artifacts.max_total_bytes = 7;
        assert_eq!(
            write_artifact(&too_large, b"abcd", "png").unwrap_err(),
            RuntimeError::TooLarge
        );
        assert!(!dir.path().join("screenshot-2.png").exists());

        let mut too_big_file = base.clone();
        too_big_file.artifacts.max_file_bytes = 2;
        assert_eq!(
            write_artifact(&too_big_file, b"abc", "png").unwrap_err(),
            RuntimeError::TooLarge
        );

        let mut missing_dir = base.clone();
        missing_dir.artifacts.execution_dir = dir.path().join("missing");
        assert!(matches!(
            write_artifact(&missing_dir, b"abc", "png").unwrap_err(),
            RuntimeError::InvalidInput { .. }
        ));
    }

    #[test]
    fn artifact_write_does_not_follow_existing_symlink_target() {
        use super::write_artifact;
        let dir = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();
        let outside = outside_dir.path().join("outside.txt");
        std::fs::write(&outside, b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, dir.path().join("screenshot-0.png")).unwrap();
        let ctx = context(
            dir.path(),
            Instant::now() + Duration::from_secs(5),
            CancelSignal::never(),
            RuntimeLimits::default(),
        );
        let name = write_artifact(&ctx, b"inside", "png").unwrap();
        assert_eq!(name, "screenshot-1.png");
        assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
        assert_eq!(std::fs::read(dir.path().join(&name)).unwrap(), b"inside");
    }
}
