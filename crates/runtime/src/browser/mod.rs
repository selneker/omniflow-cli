pub(crate) mod proxy;

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use headless_chrome::protocol::cdp::{Network, Page};
use headless_chrome::{Browser, Tab};
use prsocial_contracts::{
    ArtifactKind, ArtifactRef, BrowserNavigateRequest, BrowserNavigation, ExecContext,
    MAX_ARTIFACT_BYTES, MAX_ARTIFACT_TOTAL_BYTES, MAX_ARTIFACTS_PER_EXECUTION, NetworkPolicy,
    RuntimeError, SessionSnapshot, is_safe_artifact_file_name,
};
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use tempfile::TempDir;

use self::proxy::PolicyProxy;

/// Security gate: remains false until the browser traffic-class enforcement
/// tests (redirect, subresource, WebSocket, service worker) pass.
pub(crate) const NETWORK_POLICY_ENFORCEMENT_VERIFIED: bool = true;

const LAUNCH_TIMEOUT: Duration = Duration::from_secs(20);
const BROWSER_ACTION_TIMEOUT: Duration = Duration::from_secs(30);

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
    ) -> Result<Self, RuntimeError> {
        ctx.check()?;
        ctx.network.validate()?;
        if !NETWORK_POLICY_ENFORCEMENT_VERIFIED {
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
        let pgid = child.id() as i32;
        let mut process = ProcessGuard {
            child,
            pgid,
            grace: ctx.limits.shutdown_grace,
            terminated: false,
        };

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

        let browser = Browser::connect_with_timeout(ws_url, BROWSER_ACTION_TIMEOUT)
            .map_err(|_| RuntimeError::protocol("browser", "could not connect to browser"))?;
        let tab = browser
            .new_tab()
            .map_err(|_| RuntimeError::protocol("browser", "could not create browser tab"))?;
        let mut handle = Self {
            _browser: browser,
            tab,
            _proxy: proxy,
            process,
            _profile: profile,
            policy: ctx.network.clone(),
        };
        if let Some(snapshot) = snapshot {
            handle.import_cookies(snapshot)?;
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
        let timeout = BROWSER_ACTION_TIMEOUT.min(ctx.remaining());
        if timeout.is_zero() {
            return Err(RuntimeError::DeadlineExceeded);
        }
        self.tab.set_default_timeout(timeout);
        let pgid = self.process.pgid;
        let result = with_watchdog(pgid, ctx, || {
            let _ = self
                .tab
                .navigate_to(target.url.as_str())
                .map_err(|_| RuntimeError::transport("browser-navigate", "navigation failed"))?;
            self.tab
                .wait_until_navigated()
                .map_err(|_| RuntimeError::transport("browser-navigate", "navigation timed out"))?;
            Ok(())
        });
        match result {
            Ok(()) => {}
            Err(error) => {
                ctx.check()?;
                return Err(error);
            }
        }
        ctx.check()?;
        let final_url = self.tab.get_url();
        let title = self.tab.get_title().ok();
        Ok(BrowserNavigation {
            final_url,
            status: None,
            title,
        })
    }

    pub(crate) fn screenshot(&mut self, ctx: &ExecContext) -> Result<ArtifactRef, RuntimeError> {
        ctx.check()?;
        self.ensure_policy(ctx)?;
        let bytes = self
            .tab
            .capture_screenshot(Page::CaptureScreenshotFormatOption::Png, None, None, true)
            .map_err(|_| RuntimeError::protocol("browser-screenshot", "screenshot failed"))?;
        let file_name = write_artifact(ctx, &bytes, "png")?;
        Ok(ArtifactRef {
            kind: ArtifactKind::Screenshot,
            file_name,
            bytes: bytes.len() as u64,
        })
    }

    pub(crate) fn snapshot(&mut self, ctx: &ExecContext) -> Result<SessionSnapshot, RuntimeError> {
        ctx.check()?;
        let cookies = self
            .tab
            .get_cookies()
            .map_err(|_| RuntimeError::protocol("browser-session", "cookie snapshot failed"))?;
        let bytes = serde_json::to_vec(&cookies)
            .map_err(|_| RuntimeError::internal("browser-session", "cookie serialization failed"))?;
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

struct ProcessGuard {
    child: Child,
    pgid: i32,
    grace: Duration,
    terminated: bool,
}

impl ProcessGuard {
    fn child_exited(&mut self) -> std::io::Result<bool> {
        Ok(self.child.try_wait()?.is_some())
    }

    fn terminate(&mut self) {
        if self.terminated {
            return;
        }
        self.terminated = true;
        let status = self.child.try_wait();
        if matches!(status, Ok(Some(_))) {
            return;
        }
        signal_group(self.pgid, Signal::SIGTERM);
        let deadline = Instant::now() + self.grace;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
        signal_group(self.pgid, Signal::SIGKILL);
        let _ = self.child.wait();
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn signal_group(pgid: i32, signal: Signal) {
    // pgid is the process group created by CommandExt::process_group(0) for the
    // child this Runtime spawned; only that owned group is signalled.
    let _ = killpg(Pid::from_raw(pgid), signal);
}

fn with_watchdog<F, T>(pgid: i32, ctx: &ExecContext, action: F) -> Result<T, RuntimeError>
where
    F: FnOnce() -> Result<T, RuntimeError>,
{
    let done = Arc::new(AtomicBool::new(false));
    let thread_done = Arc::clone(&done);
    let deadline = ctx.deadline;
    thread::scope(|scope| {
        let handle = scope.spawn(move || {
            while !thread_done.load(Ordering::Acquire) {
                if Instant::now() >= deadline || ctx.is_cancelled() {
                    signal_group(pgid, Signal::SIGTERM);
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

fn write_artifact(ctx: &ExecContext, bytes: &[u8], extension: &str) -> Result<String, RuntimeError> {
    let policy = &ctx.artifacts;
    let max_file = policy
        .max_file_bytes
        .min(MAX_ARTIFACT_BYTES);
    let max_total = policy
        .max_total_bytes
        .min(MAX_ARTIFACT_TOTAL_BYTES);
    let max_files = policy
        .max_files
        .min(MAX_ARTIFACTS_PER_EXECUTION);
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
                    return Err(RuntimeError::internal("artifact", "could not write artifact"));
                }
                return Ok(file_name);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                return Err(RuntimeError::internal("artifact", "could not create artifact"));
            }
        }
    }
    Err(RuntimeError::TooLarge)
}
