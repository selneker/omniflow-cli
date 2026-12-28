//! Local-first PR.SOCIAL runtime implementation.
//!
//! This crate implements the frozen `prsocial_contracts::Runtime` interface.
//! It contains no workflow engine, no SQLite access and no second execution trait.

#[cfg(all(feature = "browser-test-enforcement", not(prsocial_test_enforcement)))]
compile_error!(
    "feature `browser-test-enforcement` requires `--cfg prsocial_test_enforcement`; \
     it is only for the dedicated debug browser test configuration"
);
#[cfg(all(not(feature = "browser-test-enforcement"), prsocial_test_enforcement))]
compile_error!(
    "`--cfg prsocial_test_enforcement` requires feature `browser-test-enforcement`; \
     it is only for the dedicated debug browser test configuration"
);
#[cfg(all(
    feature = "browser-test-enforcement",
    prsocial_test_enforcement,
    not(debug_assertions)
))]
compile_error!("test browser enforcement is only available in debug builds");

mod browser;
mod config;
mod html;
mod http;
mod limits;
mod platform;
mod policy;
mod resolver;
mod resources;
mod session;
#[cfg(all(
    feature = "browser-test-enforcement",
    prsocial_test_enforcement,
    debug_assertions
))]
#[doc(hidden)]
pub mod test_support;

pub use config::RuntimeConfig;

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use prsocial_contracts::{
    ArtifactRef, BrowserCapabilities, BrowserClickRequest, BrowserExtractMode,
    BrowserExtractRequest, BrowserExtractResponse, BrowserFillRequest, BrowserHttpsEnforcement,
    BrowserNavigateRequest, BrowserNavigation, BrowserNetworkEnforcement, BrowserOperation,
    BrowserPressRequest, BrowserSchemeEnforcement, BrowserSession, BrowserWaitRequest,
    BrowserWaitResult, ExecContext, ExtractRequest, ExtractResponse, HttpRequest, HttpResponse,
    Runtime as RuntimeApi, RuntimeError, SessionSnapshot,
};

use crate::browser::BrowserHandle;
use crate::http::HttpClient;
use crate::limits::WORKER_SHUTDOWN_GRACE;
use crate::platform::{BROWSER_PROBE_TIMEOUT, BrowserProbe, Platform};
use crate::resources::{RuntimeResources, SessionPermit};

pub struct RuntimeHost {
    platform: Platform,
    http: HttpClient,
    browser_probe: Option<BrowserProbe>,
    browser_allow_no_sandbox: bool,
    browser_enforcement_verified: bool,
    sessions: Mutex<HashMap<String, Arc<Mutex<BrowserHandle>>>>,
    next_token: AtomicU64,
    resources: Arc<RuntimeResources>,
}

impl RuntimeHost {
    pub fn new(config: RuntimeConfig) -> Result<Self, RuntimeError> {
        Self::new_inner(config, false)
    }

    #[doc(hidden)]
    #[cfg(all(
        feature = "browser-test-enforcement",
        prsocial_test_enforcement,
        debug_assertions
    ))]
    pub fn new_with_test_enforcement(config: RuntimeConfig) -> Result<Self, RuntimeError> {
        Self::new_inner(config, true)
    }

    fn new_inner(
        config: RuntimeConfig,
        browser_enforcement_verified: bool,
    ) -> Result<Self, RuntimeError> {
        if config.browser_allow_no_sandbox {
            eprintln!(
                "warning: browser sandbox disabled by trusted startup configuration; \
                 only use this on a device you control"
            );
        }
        let platform = Platform::detect()?;
        let resources = RuntimeResources::new();
        let http =
            HttpClient::with_resources(config.extra_ca_bundle.as_deref(), Arc::clone(&resources))?;
        let browser_probe = platform::discover_browser(config.browser_path.as_deref())
            .and_then(|path| platform::probe_browser(&path, BROWSER_PROBE_TIMEOUT));
        Ok(Self {
            platform,
            http,
            browser_probe,
            browser_allow_no_sandbox: config.browser_allow_no_sandbox,
            browser_enforcement_verified,
            sessions: Mutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
            resources,
        })
    }

    pub fn platform(&self) -> &Platform {
        &self.platform
    }

    fn with_session<T>(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        action: impl FnOnce(&mut BrowserHandle) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let handle = {
            let sessions = lock_with_context(&self.sessions, ctx)?;
            sessions.get(session.token()).cloned().ok_or_else(|| {
                RuntimeError::invalid("browser-session", "unknown browser session")
            })?
        };
        let mut handle = lock_with_context(&handle, ctx)?;
        action(&mut handle)
    }
}

impl RuntimeApi for RuntimeHost {
    fn http(&self, ctx: &ExecContext, request: HttpRequest) -> Result<HttpResponse, RuntimeError> {
        self.http.send(ctx, request)
    }

    fn extract(
        &self,
        ctx: &ExecContext,
        request: ExtractRequest,
    ) -> Result<ExtractResponse, RuntimeError> {
        html::extract(ctx, request)
    }

    fn browser_capabilities(&self) -> BrowserCapabilities {
        if self.browser_probe.is_none() || !self.browser_enforcement_verified {
            return BrowserCapabilities::default();
        }
        // Test-only enforcement proves destination checks for HTTP/WS and CONNECT
        // tunnel authority. It does not prove decoded response-size limits,
        // HTTPS origin authorization, or complete redirect-chain limits.
        let enforcement = BrowserNetworkEnforcement {
            http: BrowserSchemeEnforcement {
                destination: true,
                response_size: false,
                redirect_limit: false,
            },
            https: BrowserHttpsEnforcement {
                connect_authority: true,
                origin_destination: false,
                response_size: false,
                redirect_limit: false,
            },
        };
        BrowserCapabilities::try_new(
            true,
            enforcement,
            BTreeSet::from([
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
            ]),
            BTreeSet::from([
                BrowserExtractMode::Text,
                BrowserExtractMode::Html,
                BrowserExtractMode::Value,
                BrowserExtractMode::Attribute,
            ]),
        )
        .unwrap_or_default()
    }

    fn browser_open(
        &self,
        ctx: &ExecContext,
        snapshot: Option<SessionSnapshot>,
    ) -> Result<BrowserSession, RuntimeError> {
        ctx.check()?;
        let Some(probe) = self.browser_probe.as_ref() else {
            return Err(RuntimeError::Unsupported);
        };
        let permit = SessionPermit::acquire(&self.resources)?;
        let handle = BrowserHandle::open(
            &probe.path,
            ctx,
            snapshot.as_ref(),
            self.browser_allow_no_sandbox,
            self.browser_enforcement_verified,
            permit,
        )?;
        let token = format!(
            "{}-{}",
            std::process::id(),
            self.next_token.fetch_add(1, Ordering::Relaxed)
        );
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| RuntimeError::internal("browser-session", "session lock poisoned"))?;
        sessions.insert(token.clone(), Arc::new(Mutex::new(handle)));
        Ok(BrowserSession::from_runtime_token(token))
    }

    fn browser_navigate(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserNavigateRequest,
    ) -> Result<BrowserNavigation, RuntimeError> {
        self.with_session(ctx, session, |handle| handle.navigate(ctx, request))
    }

    fn browser_click(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserClickRequest,
    ) -> Result<(), RuntimeError> {
        self.with_session(ctx, session, |handle| handle.click(ctx, request))
    }

    fn browser_fill(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserFillRequest,
    ) -> Result<(), RuntimeError> {
        self.with_session(ctx, session, |handle| handle.fill(ctx, request))
    }

    fn browser_press(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserPressRequest,
    ) -> Result<(), RuntimeError> {
        self.with_session(ctx, session, |handle| handle.press(ctx, request))
    }

    fn browser_wait_for(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserWaitRequest,
    ) -> Result<BrowserWaitResult, RuntimeError> {
        self.with_session(ctx, session, |handle| handle.wait_for(ctx, request))
    }

    fn browser_extract(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserExtractRequest,
    ) -> Result<BrowserExtractResponse, RuntimeError> {
        self.with_session(ctx, session, |handle| handle.extract(ctx, request))
    }

    fn browser_screenshot(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
    ) -> Result<ArtifactRef, RuntimeError> {
        self.with_session(ctx, session, |handle| handle.screenshot(ctx))
    }

    fn browser_snapshot(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
    ) -> Result<SessionSnapshot, RuntimeError> {
        self.with_session(ctx, session, |handle| handle.snapshot(ctx))
    }

    fn browser_close(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
    ) -> Result<(), RuntimeError> {
        let cleanup_budget = ctx.limits.shutdown_grace.max(WORKER_SHUTDOWN_GRACE);
        let handle = {
            let mut sessions = lock_for_cleanup(&self.sessions, cleanup_budget)?;
            sessions.remove(session.token()).ok_or_else(|| {
                RuntimeError::invalid("browser-session", "unknown browser session")
            })?
        };
        match Arc::try_unwrap(handle) {
            Ok(handle) => {
                let mut handle = handle
                    .into_inner()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                handle.close(ctx)
            }
            Err(handle) => match lock_for_cleanup(&handle, cleanup_budget) {
                Ok(mut handle) => handle.close(ctx),
                Err(error) => Err(error),
            },
        }
    }
}

impl Drop for RuntimeHost {
    fn drop(&mut self) {
        let deadline = Instant::now() + WORKER_SHUTDOWN_GRACE;
        self.resources.close_admission();
        self.resources.cancel_host_workers();
        let sessions = match self.sessions.get_mut() {
            Ok(sessions) => std::mem::take(sessions),
            Err(poisoned) => std::mem::take(poisoned.into_inner()),
        };
        for (_, handle) in sessions {
            match Arc::try_unwrap(handle) {
                Ok(handle) => {
                    let mut handle = handle
                        .into_inner()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    handle.shutdown_until(deadline);
                }
                Err(handle) => {
                    if let Ok(mut handle) = handle.try_lock() {
                        handle.shutdown_until(deadline);
                    }
                }
            }
        }
        self.resources.cancel_host_workers();
        let _ = self.resources.join_host_workers_until(deadline);
    }
}

fn lock_with_context<'a, T>(
    mutex: &'a Mutex<T>,
    ctx: &ExecContext,
) -> Result<MutexGuard<'a, T>, RuntimeError> {
    loop {
        ctx.check()?;
        match mutex.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(_)) => {
                return Err(RuntimeError::internal(
                    "browser-session",
                    "session lock poisoned",
                ));
            }
            Err(TryLockError::WouldBlock) => {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn lock_for_cleanup<'a, T>(
    mutex: &'a Mutex<T>,
    timeout: Duration,
) -> Result<MutexGuard<'a, T>, RuntimeError> {
    let deadline = Instant::now() + timeout;
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return Err(RuntimeError::internal(
                        "browser-session",
                        "session lock busy during cleanup",
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::{JoinStatus, WorkerCategory};
    use std::path::PathBuf;
    use std::sync::mpsc;

    #[test]
    fn runtime_host_drop_is_bounded_and_leaves_unfinished_workers_owned() {
        let host = RuntimeHost::new(RuntimeConfig {
            browser_path: Some(PathBuf::from("/nonexistent-prsocial-browser")),
            ..RuntimeConfig::default()
        })
        .unwrap();
        let resources = Arc::clone(&host.resources);
        let governor = Arc::clone(resources.governor());
        let host_id = resources.host_id();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let worker = resources
            .spawn_worker(WorkerCategory::Other, None, None, move |_| {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
            })
            .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let started = Instant::now();
        drop(host);
        assert!(started.elapsed() < WORKER_SHUTDOWN_GRACE + Duration::from_secs(2));
        assert!(resources.is_closed());
        assert!(worker.token().is_cancelled());
        assert_eq!(governor.host_workers(host_id), 1);
        assert_eq!(governor.live_workers(), 1);
        assert_eq!(governor.live_admissions(), 1);
        assert_eq!(governor.retained_handle_count(), 1);
        assert!(worker.is_registered());
        let _ = release_tx.send(());
        assert_eq!(
            worker.join_until(Instant::now() + Duration::from_secs(2)),
            JoinStatus::Joined
        );
        assert!(governor.all_workers_joined());
    }
}
