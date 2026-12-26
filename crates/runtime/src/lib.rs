//! Local-first PR.SOCIAL runtime implementation.
//!
//! This crate implements the frozen `prsocial_contracts::Runtime` interface.
//! It contains no workflow engine, no SQLite access and no second execution trait.

mod browser;
mod config;
mod html;
mod http;
mod platform;
mod policy;
mod resolver;
mod session;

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
use crate::platform::{BROWSER_PROBE_TIMEOUT, BrowserProbe, Platform};

pub struct RuntimeHost {
    platform: Platform,
    http: HttpClient,
    browser_probe: Option<BrowserProbe>,
    browser_allow_no_sandbox: bool,
    browser_enforcement_verified: bool,
    sessions: Mutex<HashMap<String, Arc<Mutex<BrowserHandle>>>>,
    next_token: AtomicU64,
}

impl RuntimeHost {
    pub fn new(config: RuntimeConfig) -> Result<Self, RuntimeError> {
        Self::new_inner(config, false)
    }

    #[doc(hidden)]
    #[cfg(debug_assertions)]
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
        let http = HttpClient::new(config.extra_ca_bundle.as_deref())?;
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
        let handle = BrowserHandle::open(
            &probe.path,
            ctx,
            snapshot.as_ref(),
            self.browser_allow_no_sandbox,
            self.browser_enforcement_verified,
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
        let cleanup_budget = ctx.limits.shutdown_grace.max(Duration::from_secs(5));
        let handle = {
            let mut sessions = lock_for_cleanup(&self.sessions, cleanup_budget)?;
            sessions.remove(session.token()).ok_or_else(|| {
                RuntimeError::invalid("browser-session", "unknown browser session")
            })?
        };
        let lock_target = Arc::clone(&handle);
        let result = match lock_for_cleanup(&lock_target, cleanup_budget) {
            Ok(mut handle) => handle.close(ctx),
            Err(error) => Err(error),
        };
        drop(lock_target);
        drop(handle);
        result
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
