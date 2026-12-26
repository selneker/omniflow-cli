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
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use prsocial_contracts::{
    ArtifactRef, BrowserCapabilities, BrowserClickRequest, BrowserExtractMode,
    BrowserExtractRequest, BrowserExtractResponse, BrowserFillRequest, BrowserNavigateRequest,
    BrowserNavigation, BrowserOperation, BrowserPressRequest, BrowserSession, BrowserWaitRequest,
    BrowserWaitResult, ExecContext, ExtractRequest, ExtractResponse, HttpRequest, HttpResponse,
    Runtime as RuntimeApi, RuntimeError, SessionSnapshot,
};

use crate::browser::BrowserHandle;
use crate::http::HttpClient;
use crate::platform::Platform;

pub struct RuntimeHost {
    platform: Platform,
    http: HttpClient,
    browser_binary: Option<PathBuf>,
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
        let browser_binary = platform::discover_browser(config.browser_path.as_deref());
        Ok(Self {
            platform,
            http,
            browser_binary,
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
        session: &BrowserSession,
        action: impl FnOnce(&mut BrowserHandle) -> Result<T, RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let handle = {
            let sessions = self
                .sessions
                .lock()
                .map_err(|_| RuntimeError::internal("browser-session", "session lock poisoned"))?;
            sessions.get(session.token()).cloned().ok_or_else(|| {
                RuntimeError::invalid("browser-session", "unknown browser session")
            })?
        };
        let mut handle = handle
            .lock()
            .map_err(|_| RuntimeError::internal("browser-session", "session lock poisoned"))?;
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
        if self.browser_binary.is_none() || !self.browser_enforcement_verified {
            return BrowserCapabilities::default();
        }
        BrowserCapabilities {
            available: true,
            network_policy_enforced: true,
            operations: BTreeSet::from([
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
            extract_modes: BTreeSet::from([
                BrowserExtractMode::Text,
                BrowserExtractMode::Html,
                BrowserExtractMode::Value,
                BrowserExtractMode::Attribute,
            ]),
        }
    }

    fn browser_open(
        &self,
        ctx: &ExecContext,
        snapshot: Option<SessionSnapshot>,
    ) -> Result<BrowserSession, RuntimeError> {
        ctx.check()?;
        let Some(binary) = self.browser_binary.as_deref() else {
            return Err(RuntimeError::Unsupported);
        };
        let handle = BrowserHandle::open(
            binary,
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
        self.with_session(session, |handle| handle.navigate(ctx, request))
    }

    fn browser_click(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserClickRequest,
    ) -> Result<(), RuntimeError> {
        self.with_session(session, |handle| handle.click(ctx, request))
    }

    fn browser_fill(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserFillRequest,
    ) -> Result<(), RuntimeError> {
        self.with_session(session, |handle| handle.fill(ctx, request))
    }

    fn browser_press(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserPressRequest,
    ) -> Result<(), RuntimeError> {
        self.with_session(session, |handle| handle.press(ctx, request))
    }

    fn browser_wait_for(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserWaitRequest,
    ) -> Result<BrowserWaitResult, RuntimeError> {
        self.with_session(session, |handle| handle.wait_for(ctx, request))
    }

    fn browser_extract(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserExtractRequest,
    ) -> Result<BrowserExtractResponse, RuntimeError> {
        self.with_session(session, |handle| handle.extract(ctx, request))
    }

    fn browser_screenshot(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
    ) -> Result<ArtifactRef, RuntimeError> {
        self.with_session(session, |handle| handle.screenshot(ctx))
    }

    fn browser_snapshot(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
    ) -> Result<SessionSnapshot, RuntimeError> {
        self.with_session(session, |handle| handle.snapshot(ctx))
    }

    fn browser_close(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
    ) -> Result<(), RuntimeError> {
        let handle = {
            let mut sessions = self
                .sessions
                .lock()
                .map_err(|_| RuntimeError::internal("browser-session", "session lock poisoned"))?;
            sessions.remove(session.token()).ok_or_else(|| {
                RuntimeError::invalid("browser-session", "unknown browser session")
            })?
        };
        let mut handle = handle
            .lock()
            .map_err(|_| RuntimeError::internal("browser-session", "session lock poisoned"))?;
        handle.close(ctx)
    }
}
