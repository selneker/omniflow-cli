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

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use prsocial_contracts::{
    ArtifactRef, BrowserNavigateRequest, BrowserNavigation, BrowserSession, ExecContext,
    ExtractRequest, ExtractResponse, HttpRequest, HttpResponse, Runtime as RuntimeApi,
    RuntimeError, SessionSnapshot,
};

use crate::browser::BrowserHandle;
use crate::http::HttpClient;
use crate::platform::Platform;

pub struct RuntimeHost {
    platform: Platform,
    http: HttpClient,
    browser_binary: Option<PathBuf>,
    browser_allow_no_sandbox: bool,
    sessions: Mutex<HashMap<String, BrowserHandle>>,
    next_token: AtomicU64,
}

impl RuntimeHost {
    pub fn new(config: RuntimeConfig) -> Result<Self, RuntimeError> {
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
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| RuntimeError::internal("browser-session", "session lock poisoned"))?;
        let handle = sessions
            .get_mut(session.token())
            .ok_or_else(|| RuntimeError::invalid("browser-session", "unknown browser session"))?;
        action(handle)
    }
}

impl RuntimeApi for RuntimeHost {
    fn http(
        &self,
        ctx: &ExecContext,
        request: HttpRequest,
    ) -> Result<HttpResponse, RuntimeError> {
        self.http.send(ctx, request)
    }

    fn extract(
        &self,
        ctx: &ExecContext,
        request: ExtractRequest,
    ) -> Result<ExtractResponse, RuntimeError> {
        html::extract(ctx, request)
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
        sessions.insert(token.clone(), handle);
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
        let mut handle = {
            let mut sessions = self
                .sessions
                .lock()
                .map_err(|_| RuntimeError::internal("browser-session", "session lock poisoned"))?;
            sessions.remove(session.token()).ok_or_else(|| {
                RuntimeError::invalid("browser-session", "unknown browser session")
            })?
        };
        handle.close(ctx)
    }
}
