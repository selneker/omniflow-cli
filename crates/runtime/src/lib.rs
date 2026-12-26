//! Local-first PR.SOCIAL runtime implementation.
//!
//! This crate implements the frozen `prsocial-contracts::Runtime` interface.
//! It contains no workflow engine, no SQLite access and no second execution trait.

mod config;
mod html;
mod http;
mod platform;
mod policy;
mod resolver;
mod session;

pub use config::RuntimeConfig;

use std::time::Instant;

use prsocial_contracts::{
    BrowserOptions, BrowserSession, ExecContext, ExtractMode, ExtractResult, HttpRequest,
    HttpResult, Runtime as RuntimeApi, RuntimeCapabilities, RuntimeError, RuntimeErrorKind,
    SessionInput,
};
use prsocial_contracts::RuntimeErrorKind::{
    BrowserUnavailable, InvalidInput, PolicyDenied,
};

use crate::http::HttpClient;
use crate::platform::Platform;

pub struct RuntimeHost {
    platform: Platform,
    http: HttpClient,
    capabilities: RuntimeCapabilities,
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
        // Browser network-policy enforcement is not enabled until the controlled
        // proxy and its fail-closed checks are implemented and verified.
        let browser_network_policy_enforced = false;
        let capabilities = RuntimeCapabilities {
            platform: platform.kind(),
            paths: platform.paths().clone(),
            browser: platform::browser_availability(
                config.browser_path.as_deref(),
                browser_network_policy_enforced,
            ),
            browser_network_policy_enforced,
            http_custom_ca: true,
            browser_custom_ca: false,
        };
        Ok(Self {
            platform,
            http,
            capabilities,
        })
    }

    pub fn platform(&self) -> &Platform {
        &self.platform
    }
}

impl RuntimeApi for RuntimeHost {
    fn capabilities(&self) -> RuntimeCapabilities {
        self.capabilities.clone()
    }

    fn http(
        &self,
        request: HttpRequest,
        session: SessionInput,
        ctx: &ExecContext,
    ) -> Result<HttpResult, RuntimeError> {
        self.http.send(request, session, ctx)
    }

    fn extract_html(
        &self,
        body: &[u8],
        content_type: Option<&str>,
        selector: &str,
        mode: ExtractMode,
        ctx: &ExecContext,
    ) -> Result<ExtractResult, RuntimeError> {
        html::extract_html(body, content_type, selector, mode, ctx)
    }

    fn open_browser(
        &self,
        _options: BrowserOptions,
        _session: SessionInput,
        ctx: &ExecContext,
    ) -> Result<Box<dyn BrowserSession>, RuntimeError> {
        if ctx.cancel.is_cancelled() {
            return Err(RuntimeError::new(
                RuntimeErrorKind::Cancelled,
                "operation cancelled",
                false,
            ));
        }
        if Instant::now() >= ctx.deadline {
            return Err(RuntimeError::new(
                RuntimeErrorKind::DeadlineExceeded,
                "step deadline exceeded",
                false,
            ));
        }
        if !self.capabilities.browser_network_policy_enforced {
            return Err(RuntimeError::new(
                PolicyDenied,
                "browser network-policy enforcement is unavailable; browser launch refused",
                false,
            ));
        }
        match &self.capabilities.browser {
            prsocial_contracts::BrowserAvailability::Available { .. } => Err(RuntimeError::new(
                InvalidInput,
                "browser engine is not yet available in this build",
                false,
            )),
            prsocial_contracts::BrowserAvailability::Unavailable { .. } => Err(RuntimeError::new(
                BrowserUnavailable,
                "Chromium is unavailable",
                false,
            )),
        }
    }
}
