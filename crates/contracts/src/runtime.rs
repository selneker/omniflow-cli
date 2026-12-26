use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use crate::{ArtifactRef, ExecContext, RuntimeError, SecretBytes, SecretString, SessionSnapshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl HttpMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// A request header value is always redacted in Debug/Display.
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: SecretString,
}

impl Header {
    pub fn new(name: impl Into<String>, value: SecretString) -> Self {
        Self {
            name: name.into(),
            value,
        }
    }
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<Header>,
    pub body: Option<SecretBytes>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &"[REDACTED]")
            .field("headers", &self.headers)
            .field(
                "body_bytes",
                &self.body.as_ref().map_or(0, SecretBytes::len),
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub final_url: String,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("final_url", &"[REDACTED]")
            .field("headers", &self.headers)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractRule {
    pub name: String,
    pub selector: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ExtractRequest {
    pub html: String,
    pub rules: Vec<ExtractRule>,
}

impl fmt::Debug for ExtractRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractRequest")
            .field("html_bytes", &self.html.len())
            .field("rules", &self.rules)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractResponse {
    pub values: BTreeMap<String, Vec<String>>,
}

/// Browser operations advertised by [`BrowserCapabilities`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BrowserOperation {
    Open,
    Navigate,
    Click,
    Fill,
    Press,
    WaitFor,
    Extract,
    Screenshot,
    Snapshot,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BrowserExtractMode {
    /// Rendered text (`innerText`).
    Text,
    /// Element content (`innerHTML`).
    Html,
    /// Current form-control value.
    Value,
    /// Value of the named attribute.
    Attribute,
}

/// Network-policy guarantees enforced for browser HTTP/WS traffic.
/// Every field is fail-closed (`false` by default) and independent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BrowserSchemeEnforcement {
    /// Every `http`/`ws` connection destination is checked against the
    /// effective `NetworkPolicy` and resolved-IP rules before connecting.
    pub destination: bool,
    /// Every HTTP response body is bounded by
    /// `NetworkPolicy::max_response_bytes` after content decoding, per
    /// response. WebSocket messages and frames are not HTTP response bodies
    /// and are not covered.
    pub response_size: bool,
    /// Every HTTP redirect chain is bounded by `NetworkPolicy::max_redirects`.
    /// WebSocket exchanges are not HTTP redirect chains and are not covered.
    pub redirect_limit: bool,
}

/// Network-policy guarantees enforced for browser HTTPS/WSS traffic.
/// Every field is fail-closed (`false` by default) and independent.
/// Opaque CONNECT does not provide access to encrypted payloads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BrowserHttpsEnforcement {
    /// Every CONNECT tunnel endpoint (host, port, TLS-bearing scheme policy,
    /// and resolved IP/private-address rules) is checked before connecting.
    /// This authorizes CONNECT tunnel endpoints only; it does not authorize
    /// individual logical HTTPS or WSS requests carried inside the tunnel and
    /// does not imply `origin_destination`. Opaque CONNECT cannot inspect
    /// encrypted payloads.
    pub connect_authority: bool,
    /// Every logical HTTPS and WSS origin request is authorized against the
    /// effective `NetworkPolicy` before it is sent, including requests reusing
    /// an existing CONNECT/TLS connection through HTTP/2 connection coalescing.
    /// This requires `connect_authority` and must remain false when it cannot
    /// be proven without TLS interception.
    pub origin_destination: bool,
    /// Every HTTPS HTTP response body is bounded by
    /// `NetworkPolicy::max_response_bytes` after content decoding, per
    /// response. WSS messages and frames are not HTTP response bodies and are
    /// not covered.
    pub response_size: bool,
    /// Every HTTPS HTTP redirect chain is bounded by
    /// `NetworkPolicy::max_redirects`. WSS exchanges are not HTTP redirect
    /// chains and are not covered.
    pub redirect_limit: bool,
}

/// Per-scheme browser network-policy guarantees. Partial guarantees are
/// explicit and never imply broader guarantees.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BrowserNetworkEnforcement {
    pub http: BrowserSchemeEnforcement,
    pub https: BrowserHttpsEnforcement,
}

impl BrowserNetworkEnforcement {
    /// Compatibility definition of `BrowserCapabilities::network_policy_enforced`.
    /// CONNECT authority alone is insufficient.
    pub fn legacy_network_policy_enforced(&self) -> bool {
        self.http.destination && self.https.origin_destination
    }
}

/// Browser support reported without launching a browser or performing I/O.
///
/// If `available` is false, every enforcement flag must be false and
/// `operations`/`extract_modes` must be empty. A browser binary existing does
/// not establish enforcement; each guarantee is advertised only when proven.
/// Response-size and redirect-limit flags are independent of destination
/// enforcement. Use [`BrowserCapabilities::try_new`] to derive the legacy alias
/// and enforce these invariants, or [`BrowserCapabilities::validate`] to check
/// an existing value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrowserCapabilities {
    pub available: bool,
    /// Compatibility alias equal to
    /// `network_enforcement.legacy_network_policy_enforced()`:
    /// `http.destination && https.origin_destination`. It does not imply
    /// response-size or redirect-limit enforcement, and CONNECT authority
    /// alone does not make it true.
    pub network_policy_enforced: bool,
    pub network_enforcement: BrowserNetworkEnforcement,
    pub operations: BTreeSet<BrowserOperation>,
    pub extract_modes: BTreeSet<BrowserExtractMode>,
}

impl BrowserCapabilities {
    /// Builds validated capabilities, deriving `network_policy_enforced` from
    /// the per-scheme enforcement flags.
    pub fn try_new(
        available: bool,
        network_enforcement: BrowserNetworkEnforcement,
        operations: BTreeSet<BrowserOperation>,
        extract_modes: BTreeSet<BrowserExtractMode>,
    ) -> Result<Self, RuntimeError> {
        let capabilities = Self {
            available,
            network_policy_enforced: network_enforcement.legacy_network_policy_enforced(),
            network_enforcement,
            operations,
            extract_modes,
        };
        capabilities.validate()?;
        Ok(capabilities)
    }

    /// Rejects inconsistent capability declarations.
    pub fn validate(&self) -> Result<(), RuntimeError> {
        let enforcement = self.network_enforcement;
        if self.network_policy_enforced != enforcement.legacy_network_policy_enforced() {
            return Err(RuntimeError::invalid(
                "browser-capabilities",
                "legacy network_policy_enforced does not match per-scheme enforcement",
            ));
        }
        if enforcement.https.origin_destination && !enforcement.https.connect_authority {
            return Err(RuntimeError::invalid(
                "browser-capabilities",
                "HTTPS origin_destination requires connect_authority",
            ));
        }
        let any_enforcement = enforcement.http.destination
            || enforcement.http.response_size
            || enforcement.http.redirect_limit
            || enforcement.https.connect_authority
            || enforcement.https.origin_destination
            || enforcement.https.response_size
            || enforcement.https.redirect_limit;
        if !self.available {
            if any_enforcement {
                return Err(RuntimeError::invalid(
                    "browser-capabilities",
                    "unavailable browser cannot advertise network enforcement",
                ));
            }
            if !self.operations.is_empty() || !self.extract_modes.is_empty() {
                return Err(RuntimeError::invalid(
                    "browser-capabilities",
                    "unavailable browser cannot advertise operations or extraction modes",
                ));
            }
        }
        Ok(())
    }
}

/// Clicks exactly one matching element. Zero or multiple matches return
/// `InvalidInput`; there is no implicit waiting. Navigation triggered by the
/// click remains subject to `ExecContext::network`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserClickRequest {
    pub selector: String,
}

impl BrowserClickRequest {
    /// Performs structural validation; full CSS syntax is checked by Runtime.
    pub fn validate(&self) -> Result<(), RuntimeError> {
        validate_selector(&self.selector)
    }
}

/// Replaces the value of exactly one matching element and dispatches input and
/// change events. Zero or multiple matches return `InvalidInput`; the value is
/// never appended implicitly. The value is always redacted in Debug.
#[derive(Clone, PartialEq, Eq)]
pub struct BrowserFillRequest {
    pub selector: String,
    pub value: SecretString,
}

impl BrowserFillRequest {
    /// Performs structural validation; full CSS syntax is checked by Runtime.
    pub fn validate(&self) -> Result<(), RuntimeError> {
        validate_selector(&self.selector)
    }
}

impl fmt::Debug for BrowserFillRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserFillRequest")
            .field("selector", &self.selector)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrowserKeyModifier {
    Alt,
    Control,
    Meta,
    Shift,
}

/// Presses a validated key with optional modifiers. A selector must match
/// exactly one element; without one, the currently focused element is targeted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserPressRequest {
    /// Canonical key name, or a single printable ASCII character.
    pub key: String,
    pub modifiers: Vec<BrowserKeyModifier>,
    pub selector: Option<String>,
}

impl BrowserPressRequest {
    pub fn validate(&self) -> Result<(), RuntimeError> {
        if !is_valid_key_name(&self.key) {
            return Err(RuntimeError::invalid(
                "invalid-key",
                "key must be a canonical key name or a single printable ASCII character",
            ));
        }
        if let Some(selector) = &self.selector {
            validate_selector(selector)?;
        }
        Ok(())
    }
}

/// Selector conditions apply to matching elements; navigation completion waits
/// for the current navigation to finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrowserWaitCondition {
    /// At least one matching element exists.
    Attached,
    /// At least one matching element is visible.
    Visible,
    /// No matching element is visible (absent or hidden).
    Hidden,
    /// No matching element exists.
    Detached,
    /// The current navigation has completed.
    NavigationComplete,
}

/// Selector conditions require a `Selector`; navigation completion requires
/// `Navigation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserWaitTarget {
    Selector(String),
    Navigation,
}

impl BrowserWaitTarget {
    pub fn validate_for(&self, condition: BrowserWaitCondition) -> Result<(), RuntimeError> {
        match (self, condition) {
            (Self::Selector(_), BrowserWaitCondition::NavigationComplete) => {
                Err(RuntimeError::invalid(
                    "invalid-wait-target",
                    "selector waits cannot await navigation",
                ))
            }
            (Self::Navigation, BrowserWaitCondition::NavigationComplete) => Ok(()),
            (Self::Navigation, _) => Err(RuntimeError::invalid(
                "invalid-wait-target",
                "navigation waits require NavigationComplete",
            )),
            (Self::Selector(selector), _) => validate_selector(selector),
        }
    }
}

/// Waits are interruptible and bounded by both the optional local timeout and
/// `ExecContext::remaining()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserWaitRequest {
    pub target: BrowserWaitTarget,
    pub condition: BrowserWaitCondition,
    /// Optional local wait limit, always bounded by `ExecContext::remaining()`.
    pub timeout_ms: Option<u64>,
}

impl BrowserWaitRequest {
    pub fn validate(&self) -> Result<(), RuntimeError> {
        self.target.validate_for(self.condition)
    }

    /// Checks cancellation and the global deadline first, then returns the wait
    /// budget bounded by both the local timeout and the global deadline.
    pub fn wait_budget(&self, ctx: &ExecContext) -> Result<Duration, RuntimeError> {
        ctx.check()?;
        let remaining = ctx.remaining();
        Ok(match self.timeout_ms {
            Some(timeout_ms) => remaining.min(Duration::from_millis(timeout_ms)),
            None => remaining,
        })
    }
}

/// Local timeout expiry returns `Ok(BrowserWaitResult { satisfied: false })`.
/// Cancellation returns `Cancelled`; the global deadline returns
/// `DeadlineExceeded`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserWaitResult {
    pub satisfied: bool,
}

/// A rule extracts all matching elements in document order. Zero matches yield
/// an empty result for the rule; missing attributes are omitted. Output is
/// bounded by `RuntimeLimits::{max_extract_results, max_extract_value_bytes}`,
/// returning `TooLarge` when exceeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserExtractRule {
    pub name: String,
    pub selector: String,
    pub mode: BrowserExtractMode,
    /// Required and non-empty for `Attribute`; must be absent otherwise.
    pub attribute: Option<String>,
}

impl BrowserExtractRule {
    pub fn validate(&self) -> Result<(), RuntimeError> {
        if self.name.trim().is_empty() {
            return Err(RuntimeError::invalid(
                "invalid-extract-rule",
                "extract rule name must not be empty",
            ));
        }
        validate_selector(&self.selector)?;
        match (&self.mode, &self.attribute) {
            (BrowserExtractMode::Attribute, Some(attribute)) if !attribute.trim().is_empty() => {
                Ok(())
            }
            (BrowserExtractMode::Attribute, _) => Err(RuntimeError::invalid(
                "invalid-extract-rule",
                "attribute extraction requires a non-empty attribute name",
            )),
            (_, Some(_)) => Err(RuntimeError::invalid(
                "invalid-extract-rule",
                "attribute name is only valid for attribute extraction",
            )),
            (_, None) => Ok(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserExtractRequest {
    pub rules: Vec<BrowserExtractRule>,
}

impl BrowserExtractRequest {
    pub fn validate(&self) -> Result<(), RuntimeError> {
        let mut names = BTreeSet::new();
        for rule in &self.rules {
            rule.validate()?;
            if !names.insert(rule.name.as_str()) {
                return Err(RuntimeError::invalid(
                    "invalid-extract-rule",
                    "extract rule names must be unique",
                ));
            }
        }
        Ok(())
    }
}

/// Extracted page content is sensitive and never revealed by Debug.
#[derive(Clone, PartialEq, Eq)]
pub struct BrowserExtractResponse {
    pub values: BTreeMap<String, Vec<String>>,
}

impl fmt::Debug for BrowserExtractResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserExtractResponse")
            .field("values", &"[REDACTED]")
            .finish()
    }
}

fn validate_selector(selector: &str) -> Result<(), RuntimeError> {
    if selector.trim().is_empty() || selector.contains('\0') {
        return Err(RuntimeError::invalid(
            "invalid-selector",
            "selector must be a non-empty CSS selector",
        ));
    }
    Ok(())
}

fn is_valid_key_name(key: &str) -> bool {
    const NAMED_KEYS: &[&str] = &[
        "Enter",
        "Escape",
        "Tab",
        "Backspace",
        "Delete",
        "Insert",
        "Home",
        "End",
        "PageUp",
        "PageDown",
        "ArrowUp",
        "ArrowDown",
        "ArrowLeft",
        "ArrowRight",
        "Space",
    ];
    const FUNCTION_KEYS: &[&str] = &[
        "F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10", "F11", "F12", "F13", "F14",
        "F15", "F16", "F17", "F18", "F19", "F20", "F21", "F22", "F23", "F24",
    ];
    NAMED_KEYS.contains(&key)
        || FUNCTION_KEYS.contains(&key)
        || (key.len() == 1 && key.as_bytes()[0].is_ascii_graphic())
}

#[derive(Clone, PartialEq, Eq)]
pub struct BrowserNavigateRequest {
    pub url: String,
}

impl fmt::Debug for BrowserNavigateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserNavigateRequest")
            .field("url", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserNavigation {
    pub final_url: String,
    pub status: Option<u16>,
    pub title: Option<String>,
}

/// Opaque Runtime-owned browser session handle. Core never inspects it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct BrowserSession {
    token: String,
}

impl BrowserSession {
    pub fn from_runtime_token(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }
}

impl fmt::Debug for BrowserSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrowserSession(..)")
    }
}

/// The single execution interface. All methods are synchronous, object-safe,
/// and stateless with respect to Core persistence.
pub trait Runtime: Send + Sync {
    fn http(&self, ctx: &ExecContext, request: HttpRequest) -> Result<HttpResponse, RuntimeError>;

    fn extract(
        &self,
        ctx: &ExecContext,
        request: ExtractRequest,
    ) -> Result<ExtractResponse, RuntimeError>;

    /// Reports browser support without launching a browser or performing
    /// network I/O. The default is fail-closed.
    fn browser_capabilities(&self) -> BrowserCapabilities {
        BrowserCapabilities::default()
    }

    fn browser_open(
        &self,
        ctx: &ExecContext,
        snapshot: Option<SessionSnapshot>,
    ) -> Result<BrowserSession, RuntimeError>;

    fn browser_navigate(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserNavigateRequest,
    ) -> Result<BrowserNavigation, RuntimeError>;

    /// Defaults to `Unsupported`. Runtime implementations check `ctx` and
    /// `request.validate()` before acting.
    fn browser_click(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserClickRequest,
    ) -> Result<(), RuntimeError> {
        let _ = (ctx, session, request);
        Err(RuntimeError::Unsupported)
    }

    /// Defaults to `Unsupported`.
    fn browser_fill(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserFillRequest,
    ) -> Result<(), RuntimeError> {
        let _ = (ctx, session, request);
        Err(RuntimeError::Unsupported)
    }

    /// Defaults to `Unsupported`.
    fn browser_press(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserPressRequest,
    ) -> Result<(), RuntimeError> {
        let _ = (ctx, session, request);
        Err(RuntimeError::Unsupported)
    }

    /// Defaults to `Unsupported`.
    fn browser_wait_for(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserWaitRequest,
    ) -> Result<BrowserWaitResult, RuntimeError> {
        let _ = (ctx, session, request);
        Err(RuntimeError::Unsupported)
    }

    /// Defaults to `Unsupported`.
    fn browser_extract(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
        request: BrowserExtractRequest,
    ) -> Result<BrowserExtractResponse, RuntimeError> {
        let _ = (ctx, session, request);
        Err(RuntimeError::Unsupported)
    }

    fn browser_screenshot(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
    ) -> Result<ArtifactRef, RuntimeError>;

    fn browser_snapshot(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
    ) -> Result<SessionSnapshot, RuntimeError>;

    fn browser_close(
        &self,
        ctx: &ExecContext,
        session: &BrowserSession,
    ) -> Result<(), RuntimeError>;
}
