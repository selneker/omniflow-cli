use std::collections::BTreeMap;
use std::fmt;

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
