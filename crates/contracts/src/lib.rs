//! Frozen Core/Runtime boundary for PR.SOCIAL CLI.
//!
//! The Runtime receives typed operation requests, a Core-created [`ExecContext`],
//! and an optional opaque [`SessionSnapshot`]. It returns typed results, an
//! opaque artifact reference, and an optional updated snapshot. It never sees
//! tasks, retries, workflow state, SQLite, or a persistence handle.

pub mod artifacts;
pub mod error;
pub mod exec;
pub mod network;
pub mod runtime;
pub mod secret;
pub mod session;

pub use artifacts::{
    ArtifactKind, ArtifactPolicy, ArtifactRef, MAX_ARTIFACT_BYTES, MAX_ARTIFACT_TOTAL_BYTES,
    MAX_ARTIFACTS_PER_EXECUTION, is_safe_artifact_file_name,
};
pub use error::RuntimeError;
pub use exec::{CancelSignal, ExecContext, RuntimeLimits};
pub use network::{
    HostRule, NetworkPolicy, NetworkScheme, TrustedNetworkConfig, WorkflowNetworkConstraints,
};
pub use runtime::{
    BrowserCapabilities, BrowserClickRequest, BrowserExtractMode, BrowserExtractRequest,
    BrowserExtractResponse, BrowserExtractRule, BrowserFillRequest, BrowserHttpsEnforcement,
    BrowserKeyModifier, BrowserNavigateRequest, BrowserNavigation, BrowserNetworkEnforcement,
    BrowserOperation, BrowserPressRequest, BrowserSchemeEnforcement, BrowserSession,
    BrowserWaitCondition, BrowserWaitRequest, BrowserWaitResult, BrowserWaitTarget, ExtractRequest,
    ExtractResponse, ExtractRule, Header, HttpMethod, HttpRequest, HttpResponse, Runtime,
};
pub use secret::{SecretBytes, SecretString};
pub use session::{MAX_SESSION_SNAPSHOT_BYTES, SessionSnapshot};
