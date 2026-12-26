use std::fmt;

/// Errors returned across the Runtime boundary.
///
/// Implementations must ensure no secret values are embedded in `message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    Cancelled,
    DeadlineExceeded,
    PolicyDenied { code: String, message: String },
    Unsupported,
    InvalidInput { code: String, message: String },
    TooLarge,
    Transport { code: String, message: String },
    Protocol { code: String, message: String },
    Internal { code: String, message: String },
}

impl RuntimeError {
    pub fn policy(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::PolicyDenied {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn invalid(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::InvalidInput {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn transport(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Transport {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn protocol(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Protocol {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn internal(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Internal {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled)
    }

    pub fn is_deadline_exceeded(&self) -> bool {
        matches!(self, Self::DeadlineExceeded)
    }

    pub fn is_policy_denied(&self) -> bool {
        matches!(self, Self::PolicyDenied { .. })
    }
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("operation cancelled"),
            Self::DeadlineExceeded => f.write_str("deadline exceeded"),
            Self::Unsupported => f.write_str("operation unsupported"),
            Self::TooLarge => f.write_str("result exceeds configured limit"),
            Self::PolicyDenied { code, message } => write!(f, "policy denied ({code}): {message}"),
            Self::InvalidInput { code, message } => write!(f, "invalid input ({code}): {message}"),
            Self::Transport { code, message } => write!(f, "transport error ({code}): {message}"),
            Self::Protocol { code, message } => write!(f, "protocol error ({code}): {message}"),
            Self::Internal { code, message } => write!(f, "internal error ({code}): {message}"),
        }
    }
}

impl std::error::Error for RuntimeError {}
