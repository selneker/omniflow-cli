use std::fmt;

use prsocial_contracts::RuntimeError;

pub type CoreResult<T> = Result<T, CoreError>;

#[derive(Debug)]
pub enum CoreError {
    Db(rusqlite::Error),
    Io(std::io::Error),
    Serialization(serde_json::Error),
    NotFound(String),
    InvalidInput(String),
    Conflict(String),
    Policy(String),
    Runtime(RuntimeError),
    Artifact(String),
    Assertion(String),
    LockBusy,
    SecretMissing(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Db(err) => write!(f, "database error: {err}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Serialization(err) => write!(f, "serialization error: {err}"),
            Self::NotFound(message) => write!(f, "not found: {message}"),
            Self::InvalidInput(message) => write!(f, "invalid input: {message}"),
            Self::Conflict(message) => write!(f, "conflict: {message}"),
            Self::Policy(message) => write!(f, "policy error: {message}"),
            Self::Runtime(err) => write!(f, "runtime error: {err}"),
            Self::Artifact(message) => write!(f, "artifact error: {message}"),
            Self::Assertion(message) => write!(f, "assertion failed: {message}"),
            Self::LockBusy => f.write_str("another worker already holds the local worker lock"),
            Self::SecretMissing(name) => write!(f, "secret not configured: {name}"),
        }
    }
}

impl std::error::Error for CoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Db(err) => Some(err),
            Self::Io(err) => Some(err),
            Self::Serialization(err) => Some(err),
            Self::Runtime(err) => Some(err),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for CoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Db(value)
    }
}

impl From<std::io::Error> for CoreError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for CoreError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serialization(value)
    }
}

impl From<RuntimeError> for CoreError {
    fn from(value: RuntimeError) -> Self {
        Self::Runtime(value)
    }
}
