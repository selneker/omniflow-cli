use std::fmt;

/// Maximum opaque session snapshot size accepted by the Runtime boundary.
pub const MAX_SESSION_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

/// Opaque, Runtime-owned session state persisted by Core without inspection.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionSnapshot(Vec<u8>);

impl SessionSnapshot {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, super::RuntimeError> {
        if bytes.len() > MAX_SESSION_SNAPSHOT_BYTES {
            return Err(super::RuntimeError::TooLarge);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SessionSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SessionSnapshot {{ bytes: {} [REDACTED] }}",
            self.0.len()
        )
    }
}
