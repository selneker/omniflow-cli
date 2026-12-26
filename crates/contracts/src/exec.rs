use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::{ArtifactPolicy, NetworkPolicy, RuntimeError};

/// Opaque Core-created cancellation probe. It exposes no database, task, or
/// persistence handle; the Runtime can only ask whether cancellation was
/// requested.
#[derive(Clone)]
pub struct CancelSignal {
    check: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl CancelSignal {
    pub fn never() -> Self {
        Self {
            check: Arc::new(|| false),
        }
    }

    pub fn new(check: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self {
            check: Arc::new(check),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        (self.check)()
    }
}

impl fmt::Debug for CancelSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CancelSignal")
    }
}

/// Limits for a single execution. The deadline is a single monotonic instant
/// shared by every phase, step, redirect, read chunk, and browser command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeLimits {
    pub max_extract_results: usize,
    pub max_extract_value_bytes: usize,
    pub shutdown_grace: Duration,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self {
            max_extract_results: 1024,
            max_extract_value_bytes: 1024 * 1024,
            shutdown_grace: Duration::from_secs(2),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExecContext {
    pub deadline: Instant,
    pub network: NetworkPolicy,
    pub artifacts: ArtifactPolicy,
    pub limits: RuntimeLimits,
    cancel: CancelSignal,
}

impl ExecContext {
    pub fn new(
        deadline: Instant,
        network: NetworkPolicy,
        artifacts: ArtifactPolicy,
        limits: RuntimeLimits,
        cancel: CancelSignal,
    ) -> Self {
        Self {
            deadline,
            network,
            artifacts,
            limits,
            cancel,
        }
    }

    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Fails before new I/O if cancellation was requested or the deadline
    /// expired. Cancellation takes precedence when both are true.
    pub fn check(&self) -> Result<(), RuntimeError> {
        if self.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(RuntimeError::DeadlineExceeded);
        }
        Ok(())
    }
}
