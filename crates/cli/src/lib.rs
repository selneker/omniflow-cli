//! Command-line front end for PR.SOCIAL CLI.
//!
//! The CLI is a thin composition root over `prsocial-core`: it parses commands,
//! opens the local store, and delegates all persistence, validation, policy
//! narrowing, queueing, recovery, and execution to Core.

pub mod cli;
pub mod runtime;

pub use cli::{Cli, execute};
pub use runtime::production_runtime;
