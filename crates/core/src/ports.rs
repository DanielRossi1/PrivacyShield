//! Ports: the interfaces the application core depends on (driven side) or
//! exposes (driving side). Adapters live in other crates.

use crate::api::{Command, Response};
use crate::domain::{EnforcementPlan, Policy, RuleSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortError(pub String);

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PortError {}

impl From<std::io::Error> for PortError {
    fn from(e: std::io::Error) -> Self {
        PortError(e.to_string())
    }
}

pub type PortResult<T> = Result<T, PortError>;

/// Driven port: somewhere rules come from (embedded list, user files, ...).
pub trait RuleSource: Send + Sync {
    fn name(&self) -> String;
    fn load(&self) -> PortResult<RuleSet>;
    /// Best-effort load: returns whatever rules could be read plus non-fatal
    /// errors (e.g. one malformed file in a directory).
    fn load_with_errors(&self) -> (PortResult<RuleSet>, Vec<String>) {
        (self.load(), Vec::new())
    }
}

/// Driven port: persistence of the user's policy.
pub trait PolicyStore: Send + Sync {
    fn load(&self) -> PortResult<Option<Policy>>;
    fn save(&self, policy: &Policy) -> PortResult<()>;
}

/// Driven port: an OS mechanism that applies a blocking plan
/// (hosts file, firewall, ...). A DNS filter is *not* an enforcer: it is a
/// driving adapter that asks the core for a verdict on every query.
pub trait Enforcer: Send + Sync {
    fn name(&self) -> String;
    fn apply(&self, plan: &EnforcementPlan) -> PortResult<()>;
    /// Remove everything this enforcer installed.
    fn clear(&self) -> PortResult<()>;
}

/// Driven port: wall clock (injected so the core stays deterministic in tests).
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Driving port: anything that can execute commands against a shield,
/// either in-process or over IPC. UIs program against this.
pub trait ShieldControl: Send + Sync {
    fn execute(&self, cmd: Command) -> Response;
}
