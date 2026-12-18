//! Command / response DTOs of the driving port. They are serde-serialisable
//! so the same API works in-process, over the local control socket and
//! through JNI on Android.

use crate::domain::{validate_pattern, BlockLevel, Category, MatchKind, Policy, StatsSnapshot, Verdict};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    Status,
    SetEnabled {
        enabled: bool,
    },
    SetLevel {
        level: BlockLevel,
    },
    SetCategory {
        category: Category,
        enabled: bool,
    },
    SetLogAllowed {
        enabled: bool,
    },
    Allow {
        host: String,
    },
    RemoveAllow {
        host: String,
    },
    Block {
        host: String,
    },
    RemoveBlock {
        host: String,
    },
    /// Bulk-add hostnames to the custom block list (e.g. an imported hosts file).
    ImportBlock {
        hosts: Vec<String>,
    },
    /// Evaluate a hostname without recording statistics.
    Check {
        host: String,
    },
    ListRules {
        #[serde(default)]
        level: Option<BlockLevel>,
        #[serde(default)]
        query: Option<String>,
    },
    ResetStats,
    /// Reload rule sources and re-apply enforcers.
    Reload,
}

impl Command {
    /// Read-only commands may be served without the control token.
    pub fn is_read_only(&self) -> bool {
        matches!(self, Command::Status | Command::Check { .. } | Command::ListRules { .. })
    }

    /// Would this command reduce protection compared with `policy`?
    ///
    /// Used for tamper protection: such changes need administrator approval,
    /// so software running as the desktop user (e.g. an AI agent) cannot
    /// switch the shield off, lower the level or punch holes in it.
    pub fn weakens(&self, policy: &Policy) -> bool {
        match self {
            Command::SetEnabled { enabled } => !enabled && policy.enabled,
            Command::SetLevel { level } => *level < policy.level,
            Command::SetCategory { category, enabled } => {
                *category != Category::Custom && !enabled && !policy.disabled_categories.contains(category)
            }
            Command::Allow { host } => {
                validate_pattern(host).is_ok_and(|h| !policy.allowlist.contains(&h) || policy.blocklist.contains(&h))
            }
            Command::RemoveBlock { host } => validate_pattern(host).is_ok_and(|h| policy.blocklist.contains(&h)),
            // Wiping statistics would hide what was blocked.
            Command::ResetStats => true,
            Command::Status
            | Command::Check { .. }
            | Command::ListRules { .. }
            | Command::SetLogAllowed { .. }
            | Command::RemoveAllow { .. }
            | Command::Block { .. }
            | Command::ImportBlock { .. }
            | Command::Reload => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weakening_commands_are_detected() {
        let p = Policy::default();
        assert!(Command::SetEnabled { enabled: false }.weakens(&p));
        assert!(!Command::SetEnabled { enabled: true }.weakens(&p));
        assert!(Command::SetLevel { level: BlockLevel::Off }.weakens(&p));
        assert!(!Command::SetLevel { level: BlockLevel::Paranoid }.weakens(&p));
        assert!(Command::SetCategory { category: Category::Telemetry, enabled: false }.weakens(&p));
        assert!(Command::Allow { host: "x.com".into() }.weakens(&p));
        assert!(!Command::Block { host: "x.com".into() }.weakens(&p));
        assert!(Command::ResetStats.weakens(&p));
        assert!(!Command::Status.weakens(&p));
    }

    #[test]
    fn weakening_commands_normalise_hosts() {
        let mut p = Policy::default();
        p.blocklist.insert("evil.example".into());
        p.allowlist.insert("tracker.example".into());
        assert!(Command::RemoveBlock { host: "Evil.Example.".into() }.weakens(&p));
        assert!(!Command::RemoveBlock { host: "other.example".into() }.weakens(&p));
        assert!(!Command::Allow { host: "*.Tracker.Example.".into() }.weakens(&p));
        assert!(Command::RemoveBlock { host: "*.evil.example".into() }.weakens(&p));
        assert!(!Command::SetCategory { category: Category::Custom, enabled: false }.weakens(&p));
        // Allow also clears a blocklist entry with the same host.
        p.blocklist.insert("tracker.example".into());
        assert!(Command::Allow { host: "tracker.example".into() }.weakens(&p));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcerStatus {
    pub name: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub policy: Policy,
    pub rule_count: usize,
    pub active_rule_count: usize,
    pub ip_rule_count: usize,
    pub rules_per_level: Vec<(BlockLevel, usize)>,
    pub enforcers: Vec<EnforcerStatus>,
    /// Free-form status lines from driving adapters (e.g. "DNS filter on 127.0.0.1:53").
    #[serde(default)]
    pub frontends: Vec<String>,
    pub stats: StatsSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleView {
    pub pattern: String,
    pub kind: MatchKind,
    pub level: BlockLevel,
    pub category: Category,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Status(Box<Status>),
    Verdict(Verdict),
    Rules(Vec<RuleView>),
    Error(String),
}

impl Response {
    pub fn into_result(self) -> Result<Response, String> {
        match self {
            Response::Error(e) => Err(e),
            other => Ok(other),
        }
    }
}
