//! Pure domain model: no I/O, no OS, no time source.

mod policy;
mod rules;
mod stats;

pub use policy::{BlockReason, EnforcementPlan, Policy, Verdict};
pub use rules::{
    ancestors, glob_match, normalize_host, validate_pattern, validate_rule_pattern, BlockLevel, Category, IpRule,
    MatchKind, Rule, RuleIndex, RuleSet,
};
pub use stats::{HostCount, QueryEvent, Stats, StatsSnapshot};
