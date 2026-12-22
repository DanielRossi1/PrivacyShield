//! Runtime statistics (pure data, time is injected by the caller).

use super::policy::Verdict;
use super::rules::Category;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};

pub const RECENT_EVENTS: usize = 200;
pub const TOP_N: usize = 25;
/// Upper bound on distinct blocked hostnames kept for the top lists.
pub const MAX_BLOCKED_HOSTS: usize = 10_000;
/// Hosts dropped at once when the cap is reached (batch eviction keeps the
/// cost of trimming amortised, the lowest counts go first).
const EVICT_BATCH: usize = MAX_BLOCKED_HOSTS / 10;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryEvent {
    pub at_ms: u64,
    pub host: String,
    pub blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<Category>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCount {
    pub host: String,
    pub count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<Category>,
    /// Latest reason this host was blocked (for tooltips).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub last_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    started_ms: u64,
    total: u64,
    blocked: u64,
    by_category: BTreeMap<Category, u64>,
    blocked_hosts: HashMap<String, HostCount>,
    recent: VecDeque<QueryEvent>,
}

/// Serializable view of [`Stats`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsSnapshot {
    pub started_ms: u64,
    pub total_queries: u64,
    pub blocked: u64,
    pub by_category: BTreeMap<Category, u64>,
    /// Destinations with the highest number of blocked requests.
    pub top_blocked: Vec<HostCount>,
    /// Blocked destinations ordered by the severity (risk) of their category.
    #[serde(default)]
    pub worst_blocked: Vec<HostCount>,
    pub recent: Vec<QueryEvent>,
}

impl Stats {
    pub fn new(now_ms: u64) -> Self {
        Stats { started_ms: now_ms, ..Default::default() }
    }

    pub fn record(&mut self, now_ms: u64, host: &str, verdict: &Verdict, log_allowed: bool) {
        self.total += 1;
        let (blocked, category, detail) = match verdict {
            Verdict::Blocked(r) => (true, Some(r.category()), Some(r.summary())),
            Verdict::AllowedByUser { pattern } => (false, None, Some(format!("allow-listed by {pattern}"))),
            Verdict::Allowed => (false, None, None),
        };
        if blocked {
            self.blocked += 1;
            if let Some(c) = category {
                *self.by_category.entry(c).or_default() += 1;
            }
            if !self.blocked_hosts.contains_key(host) && self.blocked_hosts.len() >= MAX_BLOCKED_HOSTS {
                self.evict_lowest();
            }
            let e = self
                .blocked_hosts
                .entry(host.to_string())
                .or_insert_with(|| HostCount { host: host.to_string(), ..Default::default() });
            e.count += 1;
            e.category = category;
            e.detail = detail.clone();
            e.last_ms = now_ms;
        }
        if blocked || log_allowed {
            if self.recent.len() == RECENT_EVENTS {
                self.recent.pop_front();
            }
            self.recent.push_back(QueryEvent { at_ms: now_ms, host: host.to_string(), blocked, category, detail });
        }
    }

    /// Drops the `EVICT_BATCH` least-blocked hosts. Totals and per-category
    /// counters are kept separately, so they stay exact.
    fn evict_lowest(&mut self) {
        let mut by_rank: Vec<(u64, u64, String)> =
            self.blocked_hosts.values().map(|h| (h.count, h.last_ms, h.host.clone())).collect();
        let k = EVICT_BATCH.min(by_rank.len());
        if k == 0 {
            return;
        }
        by_rank.select_nth_unstable(k - 1);
        for (_, _, host) in by_rank.into_iter().take(k) {
            self.blocked_hosts.remove(&host);
        }
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let mut top: Vec<HostCount> = self.blocked_hosts.values().cloned().collect();
        top.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.host.cmp(&b.host)));
        top.truncate(TOP_N);
        let mut worst: Vec<HostCount> = self.blocked_hosts.values().cloned().collect();
        worst.sort_by(|a, b| {
            let risk = |h: &HostCount| h.category.map_or(0, Category::risk_score);
            risk(b).cmp(&risk(a)).then_with(|| b.count.cmp(&a.count)).then_with(|| a.host.cmp(&b.host))
        });
        worst.truncate(TOP_N);
        StatsSnapshot {
            started_ms: self.started_ms,
            total_queries: self.total,
            blocked: self.blocked,
            by_category: self.by_category.clone(),
            top_blocked: top,
            worst_blocked: worst,
            recent: self.recent.iter().rev().cloned().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::policy::BlockReason;

    #[test]
    fn counts_and_ring() {
        let mut s = Stats::new(0);
        let b = Verdict::Blocked(BlockReason::UserBlocklist { pattern: "x".into() });
        for i in 0..(RECENT_EVENTS as u64 + 10) {
            s.record(i, "x.test", &b, true);
            s.record(i, "ok.test", &Verdict::Allowed, false);
        }
        let snap = s.snapshot();
        assert_eq!(snap.total_queries, 2 * (RECENT_EVENTS as u64 + 10));
        assert_eq!(snap.blocked, RECENT_EVENTS as u64 + 10);
        assert_eq!(snap.recent.len(), RECENT_EVENTS);
        assert_eq!(snap.top_blocked[0].host, "x.test");
        assert_eq!(snap.by_category[&Category::Custom], RECENT_EVENTS as u64 + 10);
        assert_eq!(snap.worst_blocked[0].host, "x.test");
        assert!(snap.worst_blocked[0].detail.is_some());
    }

    #[test]
    fn blocked_hosts_are_capped_and_totals_stay_exact() {
        let mut s = Stats::new(0);
        let b = Verdict::Blocked(BlockReason::UserBlocklist { pattern: "x".into() });
        // One heavy host, then many one-off hosts that push past the cap.
        for _ in 0..50 {
            s.record(1, "heavy.test", &b, false);
        }
        let n = MAX_BLOCKED_HOSTS as u64 + 5_000;
        for i in 0..n {
            s.record(i, &format!("h{i}.test"), &b, false);
        }
        assert!(s.blocked_hosts.len() <= MAX_BLOCKED_HOSTS, "len {}", s.blocked_hosts.len());
        assert!(s.blocked_hosts.contains_key("heavy.test"), "high-count hosts survive eviction");
        let snap = s.snapshot();
        assert_eq!(snap.blocked, n + 50);
        assert_eq!(snap.total_queries, n + 50);
        assert_eq!(snap.by_category[&Category::Custom], n + 50);
        assert_eq!(snap.top_blocked[0].host, "heavy.test");
    }

    #[test]
    fn worst_blocked_ranks_by_category_risk() {
        let mut s = Stats::new(0);
        let custom = Verdict::Blocked(BlockReason::UserBlocklist { pattern: "custom.test".into() });
        let telemetry = Verdict::Blocked(BlockReason::Rule {
            pattern: "*.telemetry.test".into(),
            level: crate::domain::BlockLevel::Essential,
            category: Category::Telemetry,
            reason: "telemetry".into(),
            reference: None,
        });
        let metadata = Verdict::Blocked(BlockReason::Rule {
            pattern: "169.254.169.254".into(),
            level: crate::domain::BlockLevel::Balanced,
            category: Category::CloudMetadata,
            reason: "metadata".into(),
            reference: None,
        });
        for i in 0..5 {
            s.record(i, "custom.test", &custom, false);
        }
        s.record(10, "a.telemetry.test", &telemetry, false);
        s.record(11, "b.telemetry.test", &telemetry, false);
        s.record(12, "metadata.test", &metadata, false);
        let snap = s.snapshot();
        assert_eq!(snap.top_blocked[0].host, "custom.test");
        assert_eq!(snap.top_blocked[0].count, 5);
        assert_eq!(snap.worst_blocked[0].host, "metadata.test");
        assert_eq!(snap.worst_blocked[0].category, Some(Category::CloudMetadata));
        assert!(snap.worst_blocked[0].detail.as_deref().is_some_and(|d| d.contains("metadata")));
        let telemetry_rank = snap.worst_blocked.iter().position(|h| h.host == "a.telemetry.test").unwrap();
        let custom_rank = snap.worst_blocked.iter().position(|h| h.host == "custom.test").unwrap();
        assert!(telemetry_rank < custom_rank);
    }
}
