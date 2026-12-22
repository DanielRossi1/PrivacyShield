//! User policy and the pure decision function.

use super::rules::{ancestors, normalize_host, BlockLevel, Category, MatchKind, Rule, RuleIndex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Everything the user can control about *what* gets blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    /// Master switch. When false nothing is blocked at all.
    pub enabled: bool,
    pub level: BlockLevel,
    /// Categories the user explicitly turned off.
    pub disabled_categories: BTreeSet<Category>,
    /// Hostnames (and their subdomains) that are never blocked. Wins over everything.
    pub allowlist: BTreeSet<String>,
    /// Hostnames (and their subdomains) that are always blocked while enabled.
    pub blocklist: BTreeSet<String>,
    /// Log allowed queries too (more detailed stats, more memory).
    pub log_allowed: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            enabled: true,
            level: BlockLevel::default(),
            disabled_categories: BTreeSet::new(),
            allowlist: BTreeSet::new(),
            blocklist: BTreeSet::new(),
            log_allowed: true,
        }
    }
}

/// Why a hostname was blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum BlockReason {
    Rule {
        pattern: String,
        level: BlockLevel,
        category: Category,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
    },
    UserBlocklist {
        pattern: String,
    },
}

impl BlockReason {
    pub fn category(&self) -> Category {
        match self {
            BlockReason::Rule { category, .. } => *category,
            BlockReason::UserBlocklist { .. } => Category::Custom,
        }
    }

    pub fn summary(&self) -> String {
        match self {
            BlockReason::Rule { pattern, category, reason, .. } => {
                format!("{category} · {pattern}: {reason}")
            }
            BlockReason::UserBlocklist { pattern } => format!("Custom · {pattern}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Verdict {
    /// Shield disabled or nothing matched.
    Allowed,
    /// A rule matched but the user allow-listed the host.
    AllowedByUser {
        pattern: String,
    },
    Blocked(BlockReason),
}

impl Verdict {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Verdict::Blocked(_))
    }
}

fn find_in_set<'a>(set: &'a BTreeSet<String>, host: &str) -> Option<&'a String> {
    ancestors(host).find_map(|a| set.get(a))
}

impl Policy {
    /// Is a rule active under this policy (ignoring the master switch)?
    /// `Custom` is not a switchable category: user lists always apply.
    pub fn rule_active(&self, level: BlockLevel, category: Category) -> bool {
        if category == Category::Custom {
            return true;
        }
        level != BlockLevel::Off && level <= self.level && !self.disabled_categories.contains(&category)
    }

    /// Pure decision: no side effects, no I/O.
    pub fn evaluate(&self, index: &RuleIndex, host: &str) -> Verdict {
        if !self.enabled {
            return Verdict::Allowed;
        }
        let host = normalize_host(host);
        if let Some(p) = find_in_set(&self.allowlist, &host) {
            return Verdict::AllowedByUser { pattern: p.clone() };
        }
        if let Some(p) = find_in_set(&self.blocklist, &host) {
            return Verdict::Blocked(BlockReason::UserBlocklist { pattern: p.clone() });
        }
        // Built-in rules never take down OS infrastructure (time sync,
        // certificate checks, captive-portal probes, OS updates), even when a
        // company-wide rule covers its domain. Custom rules still apply.
        let infra = is_infrastructure(&host);
        index
            .matches(&host)
            .into_iter()
            .find(|r| self.rule_active(r.level, r.category) && (r.category == Category::Custom || !infra))
            .map(|r| Verdict::Blocked(reason_from(r)))
            .unwrap_or(Verdict::Allowed)
    }

    /// The concrete hostnames/IPs an enforcer should block right now.
    pub fn plan(&self, index: &RuleIndex) -> EnforcementPlan {
        let mut plan = EnforcementPlan::default();
        if !self.enabled {
            return plan;
        }
        let allowed = |h: &str| find_in_set(&self.allowlist, h).is_some();
        for r in index.rules() {
            if self.rule_active(r.level, r.category) && !allowed(&r.pattern) {
                match r.kind {
                    MatchKind::Exact | MatchKind::Suffix => {
                        // Infrastructure hosts are exempt from built-in rules in
                        // `evaluate`. Do not let an enforcer (hosts file) bypass that.
                        // Custom rules keep applying, as in `evaluate`.
                        if r.category == Category::Custom || !is_infrastructure(&r.pattern) {
                            plan.hosts.insert(r.pattern.clone());
                        }
                    }
                    MatchKind::Glob => {
                        plan.patterns_not_representable.insert(r.pattern.clone());
                    }
                }
            }
        }
        for h in &self.blocklist {
            if !allowed(h) {
                plan.hosts.insert(h.clone());
            }
        }
        for r in index.ip_rules() {
            if self.rule_active(r.level, r.category) {
                plan.ips.insert(r.cidr.clone());
            }
        }
        plan
    }
}

fn reason_from(r: &Rule) -> BlockReason {
    BlockReason::Rule {
        pattern: r.pattern.clone(),
        level: r.level,
        category: r.category,
        reason: r.reason.clone(),
        reference: r.reference.clone(),
    }
}

/// Output of [`Policy::plan`], consumed by enforcement adapters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnforcementPlan {
    /// Base hostnames (subdomains are implied where the mechanism supports it).
    pub hosts: BTreeSet<String>,
    /// Glob patterns: only a DNS filter can enforce these.
    pub patterns_not_representable: BTreeSet<String>,
    /// IPs / CIDRs for firewall adapters.
    pub ips: BTreeSet<String>,
}

impl EnforcementPlan {
    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty() && self.ips.is_empty() && self.patterns_not_representable.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::rules::{IpRule, RuleSet};

    fn index() -> RuleIndex {
        let r = |p: &str, kind, level, category| Rule {
            pattern: p.into(),
            kind,
            level,
            category,
            reason: "t".into(),
            reference: None,
        };
        RuleIndex::new(RuleSet {
            rules: vec![
                r(
                    "routify-file-proxy-sg.oss-ap-southeast-1.aliyuncs.com",
                    MatchKind::Exact,
                    BlockLevel::Essential,
                    Category::DocumentedIncident,
                ),
                r("posthog.com", MatchKind::Suffix, BlockLevel::Essential, Category::Telemetry),
                r("oss-*.aliyuncs.com", MatchKind::Glob, BlockLevel::Balanced, Category::CloudStorage),
                r("aliyuncs.com", MatchKind::Suffix, BlockLevel::Strict, Category::VendorCloud),
                r("huggingface.co", MatchKind::Suffix, BlockLevel::Paranoid, Category::ModelHub),
            ],
            ip_rules: vec![IpRule {
                cidr: "169.254.169.254/32".into(),
                level: BlockLevel::Balanced,
                category: Category::CloudMetadata,
                reason: "t".into(),
                reference: None,
            }],
        })
    }

    fn pol(level: BlockLevel) -> Policy {
        Policy { level, ..Policy::default() }
    }

    #[test]
    fn levels_are_cumulative() {
        let idx = index();
        let p = pol(BlockLevel::Essential);
        assert!(p.evaluate(&idx, "us.i.posthog.com").is_blocked());
        assert!(p.evaluate(&idx, "routify-file-proxy-sg.oss-ap-southeast-1.aliyuncs.com.").is_blocked());
        assert!(!p.evaluate(&idx, "sanmaohe.oss-cn-beijing.aliyuncs.com").is_blocked());
        let p = pol(BlockLevel::Balanced);
        assert!(p.evaluate(&idx, "sanmaohe.oss-cn-beijing.aliyuncs.com").is_blocked());
        assert!(!p.evaluate(&idx, "dashscope.aliyuncs.com").is_blocked());
        assert!(pol(BlockLevel::Strict).evaluate(&idx, "dashscope.aliyuncs.com").is_blocked());
        assert!(!pol(BlockLevel::Strict).evaluate(&idx, "huggingface.co").is_blocked());
        assert!(pol(BlockLevel::Paranoid).evaluate(&idx, "cdn-lfs.huggingface.co").is_blocked());
        assert!(!pol(BlockLevel::Paranoid).evaluate(&idx, "example.org").is_blocked());
    }

    #[test]
    fn allowlist_wins_and_switch_off() {
        let idx = index();
        let mut p = pol(BlockLevel::Paranoid);
        p.allowlist.insert("huggingface.co".into());
        assert!(matches!(p.evaluate(&idx, "cdn-lfs.huggingface.co"), Verdict::AllowedByUser { .. }));
        p.enabled = false;
        assert_eq!(p.evaluate(&idx, "us.i.posthog.com"), Verdict::Allowed);
    }

    #[test]
    fn categories_and_custom() {
        let idx = index();
        let mut p = pol(BlockLevel::Essential);
        p.disabled_categories.insert(Category::Telemetry);
        assert!(!p.evaluate(&idx, "us.i.posthog.com").is_blocked());
        p.blocklist.insert("evil.example".into());
        assert!(p.evaluate(&idx, "x.evil.example").is_blocked());
        p.disabled_categories.insert(Category::Custom);
        assert!(p.evaluate(&idx, "x.evil.example").is_blocked(), "custom list ignores the pseudo-category");
        p.level = BlockLevel::Off;
        assert!(p.evaluate(&idx, "x.evil.example").is_blocked(), "custom list survives level Off");
        assert!(!p.evaluate(&idx, "routify-file-proxy-sg.oss-ap-southeast-1.aliyuncs.com").is_blocked());
    }

    #[test]
    fn plan_skips_infrastructure_but_keeps_user_lists() {
        let idx = RuleIndex::new(RuleSet {
            rules: vec![
                Rule {
                    pattern: "time.google.com".into(),
                    kind: MatchKind::Exact,
                    level: BlockLevel::Essential,
                    category: Category::Telemetry,
                    reason: "t".into(),
                    reference: None,
                },
                Rule {
                    pattern: "posthog.com".into(),
                    kind: MatchKind::Suffix,
                    level: BlockLevel::Essential,
                    category: Category::Telemetry,
                    reason: "t".into(),
                    reference: None,
                },
            ],
            ip_rules: vec![],
        });
        let mut p = pol(BlockLevel::Balanced);
        let plan = p.plan(&idx);
        assert!(plan.hosts.contains("posthog.com"));
        assert!(!plan.hosts.contains("time.google.com"));
        p.blocklist.insert("time.google.com".into());
        assert!(p.plan(&idx).hosts.contains("time.google.com"), "user blocklist still applies");
    }

    #[test]
    fn custom_rules_apply_to_infrastructure_hosts() {
        let builtin = RuleIndex::new(RuleSet {
            rules: vec![Rule {
                pattern: "time.google.com".into(),
                kind: MatchKind::Exact,
                level: BlockLevel::Essential,
                category: Category::Telemetry,
                reason: "built-in".into(),
                reference: None,
            }],
            ip_rules: vec![],
        });
        let custom = RuleIndex::new(RuleSet {
            rules: vec![
                Rule {
                    pattern: "time.google.com".into(),
                    kind: MatchKind::Exact,
                    level: BlockLevel::Essential,
                    category: Category::Telemetry,
                    reason: "built-in".into(),
                    reference: None,
                },
                Rule {
                    pattern: "time.google.com".into(),
                    kind: MatchKind::Exact,
                    level: BlockLevel::Essential,
                    category: Category::Custom,
                    reason: "user list".into(),
                    reference: None,
                },
            ],
            ip_rules: vec![],
        });
        let p = pol(BlockLevel::Balanced);
        assert_eq!(p.evaluate(&builtin, "time.google.com"), Verdict::Allowed);
        assert!(!p.plan(&builtin).hosts.contains("time.google.com"));
        assert!(p.evaluate(&custom, "time.google.com").is_blocked());
        assert!(p.plan(&custom).hosts.contains("time.google.com"));
    }

    #[test]
    fn custom_rules_stay_active_at_level_off() {
        let idx = RuleIndex::new(RuleSet {
            rules: vec![Rule {
                pattern: "custom.example".into(),
                kind: MatchKind::Suffix,
                level: BlockLevel::Essential,
                category: Category::Custom,
                reason: "user list".into(),
                reference: None,
            }],
            ip_rules: vec![],
        });
        let mut p = pol(BlockLevel::Off);
        p.disabled_categories.insert(Category::Custom);
        assert!(p.rule_active(BlockLevel::Essential, Category::Custom));
        assert!(p.evaluate(&idx, "x.custom.example").is_blocked());
        assert!(p.plan(&idx).hosts.contains("custom.example"));
    }

    #[test]
    fn plan_contents() {
        let idx = index();
        let plan = pol(BlockLevel::Balanced).plan(&idx);
        assert!(plan.hosts.contains("posthog.com"));
        assert!(plan.patterns_not_representable.contains("oss-*.aliyuncs.com"));
        assert!(!plan.hosts.contains("aliyuncs.com"));
        assert!(plan.ips.contains("169.254.169.254/32"));
        let off = Policy { enabled: false, ..Policy::default() };
        assert!(off.plan(&idx).is_empty());
    }
}

/// Hosts (and their subdomains) the built-in rules must never block.
pub const INFRASTRUCTURE: &[&str] = &[
    // Time sync
    "time.google.com",
    "time1.google.com",
    "time2.google.com",
    "time3.google.com",
    "time4.google.com",
    "time.windows.com",
    "time.apple.com",
    "time.cloudflare.com",
    "time.aws.com",
    "pool.ntp.org",
    "ntp.org",
    // Connectivity / captive-portal probes
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "captive.apple.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "nmcheck.gnome.org",
    "networkcheck.kde.org",
    "detectportal.firefox.com",
    // Certificate validation (OCSP / CRL / CA repositories)
    "pki.goog",
    "amazontrust.com",
    "digicert.com",
    "letsencrypt.org",
    "lencr.org",
    "sectigo.com",
    "usertrust.com",
    "globalsign.com",
    "entrust.net",
    "identrust.com",
    "crl.microsoft.com",
    "mscrl.microsoft.com",
    "oneocsp.microsoft.com",
    "crl.apple.com",
    "valid.apple.com",
    "ocsp.apple.com",
    "ocsp2.apple.com",
    "ocsp.comodoca.com",
    "crl.comodoca.com",
    "ocsp.comodoca4.com",
    "ocsp.godaddy.com",
    "crl.godaddy.com",
    "ocsp.verisign.com",
    "crl.verisign.net",
    "ocsp.thawte.com",
    "ocsp.geotrust.com",
    // OS updates and push
    "windowsupdate.com",
    "update.microsoft.com",
    "delivery.mp.microsoft.com",
    "swscan.apple.com",
    "swcdn.apple.com",
    "mesu.apple.com",
    "push.apple.com",
];

/// Is `host` (already normalised) OS infrastructure that must stay reachable?
///
/// Certificate hosts are listed explicitly: a generic `ocsp*`/`crl*` label
/// match would also exempt tracker hosts such as `ocsp.posthog.com`.
pub fn is_infrastructure(host: &str) -> bool {
    INFRASTRUCTURE.iter().any(|d| host == *d || host.strip_suffix(d).is_some_and(|p| p.ends_with('.')))
}

#[cfg(test)]
mod infra_tests {
    use super::*;

    #[test]
    fn infrastructure_is_recognised() {
        assert!(is_infrastructure("time.google.com"));
        assert!(is_infrastructure("ocsp.digicert.com"));
        assert!(is_infrastructure("ocsp2.apple.com"));
        assert!(is_infrastructure("x.pki.goog"));
        assert!(!is_infrastructure("google.com"));
        assert!(!is_infrastructure("notpki.goog"));
    }

    #[test]
    fn generic_ocsp_or_crl_labels_are_not_exempt() {
        // Regression: any host whose first label starts with "ocsp"/"crl" used to bypass blocking.
        assert!(!is_infrastructure("ocsp.posthog.com"));
        assert!(!is_infrastructure("crl-x.posthog.com"));
        assert!(!is_infrastructure("ocsp.tracker.example"));
        assert!(is_infrastructure("ocsp.digicert.com"));
        assert!(is_infrastructure("ocsp2.apple.com"));
        assert!(is_infrastructure("ocsp.sectigo.com"));
    }
}
