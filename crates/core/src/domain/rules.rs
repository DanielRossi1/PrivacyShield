//! Blocking rules and the index used to match hostnames against them.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;

/// How aggressive the shield is. Every rule declares the *lowest* level at
/// which it becomes active; higher levels include everything below them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BlockLevel {
    /// Nothing from the built-in lists is blocked (custom rules still apply).
    Off = 0,
    /// Known telemetry endpoints of AI tooling and documented incident hosts.
    Essential = 1,
    /// Adds AI-vendor clouds, observability SaaS that captures prompts, data-hungry analytics SDKs.
    #[default]
    Balanced = 2,
    /// Adds exfiltration sinks, tunnels, update / catalog phone-homes, whole vendor clouds.
    Strict = 3,
    /// Adds every cloud AI API, model hubs and generic object storage. Local-only, air-gap style.
    Paranoid = 4,
}

impl BlockLevel {
    pub const ALL: [BlockLevel; 5] =
        [BlockLevel::Off, BlockLevel::Essential, BlockLevel::Balanced, BlockLevel::Strict, BlockLevel::Paranoid];

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        Self::ALL.get(v as usize).copied()
    }

    pub fn label(self) -> &'static str {
        match self {
            BlockLevel::Off => "Off",
            BlockLevel::Essential => "Essential",
            BlockLevel::Balanced => "Balanced",
            BlockLevel::Strict => "Strict",
            BlockLevel::Paranoid => "Paranoid",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            BlockLevel::Off => "Built-in lists disabled; only your custom block list applies.",
            BlockLevel::Essential => "Telemetry of AI tools and hosts seen in documented incidents (e.g. Qwen 3.8).",
            BlockLevel::Balanced => "+ AI vendor clouds (CN/US), prompt-capturing observability SaaS, analytics SDKs.",
            BlockLevel::Strict => "+ exfiltration sinks, tunnels, update/catalog phone-homes, entire vendor clouds.",
            BlockLevel::Paranoid => "+ every cloud AI API, model hubs and object storage. May break downloads.",
        }
    }

    pub fn next(self) -> Self {
        Self::from_u8((self.as_u8() + 1) % 5).unwrap_or_default()
    }
}

/// Accepts either the name (`"strict"`) or the number (`3`).
impl<'de> Deserialize<'de> for BlockLevel {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            N(u8),
            S(String),
        }
        match Raw::deserialize(d)? {
            Raw::N(n) => {
                BlockLevel::from_u8(n).ok_or_else(|| serde::de::Error::custom(format!("level {n} out of range 0-4")))
            }
            Raw::S(s) => s.parse().map_err(serde::de::Error::custom),
        }
    }
}

impl fmt::Display for BlockLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl std::str::FromStr for BlockLevel {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim().to_ascii_lowercase();
        if let Ok(n) = s.parse::<u8>() {
            return Self::from_u8(n).ok_or_else(|| format!("level must be 0-4, got {n}"));
        }
        Self::ALL
            .into_iter()
            .find(|l| l.label().eq_ignore_ascii_case(&s))
            .ok_or_else(|| format!("unknown level '{s}' (off|essential|balanced|strict|paranoid)"))
    }
}

/// What kind of risk a rule addresses. Users can switch categories on/off
/// independently of the level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Usage statistics / product telemetry sent by AI apps, CLIs and runtimes.
    Telemetry,
    /// Generic analytics / tracking SDKs embedded in AI front-ends.
    Analytics,
    /// Crash / error reporting that may include prompts or file paths.
    CrashReporting,
    /// Hosts actually contacted (or attempted) by models in published research.
    DocumentedIncident,
    /// Infrastructure of AI vendors (cloud regions, internal domains, logging).
    VendorCloud,
    /// Hosted LLM inference APIs (a local setup should not need them).
    AiApi,
    /// Model hubs / registries (weights downloads, metadata pings).
    ModelHub,
    /// Version checks, catalog refreshes and other phone-homes.
    UpdateCheck,
    /// LLM tracing / observability SaaS that stores full prompts and outputs.
    Observability,
    /// Request catchers, paste sites, anonymous file drops, OAST/DNS-log services.
    ExfilSink,
    /// Reverse tunnels that can expose a local service or carry data out.
    Tunnel,
    /// Generic object storage endpoints (S3, OSS, COS, Blob...).
    CloudStorage,
    /// Cloud instance-metadata endpoints (credential theft reflex seen in Qwen agents).
    CloudMetadata,
    /// Encrypted DNS resolvers (DoH/DoT) that let software bypass the DNS filter.
    DnsBypass,
    /// Company-wide domains of AI companies (main sites, CDNs), beyond their AI endpoints.
    AiCompany,
    /// Entries imported or added by the user.
    Custom,
}

impl Category {
    pub const ALL: [Category; 16] = [
        Category::Telemetry,
        Category::Analytics,
        Category::CrashReporting,
        Category::DocumentedIncident,
        Category::VendorCloud,
        Category::AiApi,
        Category::ModelHub,
        Category::UpdateCheck,
        Category::Observability,
        Category::ExfilSink,
        Category::Tunnel,
        Category::CloudStorage,
        Category::CloudMetadata,
        Category::DnsBypass,
        Category::AiCompany,
        Category::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::Telemetry => "Telemetry",
            Category::Analytics => "Analytics",
            Category::CrashReporting => "Crash reporting",
            Category::DocumentedIncident => "Documented incidents",
            Category::VendorCloud => "AI vendor clouds",
            Category::AiApi => "Cloud AI APIs",
            Category::ModelHub => "Model hubs",
            Category::UpdateCheck => "Update checks",
            Category::Observability => "LLM observability",
            Category::ExfilSink => "Exfiltration sinks",
            Category::Tunnel => "Tunnels",
            Category::CloudStorage => "Object storage",
            Category::CloudMetadata => "Cloud metadata",
            Category::DnsBypass => "DNS bypass",
            Category::AiCompany => "AI companies",
            Category::Custom => "Custom",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Category::Telemetry => "telemetry",
            Category::Analytics => "analytics",
            Category::CrashReporting => "crash_reporting",
            Category::DocumentedIncident => "documented_incident",
            Category::VendorCloud => "vendor_cloud",
            Category::AiApi => "ai_api",
            Category::ModelHub => "model_hub",
            Category::UpdateCheck => "update_check",
            Category::Observability => "observability",
            Category::ExfilSink => "exfil_sink",
            Category::Tunnel => "tunnel",
            Category::CloudStorage => "cloud_storage",
            Category::CloudMetadata => "cloud_metadata",
            Category::DnsBypass => "dns_bypass",
            Category::AiCompany => "ai_company",
            Category::Custom => "custom",
        }
    }

    /// Relative severity of a blocked category, used to surface the "worst"
    /// blocks first in telemetry. Higher is more dangerous.
    pub fn risk_score(self) -> u8 {
        match self {
            Category::CloudMetadata => 100,
            Category::ExfilSink => 95,
            Category::DocumentedIncident => 90,
            Category::Tunnel => 80,
            Category::Observability => 75,
            Category::CrashReporting => 70,
            Category::DnsBypass => 65,
            Category::CloudStorage => 60,
            Category::Telemetry => 55,
            Category::Analytics => 50,
            Category::UpdateCheck => 45,
            Category::VendorCloud => 40,
            Category::Custom => 35,
            Category::AiApi => 30,
            Category::ModelHub => 20,
            Category::AiCompany => 10,
        }
    }

    /// Human-readable risk band matching [`Self::risk_score`].
    pub fn risk_label(self) -> &'static str {
        match self.risk_score() {
            s if s >= 90 => "Critical",
            s if s >= 65 => "High",
            s if s >= 35 => "Medium",
            _ => "Low",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl std::str::FromStr for Category {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        Category::ALL.into_iter().find(|c| c.key() == s).ok_or_else(|| format!("unknown category '{s}'"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    /// Only the exact hostname.
    Exact,
    /// The hostname and every subdomain of it.
    #[default]
    Suffix,
    /// Shell-style pattern where `*` matches any run of characters, e.g. `oss-*.aliyuncs.com`.
    /// Like `Suffix`, it is tested against the host and each of its parent domains.
    Glob,
}

/// A single hostname rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub pattern: String,
    #[serde(default)]
    pub kind: MatchKind,
    pub level: BlockLevel,
    pub category: Category,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

/// A rule on a literal IP address or CIDR (enforced by firewall adapters,
/// since DNS filtering cannot see connections to raw IPs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpRule {
    pub cidr: String,
    pub level: BlockLevel,
    pub category: Category,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSet {
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub ip_rules: Vec<IpRule>,
}

impl RuleSet {
    pub fn extend(&mut self, other: RuleSet) {
        self.rules.extend(other.rules);
        self.ip_rules.extend(other.ip_rules);
    }
}

/// Normalises a hostname: lowercase, no surrounding whitespace, no trailing dot.
pub fn normalize_host(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Validates a plain hostname; returns the normalised form.
fn validate_host(n: &str) -> Result<(), String> {
    if n.is_empty() || n.len() > 253 {
        return Err("hostname must be 1-253 characters".into());
    }
    if !n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')) {
        return Err(format!("'{n}' contains invalid characters"));
    }
    if n.starts_with('.') || n.contains("..") {
        return Err(format!("'{n}' is not a valid hostname"));
    }
    Ok(())
}

/// Validates a user-supplied hostname / suffix pattern; returns the normalised form.
/// A leading `*.` is accepted and stripped; any other wildcard is rejected.
pub fn validate_pattern(name: &str) -> Result<String, String> {
    let n = normalize_host(name);
    let n = n.strip_prefix("*.").unwrap_or(&n).to_string();
    validate_host(&n)?;
    Ok(n)
}

/// Validates a rule pattern from a rule source; glob patterns may contain `*`.
pub fn validate_rule_pattern(pattern: &str) -> Result<String, String> {
    let n = normalize_host(pattern);
    if n.is_empty() || n.len() > 253 {
        return Err("hostname pattern must be 1-253 characters".into());
    }
    if !n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*')) {
        return Err(format!("'{n}' contains invalid characters"));
    }
    if n.starts_with('.') || n.contains("..") {
        return Err(format!("'{n}' is not a valid host pattern"));
    }
    if n.chars().all(|c| c == '*') {
        return Err(format!("'{n}' would match every host"));
    }
    Ok(n)
}

/// Iterates over `name` and all its parent domains: `a.b.c` → `a.b.c`, `b.c`, `c`.
pub fn ancestors(name: &str) -> impl Iterator<Item = &str> {
    let mut next = Some(name);
    std::iter::from_fn(move || {
        let cur = next?;
        next = cur.find('.').map(|i| &cur[i + 1..]);
        Some(cur)
    })
}

/// `*` glob match (no `?`, no classes), linear-time backtracking.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] != b'*' && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// Pre-computed lookup structure over a [`RuleSet`].
#[derive(Debug, Clone, Default)]
pub struct RuleIndex {
    rules: Vec<Rule>,
    ip_rules: Vec<IpRule>,
    exact: HashMap<String, Vec<usize>>,
    suffix: HashMap<String, Vec<usize>>,
    globs: Vec<usize>,
}

impl RuleIndex {
    pub fn new(set: RuleSet) -> Self {
        let mut idx = RuleIndex { ip_rules: set.ip_rules, ..Default::default() };
        for mut rule in set.rules {
            rule.pattern = normalize_host(&rule.pattern);
            if rule.pattern.contains('*') {
                rule.kind = MatchKind::Glob;
            }
            let i = idx.rules.len();
            match rule.kind {
                MatchKind::Exact => idx.exact.entry(rule.pattern.clone()).or_default().push(i),
                MatchKind::Suffix => idx.suffix.entry(rule.pattern.clone()).or_default().push(i),
                MatchKind::Glob => idx.globs.push(i),
            }
            idx.rules.push(rule);
        }
        idx
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn ip_rules(&self) -> &[IpRule] {
        &self.ip_rules
    }

    /// All rules matching `host` (already normalised), most specific first.
    pub fn matches<'a>(&'a self, host: &str) -> Vec<&'a Rule> {
        let mut out = Vec::new();
        if let Some(ids) = self.exact.get(host) {
            out.extend(ids.iter().map(|&i| &self.rules[i]));
        }
        for anc in ancestors(host) {
            if let Some(ids) = self.suffix.get(anc) {
                out.extend(ids.iter().map(|&i| &self.rules[i]));
            }
        }
        out.extend(
            self.globs.iter().map(|&i| &self.rules[i]).filter(|r| ancestors(host).any(|a| glob_match(&r.pattern, a))),
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob() {
        assert!(glob_match("oss-*.aliyuncs.com", "oss-cn-beijing.aliyuncs.com"));
        assert!(glob_match("*.s3.*.amazonaws.com", "b.s3.eu-west-1.amazonaws.com"));
        assert!(!glob_match("oss-*.aliyuncs.com", "dashscope.aliyuncs.com"));
        assert!(glob_match("*", "anything"));
    }

    #[test]
    fn ancestor_walk() {
        let v: Vec<_> = ancestors("a.b.c").collect();
        assert_eq!(v, ["a.b.c", "b.c", "c"]);
    }

    #[test]
    fn level_parse() {
        assert_eq!("strict".parse::<BlockLevel>().unwrap(), BlockLevel::Strict);
        assert_eq!("4".parse::<BlockLevel>().unwrap(), BlockLevel::Paranoid);
        assert!("9".parse::<BlockLevel>().is_err());
        assert_eq!(BlockLevel::Paranoid.next(), BlockLevel::Off);
    }

    #[test]
    fn category_risk_ordering() {
        assert!(Category::CloudMetadata.risk_score() > Category::Telemetry.risk_score());
        assert!(Category::ExfilSink.risk_score() > Category::Analytics.risk_score());
        assert!(Category::AiCompany.risk_score() < Category::AiApi.risk_score());
        assert_eq!(Category::CloudMetadata.risk_label(), "Critical");
        assert_eq!(Category::Telemetry.risk_label(), "Medium");
        assert_eq!(Category::ModelHub.risk_label(), "Low");
        for a in Category::ALL {
            for b in Category::ALL {
                if a.risk_score() > b.risk_score() {
                    assert!(!matches!((a.risk_label(), b.risk_label()), ("Low", "High") | ("Medium", "Critical")));
                }
            }
        }
    }

    #[test]
    fn validate() {
        assert_eq!(validate_pattern("*.Example.COM.").unwrap(), "example.com");
        assert_eq!(validate_pattern("example.com").unwrap(), "example.com");
        assert!(validate_pattern("bad host").is_err());
        assert!(validate_pattern("").is_err());
        assert!(validate_pattern("bad*host.example").is_err());
        assert!(validate_pattern("*").is_err());
        assert_eq!(validate_rule_pattern("oss-*.aliyuncs.com").unwrap(), "oss-*.aliyuncs.com");
        assert!(validate_rule_pattern("*").is_err());
        assert!(validate_rule_pattern("bad\nhost").is_err());
    }
}
