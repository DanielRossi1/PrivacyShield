//! Rule-source adapters.

use privacyshield_core::domain::{
    validate_pattern, validate_rule_pattern, BlockLevel, Category, MatchKind, Rule, RuleSet,
};
use privacyshield_core::ports::{PortError, PortResult, RuleSource};
use std::path::PathBuf;

/// The curated list compiled into the binary (`data/rules.toml`).
pub const EMBEDDED_RULES: &str = include_str!("../../../data/rules.toml");

fn valid_cidr(cidr: &str) -> bool {
    let (ip, prefix) = match cidr.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (cidr, None),
    };
    let Ok(addr) = ip.parse::<std::net::IpAddr>() else { return false };
    let max = if addr.is_ipv4() { 32 } else { 128 };
    match prefix {
        None => true,
        Some(p) => !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u8>().is_ok_and(|n| n <= max),
    }
}

pub fn parse_rules_toml(text: &str) -> PortResult<RuleSet> {
    let set: RuleSet = toml::from_str(text).map_err(|e| PortError(format!("invalid rules file: {e}")))?;
    for r in &set.rules {
        validate_rule_pattern(&r.pattern)
            .map_err(|e| PortError(format!("invalid rule pattern '{}': {e}", r.pattern)))?;
    }
    for r in &set.ip_rules {
        if !valid_cidr(&r.cidr) {
            return Err(PortError(format!("invalid IP rule '{}'", r.cidr)));
        }
    }
    Ok(set)
}

pub struct EmbeddedRules;

impl RuleSource for EmbeddedRules {
    fn name(&self) -> String {
        "built-in".into()
    }
    fn load(&self) -> PortResult<RuleSet> {
        parse_rules_toml(EMBEDDED_RULES)
    }
}

/// Parses a hosts file / plain domain list into hostnames.
/// Accepts `0.0.0.0 host`, `127.0.0.1 host a b`, `host`, `||host^` (adblock) and comments.
pub fn parse_host_list(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('[') {
            continue;
        }
        let line = line.trim_start_matches("||").trim_end_matches('^');
        let mut parts = line.split_whitespace();
        let first = parts.next().unwrap_or("");
        let is_ip = first.parse::<std::net::IpAddr>().is_ok();
        let hosts: Vec<&str> = if is_ip { parts.collect() } else { vec![first] };
        for h in hosts {
            if matches!(h, "localhost" | "localhost.localdomain" | "local" | "broadcasthost" | "0.0.0.0") {
                continue;
            }
            if let Ok(h) = validate_pattern(h) {
                out.push(h);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// A directory of user-provided lists (`*.txt`, `*.hosts`, `*.list`) and
/// rule files (`*.toml`, same schema as the built-in list).
/// Plain lists become `custom` rules active from level Essential.
pub struct ListDirectory {
    pub dir: PathBuf,
}

impl ListDirectory {
    fn load_dir(&self) -> (RuleSet, Vec<String>) {
        let mut set = RuleSet::default();
        let mut errors = Vec::new();
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (set, errors),
            Err(e) => {
                errors.push(format!("{}: {e}", self.dir.display()));
                return (set, errors);
            }
        };
        let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();
        for path in paths {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
            let fname = path.file_name().and_then(|f| f.to_str()).unwrap_or("list").to_string();
            match ext.as_str() {
                "toml" => {
                    let text = match std::fs::read_to_string(&path) {
                        Ok(t) => t,
                        Err(e) => {
                            errors.push(format!("{fname}: {e}"));
                            continue;
                        }
                    };
                    match parse_rules_toml(&text) {
                        Ok(rs) => set.extend(rs),
                        Err(e) => errors.push(format!("{fname}: {}", e.0)),
                    }
                }
                "txt" | "hosts" | "list" => {
                    let text = match std::fs::read_to_string(&path) {
                        Ok(t) => t,
                        Err(e) => {
                            errors.push(format!("{fname}: {e}"));
                            continue;
                        }
                    };
                    set.rules.extend(parse_host_list(&text).into_iter().map(|h| Rule {
                        pattern: h,
                        kind: MatchKind::Suffix,
                        level: BlockLevel::Essential,
                        category: Category::Custom,
                        reason: format!("user list {fname}"),
                        reference: None,
                    }));
                }
                _ => {}
            }
        }
        (set, errors)
    }
}

impl RuleSource for ListDirectory {
    fn name(&self) -> String {
        format!("lists in {}", self.dir.display())
    }
    fn load(&self) -> PortResult<RuleSet> {
        let (set, errors) = self.load_dir();
        if errors.is_empty() {
            Ok(set)
        } else {
            Err(PortError(errors.join(". ")))
        }
    }
    fn load_with_errors(&self) -> (PortResult<RuleSet>, Vec<String>) {
        let (set, errors) = self.load_dir();
        (Ok(set), errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use privacyshield_core::domain::RuleIndex;

    #[test]
    fn embedded_rules_parse_and_are_sane() {
        let set = EmbeddedRules.load().expect("embedded rules must parse");
        assert!(set.rules.len() > 150, "got {}", set.rules.len());
        assert!(!set.ip_rules.is_empty());
        for r in &set.rules {
            assert!(r.level != BlockLevel::Off, "{} has level 0", r.pattern);
            assert!(!r.reason.is_empty(), "{} has no reason", r.pattern);
            if r.kind == MatchKind::Glob {
                assert!(r.pattern.contains('*'), "{} glob without *", r.pattern);
            } else {
                validate_pattern(&r.pattern).unwrap_or_else(|e| panic!("{e}"));
                assert!(!r.pattern.contains('*'), "{} has * but kind {:?}", r.pattern, r.kind);
            }
        }
        let mut seen = std::collections::HashSet::new();
        for r in &set.rules {
            assert!(seen.insert((&r.pattern, r.kind)), "duplicate rule {}", r.pattern);
        }
        let idx = RuleIndex::new(set);
        assert!(!idx.matches("routify-file-proxy-sg.oss-ap-southeast-1.aliyuncs.com").is_empty());
        assert!(!idx.matches("sanmaohe.oss-cn-beijing.aliyuncs.com").is_empty());
        assert!(!idx.matches("abc.m.pipedream.net").is_empty());
        assert!(!idx.matches("bucket.s3.eu-west-1.amazonaws.com").is_empty());
        assert!(idx.matches("example.org").is_empty());
    }

    #[test]
    fn host_list_formats() {
        let text = "# c\n0.0.0.0 a.com\n127.0.0.1 localhost\n127.0.0.1 b.com c.com # x\nd.com\n||e.com^\n! adblock comment\nbad!host\n";
        assert_eq!(parse_host_list(text), ["a.com", "b.com", "c.com", "d.com", "e.com"]);
    }

    #[test]
    fn list_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("my.txt"), "x.example\n").unwrap();
        std::fs::write(dir.path().join("ignored.bin"), "y.example\n").unwrap();
        let set = ListDirectory { dir: dir.path().into() }.load().unwrap();
        assert_eq!(set.rules.len(), 1);
        assert_eq!(set.rules[0].category, Category::Custom);
        let missing = ListDirectory { dir: dir.path().join("nope") }.load().unwrap();
        assert!(missing.rules.is_empty());
    }

    #[test]
    fn list_directory_keeps_valid_files_when_one_is_bad() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a-good.txt"), "good.example\n").unwrap();
        std::fs::write(dir.path().join("b-bad.toml"), "this is not toml").unwrap();
        std::fs::write(
            dir.path().join("c-bad-cidr.toml"),
            "[[ip_rules]]\ncidr = \"1.2.3.4/99\"\nlevel = 1\ncategory = \"telemetry\"\nreason = \"x\"\n",
        )
        .unwrap();
        let src = ListDirectory { dir: dir.path().into() };
        let (set, errors) = src.load_with_errors();
        let set = set.unwrap();
        assert_eq!(set.rules.len(), 1);
        assert_eq!(errors.len(), 2);
        assert!(errors.iter().any(|e| e.contains("b-bad.toml")));
        assert!(src.load().is_err());
    }

    #[test]
    fn toml_rules_reject_injection_patterns() {
        let bad = "[[rules]]\npattern = \"evil.com\\n0.0.0.0 injected\"\nlevel = 1\ncategory = \"telemetry\"\nreason = \"x\"\n";
        assert!(parse_rules_toml(bad).is_err());
        let ok = "[[rules]]\npattern = \"oss-*.aliyuncs.com\"\nkind = \"glob\"\nlevel = 2\ncategory = \"cloud_storage\"\nreason = \"x\"\n";
        assert!(parse_rules_toml(ok).is_ok());
    }
}

#[cfg(test)]
mod certificate_host_tests {
    use super::*;
    use privacyshield_core::domain::{BlockLevel, Policy, RuleIndex};

    fn built_in() -> RuleIndex {
        RuleIndex::new(EmbeddedRules.load().expect("built-in rules parse"))
    }

    #[test]
    fn certificate_checks_stay_reachable_at_strictest_level() {
        // Regression: a generic "ocsp*"/"crl*" exemption let tracker hosts through,
        // and the built-in rules must not block real certificate hosts.
        let index = built_in();
        let strict = Policy { level: BlockLevel::Paranoid, ..Policy::default() };
        for host in [
            "ocsp.digicert.com",
            "crl3.digicert.com",
            "ocsp2.apple.com",
            "ocsp.apple.com",
            "ocsp.sectigo.com",
            "ocsp.pki.goog",
            "ocsp.int-x3.letsencrypt.org",
            "ocsp.godaddy.com",
            "oneocsp.microsoft.com",
            "crl.microsoft.com",
        ] {
            assert!(!strict.evaluate(&index, host).is_blocked(), "{host} must stay reachable");
        }
    }

    #[test]
    fn ocsp_and_crl_labels_on_trackers_are_blocked() {
        let index = built_in();
        let strict = Policy { level: BlockLevel::Paranoid, ..Policy::default() };
        assert!(strict.evaluate(&index, "ocsp.posthog.com").is_blocked());
        assert!(strict.evaluate(&index, "crl-x.posthog.com").is_blocked());
    }
}
