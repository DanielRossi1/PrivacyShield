//! Enforcer adapters: OS mechanisms that apply an [`EnforcementPlan`].

use privacyshield_core::domain::EnforcementPlan;
use privacyshield_core::ports::{Enforcer, PortError, PortResult};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const BEGIN: &str = "# >>> PrivacyShield >>> (managed block, do not edit)";
const END: &str = "# <<< PrivacyShield <<<";

/// Writes a managed section into the system hosts file.
/// Exact hostnames only (hosts files have no wildcards). Requires admin/root.
pub struct HostsFileEnforcer {
    pub path: PathBuf,
}

impl Default for HostsFileEnforcer {
    fn default() -> Self {
        HostsFileEnforcer { path: default_hosts_path() }
    }
}

pub fn default_hosts_path() -> PathBuf {
    if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        PathBuf::from(root).join(r"System32\drivers\etc\hosts")
    } else {
        PathBuf::from("/etc/hosts")
    }
}

/// Removes the managed block from `content`.
pub fn strip_managed(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut inside = false;
    for line in content.lines() {
        if line.trim_end() == BEGIN {
            inside = true;
            continue;
        }
        if inside {
            if line.trim_end() == END {
                inside = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    let trimmed = out.trim_end_matches('\n').len();
    out.truncate(trimmed);
    if trimmed > 0 {
        out.push('\n');
    }
    out
}

pub fn render_managed(content: &str, plan: &EnforcementPlan) -> String {
    let mut out = strip_managed(content);
    if plan.hosts.is_empty() {
        return out;
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(BEGIN);
    out.push('\n');
    for h in &plan.hosts {
        out.push_str(&format!("0.0.0.0 {h}\n:: {h}\n"));
    }
    out.push_str(END);
    out.push('\n');
    out
}

impl HostsFileEnforcer {
    fn read(&self) -> PortResult<String> {
        match std::fs::read_to_string(&self.path) {
            Ok(content) => Ok(content),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) => Err(PortError(format!("cannot read {} ({e}). Run as administrator/root", self.path.display()))),
        }
    }

    fn write(&self, old: &str, new: String) -> PortResult<()> {
        if old == new {
            return Ok(());
        }
        // Write in place (not rename): keeps owner/ACL/SELinux label of the hosts file.
        std::fs::write(&self.path, new)
            .map_err(|e| PortError(format!("cannot write {} ({e}). Run as administrator/root", self.path.display())))?;
        flush_dns_cache();
        Ok(())
    }
}

impl Enforcer for HostsFileEnforcer {
    fn name(&self) -> String {
        format!("hosts file ({})", self.path.display())
    }
    fn apply(&self, plan: &EnforcementPlan) -> PortResult<()> {
        let old = self.read()?;
        let new = render_managed(&old, plan);
        self.write(&old, new)
    }
    fn clear(&self) -> PortResult<()> {
        let old = self.read()?;
        let new = strip_managed(&old);
        self.write(&old, new)
    }
}

pub(crate) fn run(cmd: &str, args: &[&str], stdin: Option<&str>) -> PortResult<()> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| PortError(format!("{cmd}: {e}")))?;
    if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(input.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(PortError(format!("{cmd} failed: {}", String::from_utf8_lossy(&out.stderr).trim())))
    }
}

/// Best-effort flush of the OS resolver cache after hosts changes.
pub fn flush_dns_cache() {
    let _ = if cfg!(windows) {
        run("ipconfig", &["/flushdns"], None)
    } else if cfg!(target_os = "macos") {
        run("dscacheutil", &["-flushcache"], None).and_then(|_| run("killall", &["-HUP", "mDNSResponder"], None))
    } else {
        run("resolvectl", &["--no-ask-password", "flush-caches"], None)
    };
}

/// Blocks literal IPs (cloud metadata etc.) with the native firewall:
/// nftables on Linux, `netsh advfirewall` on Windows, a pf anchor on macOS.
///
/// Remembers the IP set it last applied successfully, so policy changes that
/// leave the IP rules alone do not spawn the firewall tool again.
#[derive(Default)]
pub struct FirewallEnforcer {
    applied: std::sync::Mutex<Option<String>>,
}

/// Canonical key of the rules an IP set produces (the set is ordered).
fn ip_key(plan: &EnforcementPlan) -> String {
    plan.ips.iter().map(String::as_str).collect::<Vec<_>>().join(",")
}

impl FirewallEnforcer {
    /// Applies the rules unless `key` equals the last successful apply.
    /// Any failure, and any clear, forget that state so the next apply runs.
    fn apply_keyed(&self, key: String, run: impl FnOnce() -> PortResult<()>) -> PortResult<()> {
        let mut applied = self.applied.lock().unwrap_or_else(|e| e.into_inner());
        if applied.as_deref() == Some(key.as_str()) {
            return Ok(());
        }
        *applied = None;
        run()?;
        *applied = Some(key);
        Ok(())
    }

    fn clear_keyed(&self, run: impl FnOnce() -> PortResult<()>) -> PortResult<()> {
        let mut applied = self.applied.lock().unwrap_or_else(|e| e.into_inner());
        *applied = None;
        run()
    }
}

const NFT_TABLE: &str = "privacyshield";
const WIN_RULE: &str = "PrivacyShield-IP-block";
const PF_ANCHOR: &str = "com.apple/privacyshield";

pub fn nft_script(plan: &EnforcementPlan) -> String {
    let (v4, v6): (Vec<&str>, Vec<&str>) = plan.ips.iter().map(String::as_str).partition(|ip| !ip.contains(':'));
    let mut s = format!("table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\n");
    if v4.is_empty() && v6.is_empty() {
        return s;
    }
    s.push_str(&format!(
        "table inet {NFT_TABLE} {{\n  chain output {{\n    type filter hook output priority 0; policy accept;\n"
    ));
    if !v4.is_empty() {
        s.push_str(&format!("    ip daddr {{ {} }} counter reject\n", v4.join(", ")));
    }
    if !v6.is_empty() {
        s.push_str(&format!("    ip6 daddr {{ {} }} counter reject\n", v6.join(", ")));
    }
    s.push_str("  }\n}\n");
    s
}

impl Enforcer for FirewallEnforcer {
    fn name(&self) -> String {
        "firewall (IP rules)".into()
    }

    fn apply(&self, plan: &EnforcementPlan) -> PortResult<()> {
        if plan.ips.is_empty() {
            return self.clear();
        }
        self.apply_keyed(ip_key(plan), || apply_rules(plan))
    }

    fn clear(&self) -> PortResult<()> {
        self.clear_keyed(clear_rules)
    }
}

fn apply_rules(plan: &EnforcementPlan) -> PortResult<()> {
    let ips: Vec<&str> = plan.ips.iter().map(String::as_str).collect();
    if cfg!(target_os = "linux") {
        run("nft", &["-f", "-"], Some(&nft_script(plan)))
    } else if cfg!(windows) {
        let _ = run("netsh", &["advfirewall", "firewall", "delete", "rule", &format!("name={WIN_RULE}")], None);
        run(
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={WIN_RULE}"),
                "dir=out",
                "action=block",
                &format!("remoteip={}", ips.join(",")),
            ],
            None,
        )
    } else if cfg!(target_os = "macos") {
        let rules = format!("block drop out quick to {{ {} }}\n", ips.join(", "));
        run("pfctl", &["-a", PF_ANCHOR, "-f", "-"], Some(&rules))?;
        let _ = run("pfctl", &["-E"], None);
        Ok(())
    } else {
        Err(PortError("firewall enforcement not supported on this OS".into()))
    }
}

fn clear_rules() -> PortResult<()> {
    if cfg!(target_os = "linux") {
        run("nft", &["-f", "-"], Some(&nft_script(&EnforcementPlan::default())))
    } else if cfg!(windows) {
        let _ = run("netsh", &["advfirewall", "firewall", "delete", "rule", &format!("name={WIN_RULE}")], None);
        Ok(())
    } else if cfg!(target_os = "macos") {
        run("pfctl", &["-a", PF_ANCHOR, "-F", "all"], None)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(hosts: &[&str], ips: &[&str]) -> EnforcementPlan {
        EnforcementPlan {
            hosts: hosts.iter().map(|s| s.to_string()).collect(),
            ips: ips.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn hosts_managed_block_is_idempotent() {
        let orig = "127.0.0.1 localhost\n::1 localhost\n";
        let p = plan(&["a.com", "b.com"], &[]);
        let once = render_managed(orig, &p);
        assert!(once.contains("0.0.0.0 a.com\n:: a.com\n"));
        assert_eq!(render_managed(&once, &p), once);
        assert_eq!(strip_managed(&once).trim_end(), orig.trim_end());
        assert_eq!(render_managed(&once, &plan(&[], &[])).trim_end(), orig.trim_end());
    }

    #[test]
    fn hosts_enforcer_on_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, "127.0.0.1 localhost\n").unwrap();
        let e = HostsFileEnforcer { path: path.clone() };
        e.apply(&plan(&["x.com"], &[])).unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().contains("0.0.0.0 x.com"));
        e.clear().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "127.0.0.1 localhost\n");
    }

    #[test]
    fn hosts_enforcer_refuses_to_overwrite_unreadable_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        let original = vec![0xff, 0xfe, b'\n'];
        std::fs::write(&path, &original).unwrap();
        let e = HostsFileEnforcer { path: path.clone() };
        assert!(e.apply(&plan(&["x.com"], &[])).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original, "unreadable file must not be overwritten");
    }

    #[test]
    fn firewall_skips_unchanged_rules_only() {
        use std::cell::Cell;
        let fw = FirewallEnforcer::default();
        let runs = Cell::new(0);
        let ok = || -> PortResult<()> {
            runs.set(runs.get() + 1);
            Ok(())
        };
        let key = |ips: &[&str]| ip_key(&plan(&[], ips));
        let a = key(&["169.254.169.254/32"]);
        fw.apply_keyed(a.clone(), ok).unwrap();
        assert_eq!(runs.get(), 1, "first apply always runs");
        fw.apply_keyed(a.clone(), ok).unwrap();
        assert_eq!(runs.get(), 1, "identical rules are skipped");
        fw.apply_keyed(key(&["10.0.0.1/32"]), ok).unwrap();
        assert_eq!(runs.get(), 2, "changed rules run");
        fw.clear_keyed(ok).unwrap();
        assert_eq!(runs.get(), 3);
        fw.apply_keyed(key(&["10.0.0.1/32"]), ok).unwrap();
        assert_eq!(runs.get(), 4, "first apply after clear runs");
        let failing = || -> PortResult<()> { Err(PortError("nft: boom".into())) };
        fw.apply_keyed(key(&["10.0.0.2/32"]), failing).unwrap_err();
        fw.apply_keyed(key(&["10.0.0.2/32"]), ok).unwrap();
        assert_eq!(runs.get(), 5, "apply after an error runs again");
        assert_eq!(ip_key(&plan(&[], &["b", "a"])), ip_key(&plan(&[], &["a", "b"])), "order-independent key");
    }

    #[test]
    fn nft() {
        let s = nft_script(&plan(&[], &["169.254.169.254/32", "fd00:ec2::254/128"]));
        assert!(s.contains("ip daddr { 169.254.169.254/32 }"));
        assert!(s.contains("ip6 daddr { fd00:ec2::254/128 }"));
        assert!(!nft_script(&EnforcementPlan::default()).contains("chain"));
    }
}
