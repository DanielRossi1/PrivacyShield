//! Infrastructure configuration (where to listen, which enforcers to use).
//! The *policy* (what to block) is stored separately by the core.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub dns: DnsSection,
    pub enforcers: EnforcerSection,
    pub control: ControlSection,
    pub ui: UiSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsSection {
    /// Run the DNS filter (needed for wildcard rules and live statistics).
    pub enabled: bool,
    pub listen: SocketAddr,
    /// Upstream resolvers for allowed queries. Defaults: Quad9 (no logging, malware filtering).
    pub upstreams: Vec<SocketAddr>,
    /// Service only: capture all DNS traffic of the machine into the filter
    /// (Linux nftables), so the system resolver needs no manual setup.
    pub capture: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EnforcerSection {
    /// Mirror active rules into the system hosts file (works even if apps bypass our DNS).
    pub hosts_file: bool,
    /// Block literal IPs (cloud metadata endpoints) with nftables / netsh / pf.
    pub firewall: bool,
    /// Optional override of the hosts file path.
    pub hosts_path: Option<PathBuf>,
    /// Remove hosts/firewall entries when the engine stops.
    pub clear_on_exit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlSection {
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSection {
    /// Show the mini widget when the main window is minimised or in the background.
    pub mini_on_minimize: bool,
    /// Keep the mini widget above other windows.
    pub always_on_top: bool,
    /// Mini widget opacity 0.4–1.0.
    pub opacity: f32,
    /// Last position of the mini widget (screen points).
    pub mini_pos: Option<[f32; 2]>,
    /// Start with the main window minimised (only the mini widget visible).
    pub start_minimized: bool,
}

impl Default for DnsSection {
    fn default() -> Self {
        DnsSection {
            enabled: true,
            listen: "127.0.0.1:53".parse().expect("static addr"),
            upstreams: vec!["9.9.9.9:53".parse().expect("static"), "149.112.112.112:53".parse().expect("static")],
            capture: true,
        }
    }
}

impl Default for EnforcerSection {
    fn default() -> Self {
        EnforcerSection { hosts_file: true, firewall: true, hosts_path: None, clear_on_exit: false }
    }
}

impl Default for ControlSection {
    fn default() -> Self {
        ControlSection { port: privacyshield_adapters::control::DEFAULT_CONTROL_PORT }
    }
}

impl Default for UiSection {
    fn default() -> Self {
        UiSection { mini_on_minimize: true, always_on_top: true, opacity: 0.95, mini_pos: None, start_minimized: false }
    }
}

impl AppConfig {
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        privacyshield_adapters::store::atomic_write(path, text.as_bytes()).map_err(|e| e.to_string())
    }

    pub fn control_addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.control.port))
    }
}

/// Filesystem layout. `system` is used by the background service (root/SYSTEM),
/// `user` by the overlay when no service is running.
#[derive(Debug, Clone)]
pub struct Paths {
    pub config_file: PathBuf,
    pub policy_file: PathBuf,
    pub lists_dir: PathBuf,
    pub token_file: PathBuf,
    /// Service only, readable by root/SYSTEM alone: authorises changes that
    /// weaken protection (tamper protection against user-level software).
    pub admin_token_file: PathBuf,
}

impl Paths {
    pub fn from_dir(dir: &Path) -> Self {
        Paths {
            config_file: dir.join("config.toml"),
            policy_file: dir.join("policy.json"),
            lists_dir: dir.join("lists"),
            token_file: dir.join("control.token"),
            admin_token_file: dir.join("admin.token"),
        }
    }

    pub fn system_dir() -> PathBuf {
        // Test hook (e.g. integration tests in a network namespace).
        if let Some(d) = std::env::var_os("PRIVACYSHIELD_SYSTEM_DIR") {
            return PathBuf::from(d);
        }
        if cfg!(windows) {
            PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into()))
                .join("PrivacyShield")
        } else if cfg!(target_os = "macos") {
            PathBuf::from("/Library/Application Support/PrivacyShield")
        } else {
            PathBuf::from("/etc/privacyshield")
        }
    }

    pub fn user_dir() -> PathBuf {
        directories::ProjectDirs::from("dev", "PrivacyShield", "privacyshield")
            .map(|d| d.config_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from(".privacyshield"))
    }

    pub fn system() -> Self {
        Self::from_dir(&Self::system_dir())
    }

    pub fn user() -> Self {
        Self::from_dir(&Self::user_dir())
    }

    /// Tokens clients try: the service's (readable when it was given to this
    /// user at install time), then the user's own daemon's.
    pub fn client_token_candidates() -> Vec<PathBuf> {
        // The admin token is only readable when running elevated (sudo/pkexec).
        vec![Self::system().admin_token_file, Self::system().token_file, Self::user().token_file]
    }
}

/// A fresh, empty directory for a test (under `$TMPDIR`).
#[cfg(test)]
pub fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("privacyshield-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create test dir");
    dir
}
