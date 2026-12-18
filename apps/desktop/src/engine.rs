//! Composition root: wires adapters into the core and starts driving adapters.

use crate::config::{AppConfig, Paths};
use privacyshield_adapters::control::{load_or_create_token, ControlServer};
use privacyshield_adapters::dns::{DnsConfig, DnsServer};
use privacyshield_adapters::enforce::{FirewallEnforcer, HostsFileEnforcer};
use privacyshield_adapters::redirect::DnsRedirect;
use privacyshield_adapters::rules::{EmbeddedRules, ListDirectory};
use privacyshield_adapters::store::JsonPolicyStore;
use privacyshield_core::{Shield, ShieldControl, SystemClock};
use std::sync::Arc;

pub struct Engine {
    pub shield: Arc<Shield>,
    dns: Option<DnsServer>,
    control: Option<ControlServer>,
    captured: bool,
    clear_on_exit: bool,
}

/// What a given composition root wants from the engine.
pub struct EngineOptions {
    /// Give the control token to this uid (service mode, unix).
    pub token_owner: Option<u32>,
    /// Capture all system DNS traffic (only the long-running service does this:
    /// if the process died without cleanup, DNS would stop working).
    pub capture_dns: bool,
    /// Expose the control socket (CLI / desktop clients).
    pub control: bool,
    /// Tamper protection: changes that weaken protection need the admin
    /// token (root-only file) instead of the user's control token.
    pub tamper_protection: bool,
}

/// Frontend label prefixes the desktop UI keys on.
pub const FRONTEND_DNS_ON: &str = "DNS filter on";
pub const FRONTEND_CAPTURE_ON: &str = "DNS capture on";
pub const FRONTEND_TAMPER_ON: &str = "tamper protection on: weakening changes need administrator approval";

impl Engine {
    pub fn start(cfg: &AppConfig, paths: &Paths, opts: EngineOptions) -> Engine {
        let mut b = Shield::builder(Arc::new(SystemClock))
            .source(EmbeddedRules)
            .source(ListDirectory { dir: paths.lists_dir.clone() })
            .store(JsonPolicyStore::new(&paths.policy_file));
        if cfg.enforcers.hosts_file {
            let e = match &cfg.enforcers.hosts_path {
                Some(p) => HostsFileEnforcer { path: p.clone() },
                None => HostsFileEnforcer::default(),
            };
            b = b.enforcer(e);
        }
        if cfg.enforcers.firewall {
            b = b.enforcer(FirewallEnforcer);
        }
        let shield = Arc::new(b.build());
        let mut warnings = Vec::new();

        let dns = if cfg.dns.enabled {
            match DnsServer::start(
                shield.clone(),
                DnsConfig { listen: cfg.dns.listen, upstreams: cfg.dns.upstreams.clone() },
            ) {
                Ok(s) => {
                    shield.register_frontend(format!("{FRONTEND_DNS_ON} {} (udp+tcp)", s.local_addr));
                    Some(s)
                }
                Err(e) => {
                    let w = format!(
                        "DNS filter could not bind {}: {e}. Run the service as admin/root or change [dns].listen",
                        cfg.dns.listen
                    );
                    shield.register_frontend(format!("DNS filter OFF — {w}"));
                    warnings.push(w);
                    None
                }
            }
        } else {
            None
        };

        let mut captured = false;
        if let Some(d) = dns.as_ref().filter(|_| opts.capture_dns && cfg.dns.capture && DnsRedirect::supported()) {
            match DnsRedirect::enable(d.local_addr.port()) {
                Ok(()) => {
                    captured = true;
                    shield.register_frontend(format!(
                        "{FRONTEND_CAPTURE_ON}: all system DNS traffic goes through the filter"
                    ));
                }
                Err(e) => {
                    shield.register_frontend(format!("DNS capture OFF — {e}"));
                    warnings.push(format!("DNS capture: {e}"));
                }
            }
        }

        let control = if !opts.control {
            None
        } else {
            match load_or_create_token(&paths.token_file, opts.token_owner) {
                Ok(token) => {
                    let admin = if opts.tamper_protection {
                        match load_or_create_token(&paths.admin_token_file, None) {
                            Ok(t) => {
                                shield.register_frontend(FRONTEND_TAMPER_ON.to_string());
                                Some(t)
                            }
                            Err(e) => {
                                warnings.push(format!("admin token {}: {e}", paths.admin_token_file.display()));
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let ctl: Arc<dyn ShieldControl> = shield.clone();
                    match ControlServer::start(ctl, cfg.control_addr(), token, admin) {
                        Ok(c) => {
                            shield.register_frontend(format!("control socket on {}", c.addr));
                            Some(c)
                        }
                        Err(e) => {
                            warnings.push(format!("control socket {}: {e}", cfg.control_addr()));
                            None
                        }
                    }
                }
                Err(e) => {
                    warnings.push(format!("token file {}: {e}", paths.token_file.display()));
                    None
                }
            }
        };
        for w in &warnings {
            log::warn!("{w}");
        }
        Engine { shield, dns, control, captured, clear_on_exit: cfg.enforcers.clear_on_exit }
    }

    pub fn has_control(&self) -> bool {
        self.control.is_some()
    }

    pub fn stop(self) {
        // Release the DNS capture before the filter goes away, or the machine loses DNS.
        if self.captured {
            if let Err(e) = DnsRedirect::disable() {
                log::warn!("DNS capture cleanup: {e}");
            }
        }
        if let Some(d) = self.dns {
            d.stop();
        }
        if let Some(c) = self.control {
            c.stop();
        }
        if self.clear_on_exit {
            for e in self.shield.clear_enforcers() {
                log::warn!("{e}");
            }
        }
    }
}
