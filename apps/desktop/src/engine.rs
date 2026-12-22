//! Composition root: wires adapters into the core and starts driving adapters.

use crate::config::{AppConfig, Paths};
use privacyshield_adapters::control::{load_or_create_token, ControlServer};
use privacyshield_adapters::dns::{DnsConfig, DnsServer};
use privacyshield_adapters::enforce::{FirewallEnforcer, HostsFileEnforcer};
use privacyshield_adapters::redirect::DnsRedirect;
use privacyshield_adapters::rules::{EmbeddedRules, ListDirectory};
use privacyshield_adapters::store::JsonPolicyStore;
use privacyshield_core::{Shield, ShieldControl, SystemClock};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// How often a DNS filter that failed to bind is tried again.
const DNS_RETRY_INTERVAL: Duration = Duration::from_secs(3);

pub struct Engine {
    pub shield: Arc<Shield>,
    dns: Arc<Mutex<DnsState>>,
    retry: Option<Retry>,
    control: Option<ControlServer>,
    clear_on_exit: bool,
}

/// The DNS filter and its system-wide capture, shared with the retry thread.
/// `captured` is only set while `server` is running.
#[derive(Default)]
struct DnsState {
    server: Option<DnsServer>,
    captured: bool,
}

struct Retry {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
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
const FRONTEND_DNS_OFF: &str = "DNS filter OFF";
const FRONTEND_CAPTURE_OFF: &str = "DNS capture OFF";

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
            b = b.enforcer(FirewallEnforcer::default());
        }
        let shield = Arc::new(b.build());
        let mut warnings = Vec::new();

        let want_capture = opts.capture_dns && cfg.dns.capture && DnsRedirect::supported();
        let dns = Arc::new(Mutex::new(DnsState::default()));
        let mut retry = None;
        if cfg.dns.enabled {
            let dns_cfg = DnsConfig { listen: cfg.dns.listen, upstreams: cfg.dns.upstreams.clone() };
            match DnsServer::start(shield.clone(), dns_cfg.clone()) {
                Ok(server) => {
                    let mut st = dns.lock().unwrap_or_else(|e| e.into_inner());
                    bring_up(&shield, &mut st, server, want_capture, &mut warnings);
                }
                Err(e) => {
                    let w = format!(
                        "DNS filter could not bind {}: {e}. Run the service as admin/root or change [dns].listen, retrying every {}s",
                        cfg.dns.listen,
                        DNS_RETRY_INTERVAL.as_secs()
                    );
                    shield.register_frontend(format!("{FRONTEND_DNS_OFF}: {w}"));
                    warnings.push(w);
                    retry = Some(spawn_retry(shield.clone(), dns.clone(), dns_cfg, want_capture));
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
        Engine { shield, dns, retry, control, clear_on_exit: cfg.enforcers.clear_on_exit }
    }

    pub fn has_control(&self) -> bool {
        self.control.is_some()
    }

    pub fn stop(self) {
        // Stop the retry first, so it cannot start a filter or capture during shutdown.
        if let Some(r) = self.retry {
            r.stop.store(true, Ordering::SeqCst);
            let _ = r.handle.join();
        }
        {
            let mut st = self.dns.lock().unwrap_or_else(|e| e.into_inner());
            // Release the DNS capture before the filter goes away, or the machine loses DNS.
            if st.captured {
                if let Err(e) = DnsRedirect::disable() {
                    log::warn!("DNS capture cleanup: {e}");
                }
                st.captured = false;
            }
            if let Some(d) = st.server.take() {
                d.stop();
            }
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

/// Makes a bound DNS filter the active one: updates the status frontends and,
/// if wanted, enables the system-wide capture. Called with the state locked.
fn bring_up(shield: &Shield, st: &mut DnsState, server: DnsServer, capture: bool, warnings: &mut Vec<String>) {
    let port = server.local_addr.port();
    shield.replace_frontend(FRONTEND_DNS_OFF, format!("{FRONTEND_DNS_ON} {} (udp+tcp)", server.local_addr));
    st.server = Some(server);
    if !capture {
        return;
    }
    match DnsRedirect::enable(port) {
        Ok(()) => {
            st.captured = true;
            shield.replace_frontend(
                FRONTEND_CAPTURE_OFF,
                format!("{FRONTEND_CAPTURE_ON}: all system DNS traffic goes through the filter"),
            );
        }
        Err(e) => {
            shield.replace_frontend(FRONTEND_CAPTURE_OFF, format!("{FRONTEND_CAPTURE_OFF}: {e}"));
            warnings.push(format!("DNS capture: {e}"));
        }
    }
}

/// Retries binding the DNS filter every [`DNS_RETRY_INTERVAL`] until it succeeds
/// or the engine stops.
fn spawn_retry(shield: Arc<Shield>, dns: Arc<Mutex<DnsState>>, cfg: DnsConfig, capture: bool) -> Retry {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let handle = thread::Builder::new()
        .name("dns-retry".into())
        .spawn(move || {
            let tick = Duration::from_millis(100);
            loop {
                let mut waited = Duration::ZERO;
                while waited < DNS_RETRY_INTERVAL {
                    if flag.load(Ordering::SeqCst) {
                        return;
                    }
                    thread::sleep(tick);
                    waited += tick;
                }
                // Check `stop` under the lock: shutdown either sees this filter and releases its capture, or it has already stopped us.
                let mut st = dns.lock().unwrap_or_else(|e| e.into_inner());
                if flag.load(Ordering::SeqCst) {
                    return;
                }
                match DnsServer::start(shield.clone(), cfg.clone()) {
                    Ok(server) => {
                        log::info!("DNS filter bound to {} after retry", server.local_addr);
                        let mut warnings = Vec::new();
                        bring_up(&shield, &mut st, server, capture, &mut warnings);
                        for w in &warnings {
                            log::warn!("{w}");
                        }
                        return;
                    }
                    Err(e) => log::debug!("DNS filter still cannot bind {}: {e}", cfg.listen),
                }
            }
        })
        .expect("spawn dns retry thread");
    Retry { stop, handle }
}

#[cfg(test)]
mod tests {
    use super::*;
    use privacyshield_core::api::{Command, Response};

    fn frontends(engine: &Engine) -> Vec<String> {
        match engine.shield.execute(Command::Status) {
            Response::Status(st) => st.frontends,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn dns_bind_failure_is_retried_until_it_succeeds() {
        // Regression: a failed bind left the daemon without a filter for good.
        let dir = crate::config::scratch_dir("dns-retry");
        let paths = Paths::from_dir(&dir);
        let listen: std::net::SocketAddr = {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap()
        };
        let mut cfg = AppConfig::default();
        cfg.dns.listen = listen;
        cfg.dns.capture = false;
        cfg.enforcers.hosts_file = false;
        cfg.enforcers.firewall = false;
        let blocker = std::net::UdpSocket::bind(listen).unwrap();
        let opts = EngineOptions { token_owner: None, capture_dns: false, control: false, tamper_protection: false };

        let engine = Engine::start(&cfg, &paths, opts);
        assert!(frontends(&engine).iter().any(|f| f.starts_with(FRONTEND_DNS_OFF)));
        assert!(engine.dns.lock().unwrap().server.is_none());

        drop(blocker);
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while engine.dns.lock().unwrap().server.is_none() {
            assert!(std::time::Instant::now() < deadline, "filter never came up");
            thread::sleep(Duration::from_millis(100));
        }
        let fe = frontends(&engine);
        assert!(fe.iter().any(|f| f.starts_with(FRONTEND_DNS_ON)), "{fe:?}");
        assert!(!fe.iter().any(|f| f.starts_with(FRONTEND_DNS_OFF)), "stale OFF entry removed: {fe:?}");
        engine.stop();
    }

    #[test]
    fn stop_during_retry_returns_promptly() {
        let dir = crate::config::scratch_dir("stop-retry");
        let paths = Paths::from_dir(&dir);
        let mut cfg = AppConfig::default();
        cfg.dns.listen = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        cfg.dns.capture = false;
        cfg.enforcers.hosts_file = false;
        cfg.enforcers.firewall = false;
        let _blocker = std::net::UdpSocket::bind(cfg.dns.listen).unwrap();
        let opts = EngineOptions { token_owner: None, capture_dns: false, control: false, tamper_protection: false };
        let engine = Engine::start(&cfg, &paths, opts);
        let t = std::time::Instant::now();
        engine.stop();
        assert!(t.elapsed() < DNS_RETRY_INTERVAL, "shutdown must not wait for the next retry");
    }
}
