//! PrivacyShield desktop entry point: overlay UI, background daemon and CLI.

mod config;
mod engine;
mod service;
#[cfg(feature = "gui")]
mod ui;

use clap::{Parser, Subcommand};
use config::{AppConfig, Paths};
use privacyshield_adapters::control::RemoteShield;
use privacyshield_core::api::RuleView;
use privacyshield_core::domain::{BlockLevel, Category, Verdict};
use privacyshield_core::{Command, Response, ShieldControl, Status};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "privacyshield", version, about = "Shield local AI models and tools from phoning home.")]
struct Cli {
    /// Config file (default: user config if present, else the system one).
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Open the floating overlay (default). Connects to the daemon or runs an embedded engine.
    Ui,
    /// Run the engine in the foreground (DNS filter + enforcers + control socket).
    Daemon {
        /// Use system-wide paths (service mode).
        #[arg(long)]
        system: bool,
        /// Give ownership of the control token to this uid (unix), so the desktop user can control the service.
        #[arg(long)]
        token_owner: Option<u32>,
    },
    /// Show status and statistics.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Enable the shield.
    On,
    /// Disable the shield (nothing is blocked).
    Off,
    /// Set the block level: off | essential | balanced | strict | paranoid (or 0-4).
    Level { level: BlockLevel },
    /// Enable/disable a category, e.g. `category exfil_sink off`.
    Category { category: Category, state: OnOff },
    /// Always allow a host (and subdomains).
    Allow { host: String },
    /// Remove a host from the allow list.
    Unallow { host: String },
    /// Always block a host (and subdomains).
    Block { host: String },
    /// Remove a host from the custom block list.
    Unblock { host: String },
    /// Import a hosts file / domain list into the custom block list.
    Import { file: PathBuf },
    /// Explain the verdict for a host.
    Check { host: String },
    /// List built-in rules.
    Rules {
        #[arg(long)]
        level: Option<BlockLevel>,
        #[arg(long)]
        search: Option<String>,
    },
    /// Print the embedded rules file (TOML).
    ExportRules,
    /// Reset statistics.
    ResetStats,
    /// Reload rule lists from disk.
    Reload,
    /// Install / remove the background service (needs admin/root).
    Service {
        action: InstallAction,
        /// Seed the service policy (level, lists…) from this policy.json if it has none yet.
        #[arg(long)]
        import_policy: Option<PathBuf>,
    },
    /// Turn the system-wide DNS capture on/off (used by the service unit, needs root).
    #[command(hide = true)]
    DnsCapture { state: OnOff },
    /// Send one JSON command to the service (used by the desktop app through
    /// pkexec/UAC for changes that need administrator approval).
    #[command(hide = true)]
    Exec { json: String },
    /// Start the overlay automatically at login.
    Autostart { action: InstallAction },
    /// How to point your OS resolver at the DNS filter.
    DnsSetup,
    /// Verify that blocking actually works on this machine.
    Selftest,
    /// Remove hosts-file and firewall entries (needs admin/root).
    Clean,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum OnOff {
    On,
    Off,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum InstallAction {
    Install,
    Uninstall,
}

fn load_config(explicit: Option<&PathBuf>, system: bool) -> (AppConfig, Paths) {
    let paths = if system { Paths::system() } else { Paths::user() };
    let file = explicit.cloned().unwrap_or_else(|| {
        if system || paths.config_file.exists() {
            paths.config_file.clone()
        } else {
            Paths::system().config_file
        }
    });
    let cfg = AppConfig::load(&file).unwrap_or_else(|e| {
        eprintln!("warning: {e}, using defaults");
        AppConfig::default()
    });
    (cfg, paths)
}

/// A client for the running daemon. Tries every token file we can read.
pub fn remote(cfg: &AppConfig) -> RemoteShield {
    RemoteShield::with_tokens(cfg.control_addr(), Paths::client_token_candidates())
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let cmd = cli.cmd.unwrap_or(Cmd::Ui);
    if let Cmd::Daemon { system, token_owner } = cmd {
        return run_daemon(cli.config.as_ref(), system, token_owner);
    }
    let system_cfg = matches!(
        &cmd,
        Cmd::Exec { .. } | Cmd::DnsCapture { .. } | Cmd::Clean | Cmd::Service { action: InstallAction::Uninstall, .. }
    );
    let (cfg, paths) = load_config(cli.config.as_ref(), system_cfg);
    let simple = |c: Command| -> Result<(), String> {
        remote(&cfg).execute(c).into_result().map(|_| println!("ok")).map_err(|e| {
            if e.starts_with("protected") {
                format!("{e}\nTamper protection is on: run this command with sudo (or as administrator).")
            } else {
                e
            }
        })
    };
    match cmd {
        Cmd::Daemon { .. } => unreachable!(),
        Cmd::Ui => run_ui(cfg, paths),
        Cmd::Status { json } => {
            let Response::Status(st) = remote(&cfg).execute(Command::Status).into_result()? else {
                return Err("unexpected response".into());
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&st).map_err(|e| e.to_string())?);
            } else {
                print_status(&st);
            }
            Ok(())
        }
        Cmd::On => simple(Command::SetEnabled { enabled: true }),
        Cmd::Off => simple(Command::SetEnabled { enabled: false }),
        Cmd::Level { level } => simple(Command::SetLevel { level }),
        Cmd::Category { category, state } => {
            simple(Command::SetCategory { category, enabled: matches!(state, OnOff::On) })
        }
        Cmd::Allow { host } => simple(Command::Allow { host }),
        Cmd::Unallow { host } => simple(Command::RemoveAllow { host }),
        Cmd::Block { host } => simple(Command::Block { host }),
        Cmd::Unblock { host } => simple(Command::RemoveBlock { host }),
        Cmd::Import { file } => {
            let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let hosts = privacyshield_adapters::rules::parse_host_list(&text);
            println!("importing {} hosts", hosts.len());
            simple(Command::ImportBlock { hosts })
        }
        Cmd::Check { host } => {
            match remote(&cfg).execute(Command::Check { host: host.clone() }).into_result()? {
                Response::Verdict(v) => println!("{host}: {}", describe(&v)),
                other => println!("{other:?}"),
            }
            Ok(())
        }
        Cmd::Rules { level, search } => {
            let Response::Rules(rules) =
                remote(&cfg).execute(Command::ListRules { level, query: search }).into_result()?
            else {
                return Err("unexpected response".into());
            };
            print_rules(&rules);
            Ok(())
        }
        Cmd::ExportRules => {
            use std::io::Write;
            let mut out = std::io::stdout().lock();
            match out.write_all(privacyshield_adapters::rules::EMBEDDED_RULES.as_bytes()).and_then(|_| out.flush()) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                Err(e) => Err(e.to_string()),
            }
        }
        Cmd::ResetStats => simple(Command::ResetStats),
        Cmd::Reload => simple(Command::Reload),
        Cmd::Service { action, import_policy } => {
            let r = match action {
                InstallAction::Install => {
                    // Seed the system config so the service and clients agree on ports.
                    let sys = Paths::system();
                    if !sys.config_file.exists() {
                        cfg.save(&sys.config_file)?;
                    }
                    if let Some(src) = import_policy {
                        if !sys.policy_file.exists() {
                            let bytes = std::fs::read(&src).map_err(|e| format!("{}: {e}", src.display()))?;
                            // Only a parsed and sanitised policy reaches the system store.
                            let (clean, warnings) = service::sanitised_policy_json(&bytes)
                                .map_err(|e| format!("refusing --import-policy {}: {e}", src.display()))?;
                            for w in &warnings {
                                eprintln!("warning: {w}");
                            }
                            privacyshield_adapters::store::atomic_write(&sys.policy_file, &clean)
                                .map_err(|e| format!("{}: {e}", sys.policy_file.display()))?;
                        }
                    }
                    service::install_service()
                }
                InstallAction::Uninstall => {
                    let r = service::uninstall_service();
                    let c = clean(&cfg);
                    match (r, c) {
                        (Ok(msg), Ok(())) => Ok(msg),
                        (Ok(msg), Err(ce)) => Err(format!("{msg}, but cleanup failed: {ce}")),
                        (Err(ue), Ok(())) => Err(ue),
                        (Err(ue), Err(ce)) => Err(format!("{ue}, cleanup failed: {ce}")),
                    }
                }
            }?;
            println!("{r}");
            Ok(())
        }
        Cmd::Exec { json } => {
            let c: Command = serde_json::from_str(&json).map_err(|e| format!("bad command: {e}"))?;
            simple(c)
        }
        Cmd::DnsCapture { state } => {
            use privacyshield_adapters::redirect::DnsRedirect;
            match state {
                OnOff::On => DnsRedirect::enable(cfg.dns.listen.port()),
                OnOff::Off => DnsRedirect::disable(),
            }
            .map_err(|e| e.to_string())
        }
        Cmd::Autostart { action } => {
            let r = match action {
                InstallAction::Install => service::install_autostart(),
                InstallAction::Uninstall => service::uninstall_autostart(),
            }?;
            println!("{r}");
            Ok(())
        }
        Cmd::DnsSetup => {
            println!("{}", service::dns_setup_instructions(&cfg.dns.listen.to_string()));
            Ok(())
        }
        Cmd::Selftest => selftest(&cfg),
        Cmd::Clean => clean(&cfg),
    }
}

/// Removes everything the engine may have put into the OS.
fn clean(cfg: &AppConfig) -> Result<(), String> {
    use privacyshield_adapters::enforce::{FirewallEnforcer, HostsFileEnforcer};
    use privacyshield_adapters::redirect::DnsRedirect;
    use privacyshield_core::ports::Enforcer;
    let hosts = cfg.enforcers.hosts_path.clone().map(|path| HostsFileEnforcer { path }).unwrap_or_default();
    let mut errs = Vec::new();
    let firewall = FirewallEnforcer::default();
    for e in [&hosts as &dyn Enforcer, &firewall] {
        match e.clear() {
            Ok(()) => println!("cleared {}", e.name()),
            Err(err) => errs.push(format!("{}: {err}", e.name())),
        }
    }
    match DnsRedirect::disable() {
        Ok(()) => println!("cleared DNS capture"),
        Err(err) => errs.push(format!("DNS capture: {err}")),
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join(". "))
    }
}

fn run_daemon(config: Option<&PathBuf>, system: bool, token_owner: Option<u32>) -> Result<(), String> {
    let (cfg, paths) = load_config(config, system);
    if remote(&cfg).is_reachable() {
        return Err(format!("another PrivacyShield engine is already running on {}", cfg.control_addr()));
    }
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })
    .map_err(|e| format!("cannot install signal handler: {e}"))?;
    let engine = engine::Engine::start(
        &cfg,
        &paths,
        engine::EngineOptions { token_owner, capture_dns: system, control: true, tamper_protection: system },
    );
    if !engine.has_control() {
        let msg = format!(
            "control socket {} could not be started (is another process using it?). See log",
            cfg.control_addr()
        );
        engine.stop();
        return Err(msg);
    }
    log::info!("PrivacyShield {} running, policy: {:?}", privacyshield_core::VERSION, engine.shield.policy().level);
    let _ = rx.recv();
    log::info!("shutting down");
    engine.stop();
    Ok(())
}

#[cfg(feature = "gui")]
fn run_ui(cfg: AppConfig, paths: Paths) -> Result<(), String> {
    ui::run(cfg, paths)
}

#[cfg(not(feature = "gui"))]
fn run_ui(_cfg: AppConfig, _paths: Paths) -> Result<(), String> {
    Err("this build has no GUI. Use the CLI subcommands (see --help)".into())
}

pub fn describe(v: &Verdict) -> String {
    match v {
        Verdict::Allowed => "allowed".into(),
        Verdict::AllowedByUser { pattern } => format!("allowed (your allow list: {pattern})"),
        Verdict::Blocked(r) => format!("BLOCKED: {}", r.summary()),
    }
}

fn print_status(st: &Status) {
    let p = &st.policy;
    println!("PrivacyShield {}", st.version);
    println!("  shield:      {}", if p.enabled { "ON" } else { "OFF" });
    println!("  level:       {}: {}", p.level, p.level.description());
    println!(
        "  rules:       {} active / {} built-in (+{} IP rules)",
        st.active_rule_count, st.rule_count, st.ip_rule_count
    );
    if !p.disabled_categories.is_empty() {
        let c: Vec<_> = p.disabled_categories.iter().map(|c| c.key()).collect();
        println!("  disabled:    {}", c.join(", "));
    }
    println!("  allow list:  {}   custom blocks: {}", p.allowlist.len(), p.blocklist.len());
    for f in &st.frontends {
        println!("  · {f}");
    }
    for e in &st.enforcers {
        match &e.error {
            None => println!("  ✔ {}", e.name),
            Some(err) => println!("  ✘ {}: {err}", e.name),
        }
    }
    let s = &st.stats;
    println!("  queries:     {} total, {} blocked", s.total_queries, s.blocked);
    for h in s.top_blocked.iter().take(10) {
        println!("    {:>6}  {}", h.count, h.host);
    }
}

fn print_rules(rules: &[RuleView]) {
    for r in rules {
        println!(
            "{} L{} {:<20} {:<55} {}",
            if r.active { "●" } else { "○" },
            r.level.as_u8(),
            r.category.key(),
            r.pattern,
            r.reason
        );
    }
    println!("{} rules", rules.len());
}

fn selftest(cfg: &AppConfig) -> Result<(), String> {
    use privacyshield_adapters::dns::wire::{build_query, TYPE_A};
    use std::net::{ToSocketAddrs, UdpSocket};
    let probe = "us.i.posthog.com";
    let mut ok = true;

    print!("1. daemon reachable on {} … ", cfg.control_addr());
    let r = remote(cfg);
    let up = r.is_reachable();
    println!("{}", if up { "yes" } else { "NO" });
    ok &= up;

    print!("2. DNS filter at {} blocks {probe} … ", cfg.dns.listen);
    let dns_ok = (|| {
        let s = UdpSocket::bind("0.0.0.0:0").ok()?;
        s.set_read_timeout(Some(std::time::Duration::from_secs(2))).ok()?;
        s.send_to(&build_query(0x5157, probe, TYPE_A), cfg.dns.listen).ok()?;
        let mut b = [0u8; 512];
        let n = s.recv(&mut b).ok()?;
        Some(n >= 4 && b[n - 4..n] == [0, 0, 0, 0])
    })()
    .unwrap_or(false);
    println!("{}", if dns_ok { "yes" } else { "NO" });
    ok &= dns_ok;

    print!("3. system resolver returns a sinkhole for {probe} … ");
    let sys = (probe, 443)
        .to_socket_addrs()
        .map(|addrs| {
            let ips: Vec<_> = addrs.map(|a| a.ip()).collect();
            !ips.is_empty() && ips.iter().all(|ip| ip.is_unspecified() || ip.is_loopback())
        })
        .unwrap_or(false);
    println!("{}", if sys { "yes" } else { "NO (run `privacyshield dns-setup` or enable the hosts-file enforcer)" });
    ok &= sys;

    if ok {
        println!("All checks passed.");
        Ok(())
    } else {
        Err("some checks failed".into())
    }
}
