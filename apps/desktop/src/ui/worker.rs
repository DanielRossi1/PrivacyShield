//! Background thread between the UI and the shield. Talks only to the
//! `ShieldControl` port: either the system service (over the control socket)
//! or, when no service is installed, a local engine inside this process.

use crate::config::{AppConfig, Paths};
use crate::engine::{Engine, EngineOptions};
use eframe::egui;
use privacyshield_adapters::control::RemoteShield;
use privacyshield_core::api::RuleView;
use privacyshield_core::domain::{BlockLevel, Verdict};
use privacyshield_core::{Command, Response, ShieldControl, Status};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub enum Job {
    Cmd(Command),
    Rules { level: Option<BlockLevel>, query: String },
    Check(String),
    InstallService,
    UninstallService,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Starting,
    /// Connected to the background service: protection is real.
    Service,
    /// No service: settings work, but nothing is enforced system-wide.
    Local,
}

pub struct Toast {
    pub text: String,
    pub error: bool,
    pub at: Instant,
}

pub struct Shared {
    pub mode: Mode,
    pub status: Option<Arc<Status>>,
    /// Bumped every time a fresh status arrives.
    pub seq: u64,
    pub rules: Arc<Vec<RuleView>>,
    pub check: Option<(String, Verdict)>,
    /// The service refuses our changes (control token not readable by this user).
    pub unauthorised: bool,
    pub busy: Option<String>,
    pub toast: Option<Toast>,
    /// Whether the system service is installed (polled off the UI thread).
    pub service_installed: bool,
    /// This user can become root without a password (checked once at start).
    pub passwordless_sudo: bool,
    /// Set when an import succeeded, so the UI can clear its paste box.
    pub import_done: bool,
}

impl Default for Shared {
    fn default() -> Self {
        Shared {
            mode: Mode::Starting,
            status: None,
            seq: 0,
            rules: Arc::new(Vec::new()),
            check: None,
            unauthorised: false,
            busy: None,
            toast: None,
            service_installed: false,
            passwordless_sudo: false,
            import_done: false,
        }
    }
}

pub type SharedRef = Arc<Mutex<Shared>>;

pub fn lock(s: &SharedRef) -> MutexGuard<'_, Shared> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn toast(s: &SharedRef, text: impl Into<String>, error: bool) {
    lock(s).toast = Some(Toast { text: text.into(), error, at: Instant::now() });
}

fn is_unauthorised(r: &Response) -> bool {
    matches!(r, Response::Error(e) if e.starts_with("unauthorised"))
}

struct Backend {
    remote: Arc<RemoteShield>,
    engine: Option<Engine>,
    control: Arc<dyn ShieldControl>,
    mode: Mode,
}

impl Backend {
    fn start_local(cfg: &AppConfig, paths: &Paths) -> Engine {
        // The UI-embedded engine never captures system DNS and exposes no
        // control socket, so it cannot conflict with a service started later.
        Engine::start(
            cfg,
            paths,
            EngineOptions { token_owner: None, capture_dns: false, control: false, tamper_protection: false },
        )
    }

    fn connect(cfg: &AppConfig, paths: &Paths) -> Backend {
        let remote = Arc::new(crate::remote(cfg));
        if remote.is_reachable() {
            Backend { control: remote.clone(), remote, engine: None, mode: Mode::Service }
        } else {
            let engine = Self::start_local(cfg, paths);
            Backend { control: engine.shield.clone(), remote, engine: Some(engine), mode: Mode::Local }
        }
    }

    fn use_service(&mut self) {
        if let Some(e) = self.engine.take() {
            e.stop();
        }
        self.control = self.remote.clone();
        self.mode = Mode::Service;
    }

    fn use_local(&mut self, cfg: &AppConfig, paths: &Paths) {
        if self.engine.is_none() {
            let e = Self::start_local(cfg, paths);
            self.control = e.shield.clone();
            self.engine = Some(e);
        }
        self.mode = Mode::Local;
    }

    fn wait_for_service(&self, timeout: Duration) -> bool {
        let t0 = Instant::now();
        while t0.elapsed() < timeout {
            if self.remote.is_reachable() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        false
    }
}

/// Re-evaluates the last checked domain after the policy changed. Drops the
/// verdict if the host can no longer be evaluated.
fn recheck_verdict(b: &mut Backend, shared: &SharedRef) {
    let Some(host) = lock(shared).check.as_ref().map(|(h, _)| h.clone()) else { return };
    let verdict = match b.control.execute(Command::Check { host: host.clone() }) {
        Response::Verdict(v) => Some((host, v)),
        _ => None,
    };
    lock(shared).check = verdict;
}

/// Probes whether the service accepts our changes, with a no-op mutation.
fn probe_auth(control: &dyn ShieldControl) -> bool {
    match control.execute(Command::Status) {
        Response::Status(st) => {
            !is_unauthorised(&control.execute(Command::SetLogAllowed { enabled: st.policy.log_allowed }))
        }
        _ => true,
    }
}

pub fn spawn(cfg: AppConfig, paths: Paths, shared: SharedRef, ctx: egui::Context) -> Sender<Job> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("ui-worker".into())
        .spawn(move || run(cfg, paths, shared, ctx, rx))
        .expect("spawn ui worker");
    tx
}

/// How often the service's presence is re-checked (spawns schtasks on Windows).
const SERVICE_CHECK_EVERY: Duration = Duration::from_secs(5);

fn run(cfg: AppConfig, paths: Paths, shared: SharedRef, ctx: egui::Context, rx: Receiver<Job>) {
    let mut b = Backend::connect(&cfg, &paths);
    // Probe before taking the lock: the UI thread reads the same mutex every frame.
    let unauthorised = b.mode == Mode::Service && !probe_auth(&*b.control);
    {
        let mut s = lock(&shared);
        s.mode = b.mode;
        s.unauthorised = unauthorised;
    }
    // Read after the first status is published, so a slow sudo does not delay the first screen.
    let mut sensed = false;
    let mut last_service_check = Instant::now();
    let mut last_policy: Option<privacyshield_core::domain::Policy> = None;
    let mut last_probe = Instant::now();
    let mut last_poll = Instant::now() - Duration::from_secs(1);
    loop {
        let wait = Duration::from_secs(1).saturating_sub(last_poll.elapsed());
        match rx.recv_timeout(wait) {
            Ok(job) => handle(job, &mut b, &cfg, &paths, &shared, &ctx),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if last_service_check.elapsed() >= SERVICE_CHECK_EVERY {
            last_service_check = Instant::now();
            let installed = crate::service::is_service_installed();
            lock(&shared).service_installed = installed;
        }
        // Follow the service coming up (installed from the CLI) or going away.
        if b.mode == Mode::Local && last_probe.elapsed() >= Duration::from_secs(3) {
            last_probe = Instant::now();
            if b.remote.is_reachable() {
                b.use_service();
                let ok = probe_auth(&*b.control);
                let mut s = lock(&shared);
                s.mode = Mode::Service;
                s.unauthorised = !ok;
            }
        }
        let mut status = b.control.execute(Command::Status);
        if b.mode == Mode::Service && !matches!(status, Response::Status(_)) {
            b.use_local(&cfg, &paths);
            last_probe = Instant::now();
            {
                let mut s = lock(&shared);
                s.mode = Mode::Local;
                s.unauthorised = false;
            }
            status = b.control.execute(Command::Status);
        }
        if let Response::Status(st) = status {
            // A changed policy can change the verdict for the domain being checked.
            if last_policy.as_ref().is_some_and(|p| *p != st.policy) {
                recheck_verdict(&mut b, &shared);
            }
            if last_policy.as_ref() != Some(&st.policy) {
                last_policy = Some(st.policy.clone());
            }
            let mut s = lock(&shared);
            s.status = Some(Arc::new(*st));
            s.seq += 1;
        }
        if !sensed {
            sensed = true;
            let sudo = crate::service::has_passwordless_admin();
            let installed = crate::service::is_service_installed();
            let mut s = lock(&shared);
            s.passwordless_sudo = sudo;
            s.service_installed = installed;
        }
        last_poll = Instant::now();
        ctx.request_repaint();
    }
    if let Some(e) = b.engine.take() {
        e.stop();
    }
}

/// The service is reachable: make it the active backend and probe our rights.
fn adopt_service(b: &mut Backend, shared: &SharedRef) {
    b.use_service();
    let ok = probe_auth(&*b.control);
    let mut s = lock(shared);
    s.mode = Mode::Service;
    s.unauthorised = !ok;
}

/// The service is not reachable: run the embedded engine again.
fn fall_back_local(b: &mut Backend, cfg: &AppConfig, paths: &Paths, shared: &SharedRef) {
    b.use_local(cfg, paths);
    let mut s = lock(shared);
    s.mode = Mode::Local;
    s.unauthorised = false;
}

fn handle(job: Job, b: &mut Backend, cfg: &AppConfig, paths: &Paths, shared: &SharedRef, ctx: &egui::Context) {
    match job {
        Job::Cmd(c) => {
            let r = b.control.execute(c.clone());
            match r {
                Response::Error(e) if e.starts_with("protected") => {
                    // Tamper protection: only a human with the admin password can weaken it.
                    lock(shared).busy = Some("Administrator approval needed to reduce protection…".into());
                    ctx.request_repaint();
                    let json = serde_json::to_string(&c).unwrap_or_default();
                    match crate::service::run_elevated(&["exec", &json]) {
                        Ok(_) => toast(shared, "Change approved by an administrator.", false),
                        Err(e) => toast(shared, format!("Change not applied: {e}"), true),
                    }
                    lock(shared).busy = None;
                }
                Response::Error(e) if e.starts_with("unauthorised") => {
                    if b.mode == Mode::Service {
                        lock(shared).unauthorised = true;
                    }
                    toast(
                        shared,
                        "The service does not accept changes from this user: press «Authorise this user».",
                        true,
                    );
                }
                Response::Error(e) => toast(shared, e, true),
                _ => {
                    if b.mode == Mode::Service {
                        lock(shared).unauthorised = false;
                    }
                    if matches!(c, Command::ImportBlock { .. }) {
                        lock(shared).import_done = true;
                    }
                }
            }
        }
        Job::Rules { level, query } => match b.control.execute(Command::ListRules { level, query: Some(query) }) {
            Response::Rules(r) => lock(shared).rules = Arc::new(r),
            Response::Error(e) => toast(shared, format!("Could not load the rules: {e}"), true),
            _ => toast(shared, "Could not load the rules.", true),
        },
        Job::Check(host) => match b.control.execute(Command::Check { host: host.clone() }) {
            Response::Verdict(v) => lock(shared).check = Some((host, v)),
            Response::Error(e) => toast(shared, e, true),
            _ => {}
        },
        Job::InstallService => {
            lock(shared).busy = Some("Waiting for administrator authorisation…".into());
            ctx.request_repaint();
            // Free anything the local engine holds before the service starts.
            if let Some(e) = b.engine.take() {
                e.stop();
            }
            let policy = paths.policy_file.display().to_string();
            let r = crate::service::run_elevated(&["service", "install", "--import-policy", &policy]);
            lock(shared).busy = Some("Starting the service…".into());
            ctx.request_repaint();
            // A cancelled or failed elevation must not drop a service that is
            // still answering (this path also serves "Authorise this user").
            match r {
                Ok(_) if b.wait_for_service(Duration::from_secs(10)) => {
                    adopt_service(b, shared);
                    toast(shared, "System protection is on.", false);
                }
                Ok(_) => {
                    fall_back_local(b, cfg, paths, shared);
                    toast(shared, "Service installed but not reachable: check `systemctl status privacyshield`.", true);
                }
                Err(e) if b.remote.is_reachable() => {
                    adopt_service(b, shared);
                    toast(shared, format!("Installation not completed: {e}"), true);
                }
                Err(e) => {
                    fall_back_local(b, cfg, paths, shared);
                    toast(shared, format!("Installation failed: {e}"), true);
                }
            }
            let installed = crate::service::is_service_installed();
            {
                let mut s = lock(shared);
                s.service_installed = installed;
                s.busy = None;
            }
        }
        Job::UninstallService => {
            lock(shared).busy = Some("Waiting for administrator authorisation…".into());
            ctx.request_repaint();
            match crate::service::run_elevated(&["service", "uninstall"]) {
                Ok(_) => {
                    fall_back_local(b, cfg, paths, shared);
                    lock(shared).service_installed = false;
                    toast(shared, "Service removed. System protection is off.", false);
                }
                Err(e) => toast(shared, format!("Removal failed: {e}"), true),
            }
            lock(shared).busy = None;
        }
    }
}
