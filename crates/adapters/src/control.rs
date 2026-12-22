//! Local control channel: newline-delimited JSON over TCP bound to loopback.
//!
//! * `ControlServer` is a driving adapter exposing a [`ShieldControl`].
//! * `RemoteShield` is the client-side implementation of the same port, so
//!   UIs do not care whether the shield runs in-process or in a daemon.
//!
//! Mutating commands require the token stored in the token file, so a
//! process (e.g. a rogue agent) cannot silently switch the shield off unless
//! it can read that file.

use privacyshield_core::{Command, Response, ShieldControl};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

pub const DEFAULT_CONTROL_PORT: u16 = 47811;

#[derive(Serialize, Deserialize)]
struct Request {
    #[serde(default)]
    token: Option<String>,
    command: Command,
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn repair_token_permissions(path: &Path, owner_uid: Option<u32>) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::metadata(path)?;
        if meta.permissions().mode() & 0o777 != 0o600 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        if let Some(uid) = owner_uid {
            if meta.uid() != uid {
                std::os::unix::fs::chown(path, Some(uid), None)?;
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, owner_uid);
        Ok(())
    }
}

/// Reads the token, creating a random one (mode 0600) if missing.
/// `owner_uid` lets a root daemon hand the token to the desktop user.
pub fn load_or_create_token(path: &Path, owner_uid: Option<u32>) -> std::io::Result<String> {
    if let Ok(t) = std::fs::read_to_string(path) {
        let t = t.trim().to_string();
        if t.len() >= 32 {
            repair_token_permissions(path, owner_uid)?;
            return Ok(t);
        }
    }
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| std::io::Error::other(e.to_string()))?;
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    match repair_token_permissions(path, owner_uid) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        f.write_all(token.as_bytes())?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, &token)?;
    repair_token_permissions(path, owner_uid)?;
    Ok(token)
}

pub fn read_token(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
}

pub struct ControlServer {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    pub addr: SocketAddr,
}

impl ControlServer {
    /// `token` authorises ordinary changes. If `admin_token` is set, changes
    /// that weaken protection are accepted only with it (tamper protection).
    pub fn start(
        control: Arc<dyn ShieldControl>,
        addr: SocketAddr,
        token: String,
        admin_token: Option<String>,
    ) -> std::io::Result<Self> {
        if !addr.ip().is_loopback() {
            return Err(std::io::Error::other("control socket must bind to a loopback address"));
        }
        let listener = TcpListener::bind(addr)?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let tokens = Arc::new((token, admin_token));
        let s2 = stop.clone();
        let handle = thread::Builder::new().name("control".into()).spawn(move || {
            while !s2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let (control, tokens) = (control.clone(), tokens.clone());
                        thread::spawn(move || serve(stream, control.as_ref(), &tokens.0, tokens.1.as_deref()));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(100)),
                }
            }
        })?;
        log::info!("control socket on {addr}");
        Ok(ControlServer { stop, handle: Some(handle), addr })
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn serve(stream: TcpStream, control: &dyn ShieldControl, token: &str, admin: Option<&str>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let Ok(mut writer) = stream.try_clone() else { return };
    let reader = BufReader::new(stream.take_while_limit());
    for line in reader.lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Request>(&line) {
            Err(e) => Response::Error(format!("bad request: {e}")),
            Ok(req) => authorise(&req, control, token, admin)
                .map(|()| control.execute(req.command))
                .unwrap_or_else(Response::Error),
        };
        let mut out =
            serde_json::to_string(&resp).unwrap_or_else(|e| format!("{{\"type\":\"error\",\"data\":\"{e}\"}}"));
        out.push('\n');
        if writer.write_all(out.as_bytes()).is_err() {
            break;
        }
    }
}

fn authorise(req: &Request, control: &dyn ShieldControl, token: &str, admin: Option<&str>) -> Result<(), String> {
    if req.command.is_read_only() {
        return Ok(());
    }
    let given = req.token.as_deref().unwrap_or("");
    let is_admin = admin.is_some_and(|a| ct_eq(given.as_bytes(), a.as_bytes()));
    if !is_admin && !ct_eq(given.as_bytes(), token.as_bytes()) {
        return Err(UNAUTHORISED.into());
    }
    if admin.is_some() && !is_admin {
        if let Response::Status(st) = control.execute(Command::Status) {
            if req.command.weakens(&st.policy) {
                return Err(PROTECTED.into());
            }
        }
    }
    Ok(())
}

/// Largest request the daemon accepts (one line, per connection).
pub const MAX_REQUEST_BYTES: u64 = 4 * 1024 * 1024;
/// Host payload per import request. Leaves headroom under [`MAX_REQUEST_BYTES`]
/// for the JSON envelope and escaping.
pub const IMPORT_CHUNK_BYTES: usize = 3 * 1024 * 1024;

/// Limits a single request line to [`MAX_REQUEST_BYTES`] to avoid unbounded memory use.
trait TakeLimit: std::io::Read + Sized {
    fn take_while_limit(self) -> std::io::Take<Self> {
        self.take(MAX_REQUEST_BYTES)
    }
}
impl TakeLimit for TcpStream {}

/// Splits host names into consecutive slices whose JSON encoding fits in
/// `budget` bytes each (a quoted string plus a comma per host).
pub fn chunk_hosts(hosts: &[String], budget: usize) -> Vec<&[String]> {
    let mut chunks = Vec::new();
    let (mut start, mut used) = (0, 0usize);
    for (i, h) in hosts.iter().enumerate() {
        let cost = h.len() + 3;
        if i > start && used + cost > budget {
            chunks.push(&hosts[start..i]);
            start = i;
            used = 0;
        }
        used += cost;
    }
    if start < hosts.len() {
        chunks.push(&hosts[start..]);
    }
    chunks
}

/// Client implementation of the driving port.
pub struct RemoteShield {
    pub addr: SocketAddr,
    /// Token files to try, in order (e.g. the user's own and the service's).
    pub token_paths: Vec<PathBuf>,
}

const UNAUTHORISED: &str = "unauthorised: missing or wrong control token";
/// Prefix of the error returned when a weakening change lacks the admin token.
pub const PROTECTED: &str = "protected: this change reduces protection and needs administrator approval";

impl RemoteShield {
    pub fn new(addr: SocketAddr, token_path: PathBuf) -> Self {
        RemoteShield { addr, token_paths: vec![token_path] }
    }

    /// Tries each readable token until the daemon accepts one.
    pub fn with_tokens(addr: SocketAddr, token_paths: Vec<PathBuf>) -> Self {
        RemoteShield { addr, token_paths }
    }

    pub fn is_reachable(&self) -> bool {
        matches!(self.execute(Command::Status), Response::Status(_))
    }

    fn call(&self, cmd: Command, token: Option<String>) -> std::io::Result<Response> {
        let mut s = TcpStream::connect_timeout(&self.addr, Duration::from_millis(800))?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        let req = Request { token, command: cmd };
        let mut line = serde_json::to_string(&req).map_err(std::io::Error::other)?;
        line.push('\n');
        s.write_all(line.as_bytes())?;
        let mut resp = String::new();
        BufReader::new(s).read_line(&mut resp)?;
        serde_json::from_str(&resp).map_err(std::io::Error::other)
    }
}

impl RemoteShield {
    /// Imports in several requests so large lists stay under the daemon's
    /// request cap. Stops at the first failing chunk and reports how many
    /// hosts had been applied before it.
    fn import_chunked(&self, hosts: Vec<String>) -> Response {
        let total = hosts.len();
        let mut applied = 0usize;
        for chunk in chunk_hosts(&hosts, IMPORT_CHUNK_BYTES) {
            match self.send(Command::ImportBlock { hosts: chunk.to_vec() }) {
                Response::Ok => applied += chunk.len(),
                Response::Error(e) => {
                    return Response::Error(format!("import stopped after {applied} of {total} hosts: {e}"))
                }
                other => return other,
            }
        }
        Response::Ok
    }

    fn send(&self, cmd: Command) -> Response {
        let unreachable = |e: std::io::Error| Response::Error(format!("daemon unreachable at {}: {e}", self.addr));
        if cmd.is_read_only() {
            return self.call(cmd, None).unwrap_or_else(unreachable);
        }
        let tokens: Vec<String> = self.token_paths.iter().filter_map(|p| read_token(p)).collect();
        let mut last = Response::Error(UNAUTHORISED.into());
        for t in tokens {
            last = match self.call(cmd.clone(), Some(t)) {
                Ok(r) => r,
                Err(e) => return unreachable(e),
            };
            if !matches!(&last, Response::Error(e) if e == UNAUTHORISED) {
                break;
            }
        }
        last
    }
}

impl ShieldControl for RemoteShield {
    fn execute(&self, cmd: Command) -> Response {
        match cmd {
            Command::ImportBlock { hosts } => self.import_chunked(hosts),
            cmd => self.send(cmd),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_fit_the_budget_and_cover_every_host() {
        let hosts: Vec<String> = (0..200_000).map(|i| format!("tracker-{i}.analytics.example.net")).collect();
        let chunks = chunk_hosts(&hosts, IMPORT_CHUNK_BYTES);
        assert!(chunks.len() > 1, "200k hosts need several requests");
        let mut seen = 0;
        for c in &chunks {
            let json = serde_json::to_string(&Command::ImportBlock { hosts: c.to_vec() }).unwrap();
            assert!((json.len() as u64) < MAX_REQUEST_BYTES, "chunk of {} bytes", json.len());
            seen += c.len();
        }
        assert_eq!(seen, hosts.len());
        assert!(chunk_hosts(&[], IMPORT_CHUNK_BYTES).is_empty());
    }

    #[test]
    fn large_import_is_applied_in_chunks() {
        // Regression: one request above the 4 MiB cap was rejected outright.
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("token");
        let token = load_or_create_token(&token_path, None).unwrap();
        let shield: Arc<dyn ShieldControl> =
            Arc::new(Shield::builder(Arc::new(SystemClock)).source(EmbeddedRules).build());
        let srv = ControlServer::start(shield.clone(), "127.0.0.1:0".parse().unwrap(), token, None).unwrap();
        let client = RemoteShield::new(srv.addr, token_path);
        let hosts: Vec<String> = (0..200_000).map(|i| format!("bulk-{i:06}.import-test.example")).collect();
        assert_eq!(client.execute(Command::ImportBlock { hosts }), Response::Ok);
        let Response::Status(st) = shield.execute(Command::Status) else { panic!() };
        assert_eq!(st.policy.blocklist.len(), 200_000);
        srv.stop();
    }

    #[test]
    fn weakening_needs_admin_token() {
        let dir = tempfile::tempdir().unwrap();
        let (user_path, admin_path) = (dir.path().join("user"), dir.path().join("admin"));
        let user = load_or_create_token(&user_path, None).unwrap();
        let admin = load_or_create_token(&admin_path, None).unwrap();
        let shield: Arc<dyn ShieldControl> =
            Arc::new(Shield::builder(Arc::new(SystemClock)).source(EmbeddedRules).build());
        let srv = ControlServer::start(shield, "127.0.0.1:0".parse().unwrap(), user, Some(admin)).unwrap();

        let as_user = RemoteShield::new(srv.addr, user_path.clone());
        assert_eq!(as_user.execute(Command::Block { host: "evil.example".into() }), Response::Ok, "strengthen ok");
        assert!(
            matches!(as_user.execute(Command::SetEnabled { enabled: false }), Response::Error(e) if e.starts_with("protected"))
        );
        assert!(
            matches!(as_user.execute(Command::RemoveBlock { host: "evil.example".into() }), Response::Error(e) if e.starts_with("protected"))
        );

        let as_admin = RemoteShield::with_tokens(srv.addr, vec![admin_path, user_path]);
        assert_eq!(as_admin.execute(Command::SetEnabled { enabled: false }), Response::Ok);
        assert_eq!(as_user.execute(Command::SetEnabled { enabled: true }), Response::Ok, "re-enabling is free");
        srv.stop();
    }
    use crate::rules::EmbeddedRules;
    use privacyshield_core::{Shield, SystemClock};

    #[cfg(unix)]
    #[test]
    fn existing_token_permissions_are_repaired() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let token = "a".repeat(64);
        std::fs::write(&path, &token).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(load_or_create_token(&path, None).unwrap(), token);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "existing token must be repaired to 0600");
    }

    #[cfg(unix)]
    #[test]
    fn short_token_is_replaced_with_private_one() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "short").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let token = load_or_create_token(&path, None).unwrap();
        assert_eq!(token.len(), 64);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn remote_roundtrip_and_auth() {
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("token");
        let token = load_or_create_token(&token_path, None).unwrap();
        assert_eq!(token.len(), 64);
        assert_eq!(load_or_create_token(&token_path, None).unwrap(), token, "stable");

        let shield: Arc<dyn ShieldControl> =
            Arc::new(Shield::builder(Arc::new(SystemClock)).source(EmbeddedRules).build());
        let srv = ControlServer::start(shield, "127.0.0.1:0".parse().unwrap(), token, None).unwrap();

        let good = RemoteShield::new(srv.addr, token_path);
        assert!(good.is_reachable());
        assert_eq!(good.execute(Command::SetEnabled { enabled: false }), Response::Ok);
        let Response::Status(st) = good.execute(Command::Status) else { panic!() };
        assert!(!st.policy.enabled);

        let bad = RemoteShield::new(srv.addr, dir.path().join("missing"));
        assert!(matches!(bad.execute(Command::Status), Response::Status(_)), "read-only allowed");
        assert!(matches!(bad.execute(Command::SetEnabled { enabled: true }), Response::Error(_)));
        srv.stop();
    }
}
