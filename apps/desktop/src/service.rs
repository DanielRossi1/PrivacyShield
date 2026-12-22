//! Background-service and autostart installation per OS.

use std::path::{Path, PathBuf};
use std::process::Command;

const SYSTEMD_UNIT: &str = "/etc/systemd/system/privacyshield.service";
/// Unit shipped by the .deb (enabled by the admin, not by the package).
const PACKAGED_UNITS: [&str; 2] =
    ["/lib/systemd/system/privacyshield.service", "/usr/lib/systemd/system/privacyshield.service"];
const UNIT_NAME: &str = "privacyshield.service";
const LAUNCHD_PLIST: &str = "/Library/LaunchDaemons/dev.privacyshield.daemon.plist";
const WIN_TASK: &str = "PrivacyShield";
/// Root-owned places for the copy of the binary that the service runs (Linux), most preferred first.
const LINUX_ROOT_BINS: [&str; 2] =
    ["/usr/local/libexec/privacyshield/privacyshield", "/opt/privacyshield/privacyshield"];
/// Root-owned place for the copy of the binary that the service runs (macOS).
const MACOS_ROOT_BIN: &str = "/Library/PrivilegedHelperTools/dev.privacyshield.daemon";

/// Candidate files for the root copy on this OS (empty where there is no service).
fn root_bin_candidates() -> Vec<PathBuf> {
    if cfg!(target_os = "linux") {
        LINUX_ROOT_BINS.iter().map(PathBuf::from).collect()
    } else if cfg!(target_os = "macos") {
        vec![PathBuf::from(MACOS_ROOT_BIN)]
    } else {
        Vec::new()
    }
}

/// Path of the binary the user runs. Trusts `$APPIMAGE` only when the running
/// binary sits in the AppImage's own `$APPDIR` (mount or extraction).
/// Root never runs this path: see [`resolve_service_binary`].
fn exe() -> Result<PathBuf, String> {
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    let appdir = std::env::var_os("APPDIR").map(PathBuf::from);
    let appimage = std::env::var_os("APPIMAGE").map(PathBuf::from);
    Ok(trusted_appimage(&current, appdir.as_deref(), appimage.as_deref(), |p| p.is_file()).unwrap_or(current))
}

/// `$APPIMAGE` if it is a trustworthy stand-in for `current`: `current` lies
/// inside `appdir`, which holds an `AppRun` (a real AppImage mount or
/// extraction), and `appimage` is an existing file.
pub fn trusted_appimage(
    current: &Path,
    appdir: Option<&Path>,
    appimage: Option<&Path>,
    is_file: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let (appdir, appimage) = (appdir?, appimage?);
    let real = current.starts_with(appdir) && is_file(&appdir.join("AppRun")) && is_file(appimage);
    real.then(|| appimage.to_path_buf())
}

/// What the probe reports about one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathMeta {
    pub uid: u32,
    pub mode: u32,
    pub is_symlink: bool,
}

/// True when `path` and every ancestor are symlink-free, owned by `root_uid`
/// and not writable by group or others. Only then may root run the file.
/// `probe` returns `None` for paths that do not exist.
pub fn root_owned_chain(path: &Path, root_uid: u32, probe: &dyn Fn(&Path) -> Option<PathMeta>) -> bool {
    path.ancestors().filter(|p| !p.as_os_str().is_empty()).all(|p| match probe(p) {
        Some(m) => !m.is_symlink && m.uid == root_uid && m.mode & 0o022 == 0,
        None => false,
    })
}

#[cfg(unix)]
fn probe_fs(p: &Path) -> Option<PathMeta> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(p).ok()?;
    Some(PathMeta { uid: m.uid(), mode: m.mode(), is_symlink: m.file_type().is_symlink() })
}

#[cfg(not(unix))]
fn probe_fs(_: &Path) -> Option<PathMeta> {
    None
}

/// For a binary inside a snap revision (`/snap/privacyshield/<rev>/...` or
/// `/var/lib/snapd/snap/privacyshield/<rev>/...`), the revision-independent path
/// `.../privacyshield/current/...`. Detected from the running executable, so an
/// unrelated snap's `SNAP` variable does not matter.
pub fn snap_stable_binary(current: &Path) -> Option<PathBuf> {
    for root in ["/snap", "/var/lib/snapd/snap"] {
        let base = Path::new(root).join("privacyshield");
        let Ok(rest) = current.strip_prefix(&base) else { continue };
        let mut parts = rest.components();
        parts.next()?; // the revision
        let tail: PathBuf = parts.collect();
        if tail.file_name()? != "privacyshield" {
            return None;
        }
        return Some(base.join("current").join(tail));
    }
    None
}

/// Which file the root service should run.
#[derive(Debug, PartialEq, Eq)]
pub enum ServiceBinary {
    /// Run this path as it is (snap, or an already root-owned location).
    Use(PathBuf),
    /// Copy `source` to `dest` (a root-owned location) and run that.
    Copy { source: PathBuf, dest: PathBuf },
}

/// A candidate file is usable when its nearest existing directory is
/// root-owned and clean. Missing directories are created by root.
fn usable_candidate(dest: &Path, root_uid: u32, probe: &dyn Fn(&Path) -> Option<PathMeta>) -> bool {
    let Some(dir) = dest.parent() else { return false };
    dir.ancestors().find(|a| probe(a).is_some()).is_some_and(|a| root_owned_chain(a, root_uid, probe))
}

/// Pure decision: a snap uses its stable path. A root-owned running binary is
/// used as it is (this includes the root copy itself). Anything else is
/// copied to the first usable root candidate.
pub fn plan_service_binary(
    current: &Path,
    snap_stable: Option<PathBuf>,
    root_uid: u32,
    root_candidates: &[PathBuf],
    probe: &dyn Fn(&Path) -> Option<PathMeta>,
) -> Result<ServiceBinary, String> {
    if let Some(p) = snap_stable {
        return Ok(ServiceBinary::Use(p));
    }
    if root_owned_chain(current, root_uid, probe) {
        return Ok(ServiceBinary::Use(current.to_path_buf()));
    }
    root_candidates
        .iter()
        .find(|c| usable_candidate(c, root_uid, probe))
        .map(|dest| ServiceBinary::Copy { source: current.to_path_buf(), dest: dest.clone() })
        .ok_or_else(|| "no root-owned location is available for the service binary".into())
}

/// Resolves the path the root service will run, copying the binary to a
/// root-owned location when needed. Uses the running executable, never `$APPIMAGE`.
fn resolve_service_binary() -> Result<PathBuf, String> {
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    let snap = snap_stable_binary(&current);
    match plan_service_binary(&current, snap, 0, &root_bin_candidates(), &probe_fs)? {
        ServiceBinary::Use(p) => Ok(p),
        ServiceBinary::Copy { source, dest } => install_root_copy(&source, &dest),
    }
}

/// Creates a directory (if missing) with mode 0755.
fn create_dir_0755(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
}

/// Copies `source` to `dest`'s directory (canonicalised, which must be
/// root-owned and clean) and returns the canonical path of the copy.
fn install_root_copy(source: &Path, dest: &Path) -> Result<PathBuf, String> {
    let dir = dest.parent().ok_or("invalid service binary path")?;
    create_dir_0755(dir).map_err(|e| format!("{}: {e} (run with sudo / as administrator)", dir.display()))?;
    let canon_dir = std::fs::canonicalize(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !root_owned_chain(&canon_dir, 0, &probe_fs) {
        return Err(format!(
            "{} is not a root-owned directory, or is writable by others. Refusing to install the service binary there",
            canon_dir.display()
        ));
    }
    let file = dest.file_name().ok_or("invalid service binary path")?;
    let final_path = canon_dir.join(file);
    copy_atomically(source, &final_path)
        .map_err(|e| format!("{}: {e} (run with sudo / as administrator)", final_path.display()))?;
    Ok(final_path)
}

/// Writes `source` to `dest` through a temp file in the same directory and an
/// atomic rename. Refuses to replace a symlink. Result is mode 0755.
pub fn copy_atomically(source: &Path, dest: &Path) -> std::io::Result<()> {
    use std::io::Write;
    if std::fs::symlink_metadata(dest).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::other(format!("{} is a symlink, refusing to replace it", dest.display())));
    }
    let dir = dest.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(".privacyshield-bin.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = (|| -> std::io::Result<()> {
        let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        std::io::copy(&mut std::fs::File::open(source)?, &mut out)?;
        out.flush()?;
        out.sync_all()?;
        drop(out);
        set_exec_mode(&tmp)?;
        std::fs::rename(&tmp, dest)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

#[cfg(unix)]
fn set_exec_mode(p: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755))
}

#[cfg(not(unix))]
fn set_exec_mode(_: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Removes the root copies at every candidate location except `keep` (the
/// path in use, compared canonically, so a running copy is never removed).
/// Returns how many files were removed.
fn remove_root_copies(keep: Option<&Path>) -> Result<usize, String> {
    let keep = keep.map(|k| std::fs::canonicalize(k).unwrap_or_else(|_| k.to_path_buf()));
    let mut removed = 0;
    for c in root_bin_candidates() {
        if let Some(k) = &keep {
            if std::fs::canonicalize(&c).is_ok_and(|cc| &cc == k) {
                continue;
            }
        }
        if remove_file_if_exists(&c)? {
            removed += 1;
        }
        // Only the directories this program creates on Linux. The macOS helper folder belongs to the system.
        if cfg!(target_os = "linux") {
            if let Some(d) = c.parent() {
                let _ = std::fs::remove_dir(d);
            }
        }
    }
    Ok(removed)
}

fn sh(cmd: &str, args: &[&str]) -> Result<(), String> {
    let st = Command::new(cmd).args(args).status().map_err(|e| format!("{cmd}: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("{cmd} {} exited with {st}", args.join(" ")))
    }
}

fn write(path: &std::path::Path, content: &str) -> Result<(), String> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    std::fs::write(path, content).map_err(|e| format!("{}: {e} (run with sudo / as administrator)", path.display()))
}

/// uid of the desktop user who asked for elevation (sudo / pkexec), if numeric and not root.
fn invoking_uid() -> Option<u32> {
    ["SUDO_UID", "PKEXEC_UID"]
        .iter()
        .find_map(|v| std::env::var(v).ok()?.trim().parse::<u32>().ok().filter(|u| *u != 0))
}

/// Reads the uid after `--token-owner` in an installed unit or plist.
pub fn token_owner_in(text: &str) -> Option<u32> {
    let i = text.find("--token-owner")? + "--token-owner".len();
    let rest = text[i..].trim_start_matches(|c: char| {
        c.is_ascii_whitespace() || matches!(c, '<' | '>' | '/') || c.is_ascii_alphabetic()
    });
    rest.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().ok()
}

/// Owner for a (re)written unit: the invoking user if elevation gave one,
/// otherwise the owner the installed unit already has. Never dropped silently.
fn token_owner_for_install() -> Option<u32> {
    let path = if cfg!(target_os = "linux") {
        SYSTEMD_UNIT
    } else if cfg!(target_os = "macos") {
        LAUNCHD_PLIST
    } else {
        return None;
    };
    invoking_uid().or_else(|| std::fs::read_to_string(path).ok().and_then(|t| token_owner_in(&t)))
}

/// Installs and starts the system-wide background daemon.
pub fn install_service() -> Result<String, String> {
    if cfg!(target_os = "linux") {
        let exe = resolve_service_binary()?;
        let owner = token_owner_for_install().map(|u| format!(" --token-owner {u}")).unwrap_or_default();
        let exe_s = exe.display().to_string();
        // ExecStopPost releases the DNS capture even if the daemon crashed, so
        // the machine never stays without DNS.
        let unit = format!(
            "[Unit]\nDescription=PrivacyShield: AI egress blocker\nAfter=network-online.target\nWants=network-online.target\n\n\
             [Service]\nType=simple\nExecStart=\"{exe_s}\" daemon --system{owner}\n\
             ExecStopPost=\"{exe_s}\" dns-capture off\nRestart=always\nRestartSec=2\n\
             AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\nNoNewPrivileges=true\nProtectHome=read-only\n\n\
             [Install]\nWantedBy=multi-user.target\n"
        );
        write(std::path::Path::new(SYSTEMD_UNIT), &unit)?;
        invalidate_installed_cache();
        sh("systemctl", &["daemon-reload"])?;
        sh("systemctl", &["enable", UNIT_NAME])?;
        sh("systemctl", &["restart", UNIT_NAME])?;
        // Old copies go only after the new unit runs.
        let note = match remove_root_copies(Some(&exe)) {
            Ok(_) => String::new(),
            Err(e) => format!(". Could not remove an old copy: {e}"),
        };
        Ok(format!("systemd unit installed at {SYSTEMD_UNIT} and started (runs {exe_s}){note}", exe_s = exe.display()))
    } else if cfg!(target_os = "macos") {
        let exe = resolve_service_binary()?;
        let owner = token_owner_for_install()
            .map(|u| format!("<string>--token-owner</string><string>{u}</string>"))
            .unwrap_or_default();
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.privacyshield.daemon</string>
  <key>ProgramArguments</key><array><string>{exe}</string><string>daemon</string><string>--system</string>{owner}</array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
"#,
            exe = exe.display()
        );
        write(std::path::Path::new(LAUNCHD_PLIST), &plist)?;
        let _ = sh("launchctl", &["unload", LAUNCHD_PLIST]);
        sh("launchctl", &["load", "-w", LAUNCHD_PLIST])?;
        let note = match remove_root_copies(Some(&exe)) {
            Ok(_) => String::new(),
            Err(e) => format!(". Could not remove an old copy: {e}"),
        };
        Ok(format!("launchd daemon installed at {LAUNCHD_PLIST}{note}"))
    } else if cfg!(windows) {
        // Not changed: the scheduled task still runs the executable from its
        // current location as SYSTEM. See the README for the open item.
        let exe_s = exe()?.display().to_string();
        let tr = format!("\"{exe_s}\" daemon --system");
        sh(
            "schtasks",
            &["/Create", "/TN", WIN_TASK, "/TR", &tr, "/SC", "ONSTART", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F"],
        )?;
        let _ = sh("schtasks", &["/Run", "/TN", WIN_TASK]);
        Ok("scheduled task 'PrivacyShield' created (runs at boot as SYSTEM)".into())
    } else {
        Err("service install not supported on this OS".into())
    }
}

/// Pure: is the service set up? An `/etc` unit always counts. A packaged unit
/// counts only when enabled or active. The probes run only when needed.
/// (Use the `/etc` check and `packaged_unit_in_use` for the real system.)
pub fn systemd_service_installed(
    etc_unit: bool,
    packaged_unit: bool,
    enabled: impl FnOnce() -> bool,
    active: impl FnOnce() -> bool,
) -> bool {
    etc_unit || (packaged_unit && (enabled() || active()))
}

/// Cached systemctl answer: the UI polls this, so the process spawns are rate-limited.
static INSTALLED_CACHE: std::sync::Mutex<Option<(std::time::Instant, bool)>> = std::sync::Mutex::new(None);
const INSTALLED_TTL: std::time::Duration = std::time::Duration::from_secs(5);

fn invalidate_installed_cache() {
    *INSTALLED_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn systemctl_true(args: &[&str]) -> bool {
    Command::new("systemctl")
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn packaged_unit_present() -> bool {
    PACKAGED_UNITS.iter().any(|p| Path::new(p).exists())
}

/// The packaged unit is in use when enabled or active (cached, see above).
fn packaged_unit_in_use() -> bool {
    let mut cache = INSTALLED_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, v)) = *cache {
        if at.elapsed() < INSTALLED_TTL {
            return v;
        }
    }
    let v = systemd_service_installed(
        false,
        packaged_unit_present(),
        || systemctl_true(&["is-enabled", "--quiet", UNIT_NAME]),
        || systemctl_true(&["is-active", "--quiet", UNIT_NAME]),
    );
    *cache = Some((std::time::Instant::now(), v));
    v
}

#[cfg_attr(not(feature = "gui"), allow(dead_code))]
pub fn is_service_installed() -> bool {
    if cfg!(target_os = "linux") {
        Path::new(SYSTEMD_UNIT).exists() || packaged_unit_in_use()
    } else if cfg!(target_os = "macos") {
        std::path::Path::new(LAUNCHD_PLIST).exists()
    } else if cfg!(windows) {
        Command::new("schtasks")
            .args(["/Query", "/TN", WIN_TASK])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    } else {
        false
    }
}

fn remove_file_if_exists(path: &std::path::Path) -> Result<bool, String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e} (run with sudo / as administrator)", path.display())),
    }
}

pub fn uninstall_service() -> Result<String, String> {
    if cfg!(target_os = "linux") {
        let etc = Path::new(SYSTEMD_UNIT).exists();
        let packaged = packaged_unit_in_use();
        let mut errs = Vec::new();
        // Stop and disable whichever unit is in use before the files go away.
        if etc || packaged {
            if let Err(e) = sh("systemctl", &["disable", "--now", UNIT_NAME]) {
                errs.push(e);
            }
        }
        let unit_removed = match remove_file_if_exists(Path::new(SYSTEMD_UNIT)) {
            Ok(v) => v,
            Err(e) => {
                errs.push(e);
                false
            }
        };
        let copies = match remove_root_copies(None) {
            Ok(n) => n,
            Err(e) => {
                errs.push(e);
                0
            }
        };
        invalidate_installed_cache();
        if etc || packaged || unit_removed || copies > 0 {
            if let Err(e) = sh("systemctl", &["daemon-reload"]) {
                errs.push(e);
            }
        }
        if !errs.is_empty() {
            Err(errs.join(". "))
        } else if etc || packaged || unit_removed || copies > 0 {
            Ok("service removed".into())
        } else {
            Ok("service was not installed".into())
        }
    } else if cfg!(target_os = "macos") {
        let path = std::path::Path::new(LAUNCHD_PLIST);
        let existed = path.exists();
        let mut errs = Vec::new();
        if existed {
            if let Err(e) = sh("launchctl", &["unload", "-w", LAUNCHD_PLIST]) {
                errs.push(e);
            }
        }
        if let Err(e) = remove_file_if_exists(path) {
            errs.push(e);
        }
        let copies = match remove_root_copies(None) {
            Ok(n) => n,
            Err(e) => {
                errs.push(e);
                0
            }
        };
        if !errs.is_empty() {
            Err(errs.join(". "))
        } else if existed || copies > 0 {
            Ok("service removed".into())
        } else {
            Ok("service was not installed".into())
        }
    } else if cfg!(target_os = "windows") {
        if !is_service_installed() {
            return Ok("service was not installed".into());
        }
        let _ = sh("schtasks", &["/End", "/TN", WIN_TASK]);
        sh("schtasks", &["/Delete", "/TN", WIN_TASK, "/F"])?;
        Ok("service removed".into())
    } else {
        Err("service uninstall not supported on this OS".into())
    }
}

/// Binary to run with administrator rights. `service install` runs the
/// invoking binary (it creates the root copy). Other elevated commands use the
/// verified root copy once one is installed.
fn elevated_exe(args: &[&str]) -> Result<PathBuf, String> {
    let installing = args.len() >= 2 && args[0] == "service" && args[1] == "install";
    if !installing {
        let root = root_bin_candidates().into_iter().find_map(|c| {
            let canon = std::fs::canonicalize(&c).ok()?;
            root_owned_chain(&canon, 0, &probe_fs).then_some(canon)
        });
        if let Some(p) = root {
            return Ok(p);
        }
    }
    exe()
}

/// Parses a policy file for the system policy: refuses what is not a policy,
/// drops invalid list entries, and returns the sanitised JSON with warnings.
pub fn sanitised_policy_json(bytes: &[u8]) -> Result<(Vec<u8>, Vec<String>), String> {
    let policy: privacyshield_core::domain::Policy =
        serde_json::from_slice(bytes).map_err(|e| format!("not a valid policy file: {e}"))?;
    let (clean, warnings) = privacyshield_core::app::sanitize_policy(policy);
    let out = serde_json::to_vec_pretty(&clean).map_err(|e| e.to_string())?;
    Ok((out, warnings))
}

/// True when the current user can gain root without typing a password
/// (e.g. NOPASSWD sudo): then any program running as this user, AI agents
/// included, could also switch protection off.
#[cfg_attr(not(feature = "gui"), allow(dead_code))]
pub fn has_passwordless_admin() -> bool {
    if cfg!(unix) {
        Command::new("sudo")
            .args(["-n", "true"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    } else {
        false
    }
}

/// Runs `privacyshield <args>` with administrator rights, asking the user
/// through the OS dialog (polkit / macOS auth / UAC). Blocks until done.
#[cfg_attr(not(feature = "gui"), allow(dead_code))]
pub fn run_elevated(args: &[&str]) -> Result<String, String> {
    let exe_s = elevated_exe(args)?.display().to_string();
    let out = if cfg!(target_os = "linux") {
        Command::new("pkexec").arg(&exe_s).args(args).output()
    } else if cfg!(target_os = "macos") {
        let quote = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
        let cmd = std::iter::once(exe_s.as_str()).chain(args.iter().copied()).map(quote).collect::<Vec<_>>().join(" ");
        let script = format!("do shell script \"{}\" with administrator privileges", cmd.replace('"', "\\\""));
        Command::new("osascript").args(["-e", &script]).output()
    } else if cfg!(windows) {
        let list = args.iter().map(|a| format!("'{a}'")).collect::<Vec<_>>().join(",");
        let ps = format!(
            "$p = Start-Process -FilePath '{exe_s}' -ArgumentList {list} -Verb RunAs -Wait -PassThru -WindowStyle Hidden; exit $p.ExitCode"
        );
        Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &ps]).output()
    } else {
        return Err("not supported on this OS".into());
    }
    .map_err(|e| e.to_string())?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if out.status.success() {
        Ok(text.trim().to_string())
    } else if cfg!(target_os = "linux") && matches!(out.status.code(), Some(126 | 127)) {
        Err("authorisation cancelled".into())
    } else {
        Err(if text.trim().is_empty() { format!("failed ({})", out.status) } else { text.trim().to_string() })
    }
}

/// Starts the overlay at login for the current user.
pub fn install_autostart() -> Result<String, String> {
    let exe_s = exe()?.display().to_string();
    if cfg!(target_os = "linux") {
        let dir = directories::BaseDirs::new().ok_or("no home dir")?.config_dir().join("autostart");
        let path = dir.join("privacyshield.desktop");
        write(
            &path,
            &format!(
                "[Desktop Entry]\nType=Application\nName=PrivacyShield\nExec=\"{exe_s}\" ui\nIcon=privacyshield\nX-GNOME-Autostart-enabled=true\n"
            ),
        )?;
        Ok(format!("autostart entry written to {}", path.display()))
    } else if cfg!(target_os = "macos") {
        let home = directories::BaseDirs::new().ok_or("no home dir")?.home_dir().to_path_buf();
        let path = home.join("Library/LaunchAgents/dev.privacyshield.ui.plist");
        write(
            &path,
            &format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.privacyshield.ui</string>
  <key>ProgramArguments</key><array><string>{exe_s}</string><string>ui</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>
"#
            ),
        )?;
        Ok(format!("login item written to {}", path.display()))
    } else if cfg!(windows) {
        sh(
            "reg",
            &[
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "PrivacyShield",
                "/t",
                "REG_SZ",
                "/d",
                &format!("\"{exe_s}\" ui"),
                "/f",
            ],
        )?;
        Ok("added to HKCU Run".into())
    } else {
        Err("autostart not supported on this OS".into())
    }
}

#[cfg_attr(not(feature = "gui"), allow(dead_code))]
pub fn is_autostart_installed() -> bool {
    if cfg!(target_os = "linux") {
        directories::BaseDirs::new().is_some_and(|b| b.config_dir().join("autostart/privacyshield.desktop").exists())
    } else if cfg!(target_os = "macos") {
        directories::BaseDirs::new()
            .is_some_and(|b| b.home_dir().join("Library/LaunchAgents/dev.privacyshield.ui.plist").exists())
    } else if cfg!(windows) {
        Command::new("reg")
            .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "PrivacyShield"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    } else {
        false
    }
}

pub fn uninstall_autostart() -> Result<String, String> {
    if cfg!(target_os = "linux") {
        let b = directories::BaseDirs::new().ok_or("no home dir")?;
        let path = b.config_dir().join("autostart/privacyshield.desktop");
        match remove_file_if_exists(&path)? {
            true => Ok("autostart removed".into()),
            false => Ok("autostart was not installed".into()),
        }
    } else if cfg!(target_os = "macos") {
        let b = directories::BaseDirs::new().ok_or("no home dir")?;
        let path = b.home_dir().join("Library/LaunchAgents/dev.privacyshield.ui.plist");
        match remove_file_if_exists(&path)? {
            true => Ok("autostart removed".into()),
            false => Ok("autostart was not installed".into()),
        }
    } else if cfg!(target_os = "windows") {
        if !is_autostart_installed() {
            return Ok("autostart was not installed".into());
        }
        sh("reg", &["delete", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "PrivacyShield", "/f"])?;
        Ok("autostart removed".into())
    } else {
        Err("autostart not supported on this OS".into())
    }
}

/// How to point the OS resolver at the local DNS filter.
pub fn dns_setup_instructions(listen: &str) -> String {
    let fallback =
        listen.rsplit_once(':').map(|(h, _)| h).unwrap_or(listen).trim_start_matches('[').trim_end_matches(']');
    let ip =
        listen.parse::<std::net::SocketAddr>().map(|a| a.ip().to_string()).unwrap_or_else(|_| fallback.to_string());
    if cfg!(target_os = "linux") {
        format!(
            "Point the system resolver to {ip}:\n\
             • NetworkManager:  nmcli con mod <connection> ipv4.dns {ip} ipv4.ignore-auto-dns yes && nmcli con up <connection>\n\
             • systemd-resolved: create /etc/systemd/resolved.conf.d/privacyshield.conf with\n    [Resolve]\n    DNS={ip}\n    Domains=~.\n  then also disable per-link DNS (resolvectl dns <iface> {ip}) and `systemctl restart systemd-resolved`\n\
             • plain resolv.conf: nameserver {ip}\n\
             Verify with:  privacyshield selftest"
        )
    } else if cfg!(target_os = "macos") {
        format!(
            "sudo networksetup -setdnsservers Wi-Fi {ip}   (repeat for 'Ethernet' etc.)\n\
             Revert: sudo networksetup -setdnsservers Wi-Fi Empty\nVerify with: privacyshield selftest"
        )
    } else if cfg!(windows) {
        format!(
            "Run as Administrator (PowerShell):\n  Get-NetAdapter | Where Status -eq Up | Set-DnsClientServerAddress -ServerAddresses {ip}\n\
             Revert: ... | Set-DnsClientServerAddress -ResetServerAddresses\n\
             Also disable 'Secure DNS' (DoH) in browsers so they use the system resolver.\nVerify with: privacyshield selftest"
        )
    } else {
        format!("Configure your resolver to use {ip}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fake filesystem: every listed path exists with the given owner/mode.
    fn fake_fs(entries: &[(&str, u32, u32)]) -> impl Fn(&Path) -> Option<PathMeta> {
        let map: std::collections::HashMap<PathBuf, PathMeta> = entries
            .iter()
            .map(|(p, uid, mode)| (PathBuf::from(p), PathMeta { uid: *uid, mode: *mode, is_symlink: false }))
            .collect();
        move |p: &Path| map.get(p).copied()
    }

    const LIBEXEC: &str = "/usr/local/libexec/privacyshield/privacyshield";
    const OPT: &str = "/opt/privacyshield/privacyshield";

    fn candidates() -> Vec<PathBuf> {
        vec![PathBuf::from(LIBEXEC), PathBuf::from(OPT)]
    }

    #[test]
    fn root_owned_binary_is_run_in_place() {
        let fs = fake_fs(&[
            ("/", 0, 0o755),
            ("/usr", 0, 0o755),
            ("/usr/bin", 0, 0o755),
            ("/usr/bin/privacyshield", 0, 0o755),
        ]);
        let plan = plan_service_binary(Path::new("/usr/bin/privacyshield"), None, 0, &candidates(), &fs);
        assert_eq!(plan, Ok(ServiceBinary::Use(PathBuf::from("/usr/bin/privacyshield"))));
    }

    #[test]
    fn running_root_copy_is_used_in_place() {
        // Regression: the root copy itself must be "in use", never a removal candidate.
        let fs = fake_fs(&[
            ("/", 0, 0o755),
            ("/usr", 0, 0o755),
            ("/usr/local", 0, 0o755),
            ("/usr/local/libexec", 0, 0o755),
            ("/usr/local/libexec/privacyshield", 0, 0o755),
            (LIBEXEC, 0, 0o755),
        ]);
        let plan = plan_service_binary(Path::new(LIBEXEC), None, 0, &candidates(), &fs);
        assert_eq!(plan, Ok(ServiceBinary::Use(PathBuf::from(LIBEXEC))));
    }

    #[test]
    fn user_writable_binary_is_copied_to_libexec() {
        let fs = fake_fs(&[
            ("/", 0, 0o755),
            ("/usr", 0, 0o755),
            ("/usr/local", 0, 0o755),
            ("/home", 0, 0o755),
            ("/home/user", 1000, 0o755),
            ("/home/user/bin/privacyshield", 1000, 0o755),
        ]);
        let exe = Path::new("/home/user/bin/privacyshield");
        assert_eq!(
            plan_service_binary(exe, None, 0, &candidates(), &fs),
            Ok(ServiceBinary::Copy { source: exe.to_path_buf(), dest: PathBuf::from(LIBEXEC) })
        );
    }

    #[test]
    fn falls_back_to_opt_when_usr_local_is_unsuitable() {
        // Group-writable /usr/local (some Debian setups) and a symlinked /usr/local (image-based distros).
        let exe = Path::new("/home/user/bin/privacyshield");
        let group = fake_fs(&[
            ("/", 0, 0o755),
            ("/usr", 0, 0o755),
            ("/usr/local", 0, 0o775),
            ("/home/user/bin/privacyshield", 1000, 0o755),
        ]);
        assert_eq!(
            plan_service_binary(exe, None, 0, &candidates(), &group),
            Ok(ServiceBinary::Copy { source: exe.to_path_buf(), dest: PathBuf::from(OPT) })
        );
        let mut entries = std::collections::HashMap::new();
        entries.insert(PathBuf::from("/usr/local"), PathMeta { uid: 0, mode: 0o777, is_symlink: true });
        entries.insert(
            PathBuf::from("/home/user/bin/privacyshield"),
            PathMeta { uid: 1000, mode: 0o755, is_symlink: false },
        );
        entries.insert(PathBuf::from("/"), PathMeta { uid: 0, mode: 0o755, is_symlink: false });
        let link = |p: &Path| entries.get(p).copied();
        assert_eq!(
            plan_service_binary(exe, None, 0, &candidates(), &link),
            Ok(ServiceBinary::Copy { source: exe.to_path_buf(), dest: PathBuf::from(OPT) })
        );
    }

    #[test]
    fn no_usable_location_is_an_error() {
        let exe = Path::new("/home/user/bin/privacyshield");
        let none = fake_fs(&[("/home/user/bin/privacyshield", 1000, 0o755)]);
        assert!(plan_service_binary(exe, None, 0, &candidates(), &none).is_err());
    }

    #[test]
    fn missing_or_unknown_paths_are_not_trusted() {
        let none = fake_fs(&[]);
        assert!(!root_owned_chain(Path::new("/usr/bin/privacyshield"), 0, &none));
        let uid_mismatch = fake_fs(&[("/", 0, 0o755), ("/x", 1000, 0o755)]);
        assert!(!root_owned_chain(Path::new("/x"), 0, &uid_mismatch));
    }

    #[test]
    fn snap_uses_stable_path_detected_from_the_executable() {
        let none = fake_fs(&[]);
        let rev = Path::new("/snap/privacyshield/42/bin/privacyshield");
        assert_eq!(snap_stable_binary(rev), Some(PathBuf::from("/snap/privacyshield/current/bin/privacyshield")));
        assert_eq!(
            snap_stable_binary(Path::new("/var/lib/snapd/snap/privacyshield/7/bin/privacyshield")),
            Some(PathBuf::from("/var/lib/snapd/snap/privacyshield/current/bin/privacyshield"))
        );
        // Another snap's app (e.g. an editor) must not be mistaken for ours, nor a per-user snap dir.
        assert_eq!(snap_stable_binary(Path::new("/snap/code/9/usr/bin/code")), None);
        assert_eq!(snap_stable_binary(Path::new("/home/user/snap/privacyshield/3/bin/privacyshield")), None);
        let plan = plan_service_binary(rev, snap_stable_binary(rev), 0, &candidates(), &none);
        assert_eq!(plan, Ok(ServiceBinary::Use(PathBuf::from("/snap/privacyshield/current/bin/privacyshield"))));
    }

    #[test]
    fn token_owner_is_read_back_from_unit_and_plist() {
        let unit = "ExecStart=\"/usr/local/libexec/privacyshield/privacyshield\" daemon --system --token-owner 1000\n";
        assert_eq!(token_owner_in(unit), Some(1000));
        let plist =
            "<string>daemon</string><string>--system</string><string>--token-owner</string><string>501</string>";
        assert_eq!(token_owner_in(plist), Some(501));
        assert_eq!(token_owner_in("ExecStart=/usr/bin/privacyshield daemon --system"), None);
    }

    #[test]
    fn appimage_is_trusted_only_inside_a_real_mount() {
        // Compared as paths (component by component), so the test holds on every OS.
        let exists = |p: &Path| p == Path::new("/tmp/.mount_pA/AppRun") || p == Path::new("/home/d/PS.AppImage");
        let appimage = Path::new("/home/d/PS.AppImage");
        assert_eq!(
            trusted_appimage(
                Path::new("/tmp/.mount_pA/usr/bin/privacyshield"),
                Some(Path::new("/tmp/.mount_pA")),
                Some(appimage),
                exists
            ),
            Some(appimage.to_path_buf())
        );
        // Binary outside $APPDIR: not trusted.
        assert_eq!(
            trusted_appimage(
                Path::new("/usr/bin/privacyshield"),
                Some(Path::new("/tmp/.mount_pA")),
                Some(appimage),
                exists
            ),
            None
        );
        // $APPDIR without an AppRun: not a real AppImage directory.
        assert_eq!(
            trusted_appimage(
                Path::new("/tmp/fake/privacyshield"),
                Some(Path::new("/tmp/fake")),
                Some(appimage),
                exists
            ),
            None
        );
    }

    #[test]
    fn copy_is_atomic_executable_and_refuses_symlinks() {
        let dir = crate::config::scratch_dir("copy-atomic");
        let src = dir.join("src");
        std::fs::write(&src, b"new build").unwrap();
        let dest = dir.join("lib/privacyshield");
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::fs::write(&dest, b"old build").unwrap();
        copy_atomically(&src, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new build", "reinstall replaces the copy");
        let leftovers = std::fs::read_dir(dest.parent().unwrap()).unwrap().count();
        assert_eq!(leftovers, 1, "no temp file left behind");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777, 0o755);
            let target = dir.join("victim");
            std::fs::write(&target, b"untouched").unwrap();
            let link = dir.join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(copy_atomically(&src, &link).is_err());
            assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
        }
    }

    #[test]
    fn systemd_detection_counts_packaged_units_only_when_in_use() {
        // /etc unit: installed, no probes needed.
        assert!(systemd_service_installed(true, false, || panic!("no probe"), || panic!("no probe")));
        // Packaged unit present but neither enabled nor active: not installed.
        assert!(!systemd_service_installed(false, true, || false, || false));
        assert!(systemd_service_installed(false, true, || true, || false));
        assert!(systemd_service_installed(false, true, || false, || true));
        // No unit at all: no probes.
        assert!(!systemd_service_installed(false, false, || panic!("no probe"), || panic!("no probe")));
    }

    #[test]
    fn import_policy_is_parsed_and_sanitised() {
        let ok =
            br#"{"level": 2, "allowlist": ["Good.Example.", "bad host\n0.0.0.0 x"], "blocklist": ["evil.example"]}"#;
        let (out, warnings) = sanitised_policy_json(ok).unwrap();
        let p: privacyshield_core::domain::Policy = serde_json::from_slice(&out).unwrap();
        assert!(p.allowlist.contains("good.example"));
        assert!(!p.allowlist.iter().any(|h| h.contains('\n')));
        assert!(p.blocklist.contains("evil.example"));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(sanitised_policy_json(b"not json").is_err());
        assert!(sanitised_policy_json(b"[1,2,3]").is_err(), "a JSON array is not a policy");
    }

    #[test]
    fn dns_instructions_handle_ipv6_and_ipv4() {
        let v4 = dns_setup_instructions("127.0.0.1:53");
        assert!(v4.contains("127.0.0.1"), "{v4}");
        let v6 = dns_setup_instructions("[::1]:53");
        assert!(v6.contains("::1"), "{v6}");
        assert!(!v6.contains("[::1]"), "brackets must not leak into resolver syntax: {v6}");
    }
}
