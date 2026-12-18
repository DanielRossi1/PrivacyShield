//! Background-service and autostart installation per OS.

use std::path::PathBuf;
use std::process::Command;

fn exe() -> Result<PathBuf, String> {
    let p = std::env::current_exe().map_err(|e| e.to_string())?;
    // AppImage: the binary lives in a temporary mount, the stable path is $APPIMAGE.
    Ok(std::env::var_os("APPIMAGE").map(PathBuf::from).unwrap_or(p))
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

const SYSTEMD_UNIT: &str = "/etc/systemd/system/privacyshield.service";
const LAUNCHD_PLIST: &str = "/Library/LaunchDaemons/dev.privacyshield.daemon.plist";
const WIN_TASK: &str = "PrivacyShield";

/// uid of the desktop user who asked for elevation (sudo / pkexec), if any.
fn invoking_uid() -> Option<String> {
    ["SUDO_UID", "PKEXEC_UID"].iter().find_map(|v| std::env::var(v).ok().filter(|u| u != "0"))
}

/// Installs and starts the system-wide background daemon.
pub fn install_service() -> Result<String, String> {
    let exe = exe()?;
    let exe_s = exe.display().to_string();
    if cfg!(target_os = "linux") {
        let owner = invoking_uid().map(|u| format!(" --token-owner {u}")).unwrap_or_default();
        // ExecStopPost releases the DNS capture even if the daemon crashed, so
        // the machine never stays without DNS.
        let unit = format!(
            "[Unit]\nDescription=PrivacyShield – AI egress blocker\nAfter=network-online.target\nWants=network-online.target\n\n\
             [Service]\nType=simple\nExecStart=\"{exe_s}\" daemon --system{owner}\n\
             ExecStopPost=\"{exe_s}\" dns-capture off\nRestart=always\nRestartSec=2\n\
             AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\nNoNewPrivileges=true\nProtectHome=read-only\n\n\
             [Install]\nWantedBy=multi-user.target\n"
        );
        write(std::path::Path::new(SYSTEMD_UNIT), &unit)?;
        sh("systemctl", &["daemon-reload"])?;
        sh("systemctl", &["enable", "privacyshield.service"])?;
        sh("systemctl", &["restart", "privacyshield.service"])?;
        Ok(format!("systemd unit installed at {SYSTEMD_UNIT} and started"))
    } else if cfg!(target_os = "macos") {
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.privacyshield.daemon</string>
  <key>ProgramArguments</key><array><string>{exe_s}</string><string>daemon</string><string>--system</string>{owner}</array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
"#,
            owner = invoking_uid()
                .map(|u| format!("<string>--token-owner</string><string>{u}</string>"))
                .unwrap_or_default()
        );
        write(std::path::Path::new(LAUNCHD_PLIST), &plist)?;
        let _ = sh("launchctl", &["unload", LAUNCHD_PLIST]);
        sh("launchctl", &["load", "-w", LAUNCHD_PLIST])?;
        Ok(format!("launchd daemon installed at {LAUNCHD_PLIST}"))
    } else if cfg!(windows) {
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

#[cfg_attr(not(feature = "gui"), allow(dead_code))]
pub fn is_service_installed() -> bool {
    if cfg!(target_os = "linux") {
        std::path::Path::new(SYSTEMD_UNIT).exists()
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
        let existed = std::path::Path::new(SYSTEMD_UNIT).exists();
        let mut errs = Vec::new();
        if existed {
            if let Err(e) = sh("systemctl", &["disable", "--now", "privacyshield.service"]) {
                errs.push(e);
            }
        }
        if let Err(e) = remove_file_if_exists(std::path::Path::new(SYSTEMD_UNIT)) {
            errs.push(e);
        }
        if existed || !errs.is_empty() {
            if let Err(e) = sh("systemctl", &["daemon-reload"]) {
                errs.push(e);
            }
        }
        if !errs.is_empty() {
            Err(errs.join("; "))
        } else {
            Ok(if existed { "service removed".into() } else { "service was not installed".into() })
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
        if !errs.is_empty() {
            Err(errs.join("; "))
        } else {
            Ok(if existed { "service removed".into() } else { "service was not installed".into() })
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
    let exe_s = exe()?.display().to_string();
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

    #[test]
    fn dns_instructions_handle_ipv6_and_ipv4() {
        let v4 = dns_setup_instructions("127.0.0.1:53");
        assert!(v4.contains("127.0.0.1"), "{v4}");
        let v6 = dns_setup_instructions("[::1]:53");
        assert!(v6.contains("::1"), "{v6}");
        assert!(!v6.contains("[::1]"), "brackets must not leak into resolver syntax: {v6}");
    }
}
