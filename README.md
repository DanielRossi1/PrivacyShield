<p align="center">
  <img src="packaging/linux/privacyshield.svg" width="112" height="112" alt="PrivacyShield">
</p>

<h1 align="center">PrivacyShield</h1>

<p align="center">
  <b>Blocks telemetry and outbound requests to external services from locally-run AI models and their tools.</b><br>
  Local DNS filtering, hosts file and firewall enforcement, selectable blocking levels, live telemetry and a tiny always-on-top widget.
</p>

<p align="center">
  <a href="https://github.com/DanielRossi1/PrivacyShield/actions/workflows/ci.yml"><img src="https://github.com/DanielRossi1/PrivacyShield/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/DanielRossi1/PrivacyShield/actions/workflows/release.yml"><img src="https://github.com/DanielRossi1/PrivacyShield/actions/workflows/release.yml/badge.svg" alt="Release"></a>
  <img src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg" alt="License: GPL-3.0-or-later">
  <img src="https://img.shields.io/badge/Rust-stable-orange.svg" alt="Rust">
</p>

---

## Why

A model running locally is not necessarily offline: apps, CLIs, runtimes and agents can still contact vendor
telemetry, cloud endpoints, prompt-logging tracing services, exfiltration endpoints or cloud metadata services.
PrivacyShield puts a **local** filter in front of those requests and shows you what gets blocked as it happens.

- **No data leaves your computer**: PrivacyShield has no telemetry of its own, never phones home and sends no
  analytics. Everything stays on `127.0.0.1`.
- **669 domain rules + 19 IP rules** built in, each with a reason and, where available, a source
  (see [`data/rules.toml`](data/rules.toml) and [`docs/RESEARCH.md`](docs/RESEARCH.md)).
- **4 cumulative levels** + **15 individually toggleable categories**, plus personal allow-list and block-list.
- **Live telemetry** inside the app: live feed of blocked requests, most-blocked destinations and worst blocked
  destinations (by category and risk).
- **Mini widget** always on top: appears when the app moves behind other windows or is minimized.
- **System service** that protects the whole computer even while the app is closed, with tamper protection.
- **Cross-platform**: Linux, Windows and macOS.

---

## Platforms and packages

| Platform | Formats | Mechanisms |
|---|---|---|
| **Linux** | `.deb`, `.AppImage`, `.snap`, `.tar.gz` | local DNS filter + hosts file + nftables + systemd |
| **Windows** | portable `.exe`, `.zip` | local DNS filter + hosts file + Windows Firewall |
| **macOS** | universal `.dmg` (Intel + Apple Silicon), `.app` | local DNS filter + hosts file + pf |

All artifacts are built by CI on every release: see
[**Releases**](https://github.com/DanielRossi1/PrivacyShield/releases) and `SHA256SUMS.txt`.

### Quick installation

**Debian / Ubuntu / derivatives**

```bash
sudo apt install ./privacyshield_0.1.1_amd64.deb
# To enable the system service with the right permissions:
sudo privacyshield service install
```

**AppImage**

```bash
chmod +x PrivacyShield-0.1.1-x86_64.AppImage
./PrivacyShield-0.1.1-x86_64.AppImage
```

**Snap**

The snap is distributed only through the [GitHub releases](https://github.com/DanielRossi1/PrivacyShield/releases),
not the Snap Store. It uses `confinement: classic` because it must manage the service, hosts file and firewall rules.
Install the downloaded file with `--dangerous --classic`:

```bash
sudo snap install --dangerous --classic ./PrivacyShield-0.1.1-amd64.snap
privacyshield            # opens the interface
```

**Tarball**

```bash
tar -xzf privacyshield-0.1.1-linux-x86_64.tar.gz
./privacyshield
```

**Windows**

Run `PrivacyShield-0.1.1-windows-x86_64.exe` (portable). To install the system service, open an elevated
command prompt and run `privacyshield.exe service install`. The `.zip` package contains the executable with the
embedded Windows icon and the README.

**macOS**

Open `PrivacyShield-0.1.1-macos-universal.dmg` and drag `PrivacyShield.app` to Applications. The build is
ad-hoc signed: if Gatekeeper blocks it, run once:

```bash
xattr -dr com.apple.quarantine /Applications/PrivacyShield.app
```

For the system service, open the app and click **Enable system protection** (or run
`sudo /Applications/PrivacyShield.app/Contents/MacOS/privacyshield service install`).

---

## Interface

### Dashboard and live telemetry

- **Overview**: protection status, blocked-request counter with sparkline, inspected DNS queries, active rules,
  level selector and a summary of worst blocks, highest-risk categories, most-blocked destinations and latest blocks.
- **Telemetry** (dedicated page): refreshes automatically every second with
  - **Live blocked requests** feed: host, category, risk level, relative time and hover details.
  - **Worst blocked destinations**: destinations sorted by category severity (Cloud metadata, Exfiltration sinks,
    Documented incidents, …) with risk score and count.
  - **Highest-risk categories blocked**: categories that actually have blocked requests, sorted by risk.
  - **Most blocked destinations**: ranking by number of blocked requests.
  - live counters for total blocked, blocked in the last minute, inspected requests and blocked percentage.
- **Categories**: turn the 15 rule families on or off (the personal block-list is always active).
- **Lists**: personal allow-list, personal block-list, domain check, and import of hosts/domain/AdBlock files.
- **Rules**: browse and search the built-in rules, with level, category, reason and source.
- **Activity**: full DNS request log, with a "blocked only" filter and an option to log allowed requests too.

### Mini widget

A borderless **300×112 px** window with real rounded corners (via X Shape on X11), always on top and draggable:

- appears automatically when the main window is **minimized** or moves **behind other apps**
  (focus loss or occlusion), without stealing focus from the foreground app.
- shows status, blocked count, sparkline, on/off switch, clickable level selector and the last blocked host.
- double-click or the **Open** button brings the main window back to the foreground.
- right-click to open PrivacyShield, hide the widget or quit.
- settings: show in background, always on top, opacity, start minimized, and a "Show the widget now" button.

On Linux the app uses X11/XWayland by default to support always-on-top, focus detection and widget shaping
(Wayland can be forced with `PRIVACYSHIELD_WAYLAND=1`).

---

## Blocking levels

Levels are cumulative: each level includes everything below it.

| | Level | What it blocks |
|---|---|---|
| 1 | **Essential** | hosts from documented incidents (Qwen bucket, `cmpassport.com`, …), AI tool telemetry (Qwen Code, PostHog, Scarf, Gradio, Sentry, Mixpanel…), crash reporting |
| 2 | **Balanced** *(default)* | + all Alibaba OSS, Chinese AI vendor APIs/clouds, LLM observability SaaS that logs prompts, analytics SDKs, cloud metadata endpoints (by IP) |
| 3 | **Strict** | + whole domains `aliyuncs.com`/`aliyun.com`, update checks (Ollama, LM Studio, Jan, models.dev), request catchers, paste sites, file drops, tunnels |
| 4 | **Paranoid** | + all cloud AI APIs, model hubs (Hugging Face, ModelScope, Ollama registry), public object storage, Discord/Telegram/Slack webhooks, public DNS resolvers by IP |

Besides the level you can:

- enable/disable any of the **15 categories** (Telemetry, Analytics, Crash reporting, Documented incidents,
  AI vendor clouds, Cloud AI APIs, Model hubs, Update checks, LLM tracing, Exfiltration sinks, Tunnel, Cloud
  storage, Cloud metadata, DNS bypass, AI companies). The `Custom` category and the personal block-list always
  stay active while the shield is on.
- manage an **allow-list** that always wins and a **personal block-list** (subdomains included).
- **import** hosts files, domain lists or AdBlock rules.
- load external `.txt`, `.hosts` or `.toml` lists from the `lists/` directory.
- choose whether to log allowed requests too, and reset statistics.

The full research on incidents and telemetry is in [`docs/RESEARCH.md`](docs/RESEARCH.md).

---

## How blocking works

1. **Local DNS filter** on `127.0.0.1:53` (UDP and TCP): answers `0.0.0.0`/`::` for blocked domains, forwards
   everything else to upstream resolvers (Quad9 by default), supports suffix, wildcard and glob rules, and records
   live statistics. With the Linux service, DNS traffic is captured automatically via nftables. On other systems
   `privacyshield dns-setup` explains how to configure the resolver.
2. **Hosts file**: managed section (`# >>> PrivacyShield >>>`) with base domains, also effective for apps that
   ignore the system resolver.
3. **Firewall**: blocks cloud metadata endpoints by IP (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`)
   and public DoH/DoT resolvers at the Paranoid level (nftables on Linux, netsh on Windows, pf on macOS).
4. **Allow-list**: always wins. System infrastructure domains (NTP, certificate authorities' OCSP/CRL hosts, OS updates)
   are exempt from built-in rules. The exemption is an explicit host list, so tracker hosts with an `ocsp` or `crl`
   label (for example `ocsp.posthog.com`) are still blocked.
5. **Startup retry**: if the DNS port is busy at startup, the filter is retried every 3 seconds and comes up as soon
   as the port is free.

### Security and privacy

- Service control runs over a **loopback-only** JSON socket (`127.0.0.1:47811`).
- The service does not run a user-writable binary as root. If the running program is in a home directory, an AppImage
  mount, or any path whose directories are not root-owned or are writable by others, `service install` copies it to
  `/usr/local/libexec/privacyshield/privacyshield` (or `/opt/privacyshield/privacyshield` when that location is not
  usable) and the unit runs the canonical path of that copy. The copy is written atomically with mode 0755, replaced on
  reinstall (the old copy is removed only after the new unit has restarted) and removed by uninstall. On macOS it is
  `/Library/PrivilegedHelperTools/dev.privacyshield.daemon`. The snap runs `/snap/privacyshield/current/bin/privacyshield`,
  and the `.deb` runs `/usr/bin/privacyshield`.
- Known limitation: until the root copy exists, the program you start is run as root through pkexec, the macOS
  authorisation prompt, or UAC, which includes `service install` (it creates the copy). Afterwards, other elevated
  commands use the verified root copy. Windows still runs the scheduled task from the executable's current location.
- Commands that change state require a token in `control.token` (permissions `0600`).
- **Tamper protection** (enabled with the service) asks for the administrator password to turn the shield off,
  lower the level, disable categories, allow domains or reset statistics. Programs running as the user, AI agents
  included, cannot weaken protection or stop the service.
- No telemetry, no accounts, no outbound connections from PrivacyShield itself.

Configuration: `/etc/privacyshield/config.toml` for the service, `~/.config/privacyshield/config.toml` for the
user. On Windows the directory is `%ProgramData%\PrivacyShield`. The policy (level, lists, categories) lives in `policy.json`.
If that file is damaged, it is first copied to `policy.json.corrupt-<timestamp>` (same permissions) and the status
reports the backup path. A file that cannot be read at all is never overwritten.

```toml
[dns]
enabled = true
listen = "127.0.0.1:53"
upstreams = ["9.9.9.9:53", "149.112.112.112:53"]
capture = true

[enforcers]
hosts_file = true
firewall = true
clear_on_exit = false

[control]
port = 47811

[ui]
mini_on_minimize = true     # widget when the app is minimized or in the background
always_on_top = true
opacity = 0.95
start_minimized = false
```

---

## Command-line usage

```bash
privacyshield                              # opens the interface (UI + CLI)
privacyshield ui                           # same, explicit
privacyshield status [--json]              # status, enforcers and statistics
privacyshield selftest                     # verifies blocking actually works
privacyshield check host.example           # explains the verdict for a host

privacyshield on | off                     # turns the shield on / off
privacyshield level strict                 # off | essential | balanced | strict | paranoid | 0-4
privacyshield category exfil_sink off      # enables/disables a category
privacyshield allow huggingface.co         # allow-list (always wins)
privacyshield unallow huggingface.co
privacyshield block telemetry.example.com  # personal block-list
privacyshield unblock telemetry.example.com
privacyshield import ~/blocklist.txt       # imports hosts / domains / AdBlock
privacyshield rules --level essential --search qwen
privacyshield export-rules                 # prints embedded data/rules.toml
privacyshield reset-stats
privacyshield reload                       # reloads external lists

privacyshield service install              # installs/enables the service (root/admin)
privacyshield service uninstall
privacyshield dns-setup                    # instructions for the system resolver
privacyshield autostart install            # starts the UI at login
privacyshield clean                        # removes hosts/firewall/DNS capture
```

When tamper protection is active, commands that reduce protection must be run with `sudo` (Linux/macOS) or from
an elevated prompt (Windows).

---

## Build from source

Requirements: stable Rust (workspace `rust-version = 1.95`), Git.

```bash
cargo test --workspace --locked
cargo build --release --locked -p privacyshield
# CLI/daemon only, without the GUI:
cargo build --release --locked -p privacyshield --no-default-features
```

### All packages

The release CI (`.github/workflows/release.yml`) produces:

| Platform | Command / tool in CI | Artifact |
|---|---|---|
| Linux `.deb` | `cargo deb -p privacyshield --no-build --no-strip` | `privacyshield_<ver>_amd64.deb` |
| Linux AppImage | `appimagetool` on `AppDir` (binary + `.desktop` + icon + `AppRun`) | `PrivacyShield-<ver>-x86_64.AppImage` |
| Linux Snap | `snapcore/action-build@v1` with `snap/snapcraft.yaml` | `PrivacyShield-<ver>-amd64.snap` |
| Linux tarball | `tar` | `privacyshield-<ver>-linux-x86_64.tar.gz` |
| Windows | `cargo build` + embedded icon via `winresource` | `PrivacyShield-<ver>-windows-x86_64.exe` / `.zip` |
| macOS | universal `aarch64` + `x86_64` build, `lipo`, `.app` with `AppIcon.icns`, ad-hoc `codesign`, `hdiutil` | `PrivacyShield-<ver>-macos-universal.dmg` / `.tar.gz` |

To create a release, push a tag `vX.Y.Z` or use **Actions → Release → Run workflow** (leave `version` as `auto` to use `Cargo.toml`, or enter `X.Y.Z`).
The workflow publishes all artifacts and `SHA256SUMS.txt`.

---

## Architecture

PrivacyShield is written in Rust using **hexagonal architecture** (ports & adapters):

```text
apps/desktop         egui UI, CLI, composition root, system service
crates/core          Pure domain: levels, categories, rules, policy, statistics, use cases
crates/adapters      DNS server, hosts/firewall enforcers, stores, control server/client
data/rules.toml      669 domain rules + 19 IP rules built in
```

Details are in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Research and sources are in [`docs/RESEARCH.md`](docs/RESEARCH.md).

## Known limitations

- It does not stop connections to unknown literal IPs or in-app DNS-over-HTTPS/TLS: for those you need firewall
  rules / network allow-lists or to disable DoH in the app.
- The hosts file does not support wildcards: glob rules only work through the DNS filter.
- It is not a replacement for a sandbox: for agents with shell access, a container without network or with an
  egress allow-list is still recommended.
- macOS builds are ad-hoc signed and not notarized. The snap uses classic confinement and is installed from the
  GitHub releases with `--dangerous --classic`.

## License

[GPL-3.0-or-later](LICENSE).
