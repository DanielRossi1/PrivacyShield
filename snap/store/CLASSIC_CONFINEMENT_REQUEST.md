# Classic confinement request — PrivacyShield

Submit this request once in the Snapcraft forum category
[store-requests / classic-confinement](https://forum.snapcraft.io/c/store-requests/classic-confinement/26).
It follows the official request template from
[About the classic-confinement category](https://forum.snapcraft.io/t/about-the-classic-confinement-category/43830).

## Suggested title

```text
Classic confinement request for privacyshield — system-wide local AI telemetry blocker
```

## Topic body

```text
name: privacyshield

description: PrivacyShield blocks telemetry, vendor cloud and exfiltration requests from locally-run AI models and their tools. It runs a local DNS filter on 127.0.0.1:53, manages a section of /etc/hosts, applies nftables rules for cloud metadata IPs and system-wide DNS capture, and installs a root systemd daemon that keeps protection active while the desktop app is closed.

snapcraft: https://github.com/DanielRossi1/PrivacyShield/blob/main/snap/snapcraft.yaml

upstream: https://github.com/DanielRossi1/PrivacyShield

upstream-relation: I am the upstream author and maintainer of PrivacyShield (GPL-3.0-or-later).

supported-category: Local system security / network filtering tool requiring system-wide enforcement and a root service. It is not a workspace-switching tool, compiler, IDE or AI coding agent; the machine-wide network protection and tamper-resistant daemon are the product's core function.

reasoning: |
  PrivacyShield is a security tool whose filtering must remain active for all users, applications and AI agents on the machine, including when the desktop UI is closed, and must resist being disabled by the same unprivileged user who runs AI agents. Under strict confinement the existing interfaces cannot provide this:

  - System service management: apps/desktop/src/service.rs writes /etc/systemd/system/privacyshield.service, runs systemctl daemon-reload/enable/restart and removes the unit. The daemon runs as root with CAP_NET_BIND_SERVICE and CAP_NET_ADMIN, and ExecStopPost removes DNS capture rules if the daemon crashes so the machine never loses DNS. A snap daemon declaration cannot install/remove a host systemd unit or run host systemctl, and the UI's pkexec elevation path (apps/desktop/src/service.rs) is not permitted under strict confinement.
  - DNS capture and firewall enforcement: crates/adapters/src/redirect.rs runs `nft -f -` to create an nftables NAT output rule redirecting UDP/TCP port 53 to the local filter and rejecting IPv6 DNS and DoT (port 853). crates/adapters/src/enforce.rs runs `nft` to reject cloud metadata IPs (169.254.169.254, 100.100.100.200, fd00:ec2::254). Strict confinement would require firewall-control/network-control (both non-auto-connected, privileged interfaces) and bundling nft, while hosts-file management and root service lifecycle would still be outside the sandbox.
  - Hosts-file enforcement: crates/adapters/src/enforce.rs writes a managed block in /etc/hosts (in place, to preserve ownership/ACL/SELinux label) and runs `resolvectl flush-caches`. /etc/hosts is shared system configuration and not a file owned by the snap, so system-files is not an appropriate replacement.
  - System paths and tamper protection: apps/desktop/src/config.rs stores service policy, control token and admin token under /etc/privacyshield. State-changing commands require the admin token or pkexec elevation for tamper-protected changes; the UI and CLI communicate with the local service over a loopback-only control socket. A strict snap would have to be redesigned around snap-only paths and still could not perform the host-level enforcement described above.
  - Desktop UI: the egui/glow desktop app needs X11/Wayland/OpenGL and loopback socket access; classic confinement also avoids assumptions about host graphics libraries across distributions.

  The snap contains only the PrivacyShield binary and its runtime libraries, has no telemetry or outbound analytics of its own, and all filtering logic is open source in the repository above. A strictly-confined build could only offer user-level DNS filtering and could not provide the advertised machine-wide protection or system service.

  I understand that strict confinement is generally preferred over classic.
  I’ve tried the existing interfaces to make the snap to work under strict confinement.

  Thank you for considering the request.
```
