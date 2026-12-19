# Snap Store listing — PrivacyShield

Ready-to-paste content for <https://snapcraft.io/privacyshield/listing>.
All listing media is in this directory (`snap/store/`).

## Metadata fields

| Field | Value |
|---|---|
| **Snap name** | `privacyshield` |
| **Title** | `PrivacyShield` |
| **Summary** | `Block telemetry and data exfiltration from local AI models` |
| **Category** | `Security` (primary). Optional secondary categories: `Utilities`, `Developer Tools` |
| **Website** | `https://github.com/DanielRossi1/PrivacyShield` |
| **Contact** | `https://github.com/DanielRossi1/PrivacyShield/issues` |
| **Issues** | `https://github.com/DanielRossi1/PrivacyShield/issues` |
| **Source code** | `https://github.com/DanielRossi1/PrivacyShield` |
| **License** | `GPL-3.0-or-later` |
| **Video** | *(none)* |
| **Donation** | *(none)* |

The summary is 58 characters (the Snap Store maximum is 78). It matches
`snap/snapcraft.yaml` and the desktop entry.

## Long description

Copy everything inside the block below into the listing **Description** field
(Markdown is supported). The same text is kept in `snap/snapcraft.yaml` so
future uploads keep the listing in sync.

```markdown
PrivacyShield is a local network filter that stops locally-run AI models, agents and their tools from sending telemetry, prompts and other data to external services.

Everything stays on your computer: PrivacyShield has no telemetry of its own, no accounts, and never phones home.

**Blocking built for local AI**

- 669 built-in domain rules and 19 IP rules, each with a reason and, where available, a source.
- 4 cumulative protection levels plus Off: Essential, Balanced (default), Strict and Paranoid.
- 15 individually toggleable categories: Telemetry, Analytics, Crash reporting, Documented incidents, AI vendor clouds, Cloud AI APIs, Model hubs, Update checks, LLM tracing, Exfiltration sinks, Tunnel, Cloud storage, Cloud metadata, DNS bypass and AI companies.
- Blocks cloud metadata endpoints, public DoH/DoT resolvers at the Paranoid level, and known exfiltration sinks.
- Personal allow-list and block-list (subdomains included), domain checker, hosts/domain/AdBlock import, and external list files.

**How it protects your machine**

- Local DNS filter on 127.0.0.1:53 (UDP and TCP) returns 0.0.0.0 / :: for blocked domains and forwards everything else to upstream resolvers.
- Managed hosts-file section covers apps that ignore the system resolver.
- Firewall rules block cloud metadata IPs and DoH/DoT resolvers (nftables on Linux, netsh on Windows, pf on macOS).
- Optional background system service with tamper protection keeps the whole computer protected even when the desktop app is closed.

**Desktop interface**

- Overview: protection status, blocked and inspected request counters, active rules, protection level and worst destinations.
- Live telemetry: auto-refreshing view of worst blocked destinations, highest-risk categories and most-blocked hosts.
- Categories, Rules and Activity: toggle rule families, search built-in rules with reasons and sources, and inspect the DNS request log.
- Lists: manage allow/block lists, check any domain, and import hosts, domain or AdBlock-style lists.
- Mini widget: an always-on-top 300x112 widget with status, blocked counter, sparkline, level selector and last blocked host, shown when the main window is minimized or moves behind other apps.

**Command line**

The `privacyshield` command exposes status, selftest, domain checks, level and category changes, allow/block lists, imports, rule export, service installation and DNS setup. Service control runs over a loopback-only socket and state-changing commands require a per-installation token.

**Private by design**

No telemetry, no accounts, no outbound connections from PrivacyShield itself. All filtering happens locally and your configuration and statistics never leave the machine.

**About this snap**

This snap uses classic confinement because it can install and manage the background system service, hosts-file entries and firewall rules. Launch the interface with `privacyshield`; the optional service can be installed with `sudo privacyshield service install`.

Source code and issue tracker: https://github.com/DanielRossi1/PrivacyShield (GPL-3.0-or-later).
```

## Screenshots

The Snap Store listing accepts up to five screenshots in the gallery. Upload
these in order from `snap/store/screenshots/` (all are 1280x720 PNG, 16:9,
sRGB, under 230 KB):

| Order | File | Caption | What it shows |
|---|---|---|---|
| 1 | `screenshots/01-overview.png` | Overview: active protection, blocked-request totals and the Balanced level selector | Main dashboard with protection active, 83 blocked / 443 DNS requests, 274 active rules, level selector, worst blocked destinations and highest-risk categories |
| 2 | `screenshots/02-telemetry.png` | Live telemetry: worst blocked destinations and most-blocked hosts | Auto-refreshing telemetry with 12 blocks in the last minute, worst blocked destinations and most-blocked hosts |
| 3 | `screenshots/03-categories.png` | 15 switchable rule categories, with live per-category block counts | Category toggles with descriptions and blocked counts |
| 4 | `screenshots/04-rules.png` | 669 built-in rules, searchable by host, reason, category and level | Rule browser showing 669 rules / 274 active with reasons, categories and level filters |
| 5 | `screenshots/05-settings.png` | Widget, startup and system-service settings; the service protects the whole system even when the app is closed | Mini-widget options, opacity, autostart and running system service status |

Additional screenshots that did not fit in the five-image gallery (use as
replacements if needed):

| File | Caption | What it shows |
|---|---|---|
| `screenshots/extras/activity.png` | Activity: live DNS request log showing blocked and allowed requests | Request log filters, stats reset and recent blocked hosts with categories |
| `screenshots/extras/lists.png` | Lists: personal allow/block lists, domain checker and hosts/AdBlock import | Domain check, always-allowed and always-blocked lists, list import |

The always-on-top mini widget is captured separately at its native 300x112
resolution:

- `images/mini-widget.png` — 300x112 PNG, transparent-rounded capture for
  READMEs, release notes or the forum post (not a 16:9 gallery screenshot).

## Icon

- `icon-512.png` — 512x512 PNG, 20 KB, ready for the listing icon upload.
  `snap/gui/privacyshield.png` (256x256, recommended by Snapcraft) remains the
  icon used by the snap package and desktop entry.

## Publishing checklist

1. Open <https://snapcraft.io/privacyshield/listing> while logged in to the
   publisher account.
2. Fill the metadata fields from the table above and paste the long
   description.
3. Upload the five gallery screenshots from `snap/store/screenshots/` in the
   order listed, with the captions above.
4. Upload `snap/store/icon-512.png` if the dashboard asks for a listing icon.
5. **Classic confinement approval is still required once:** the Store rejected
   the first upload with `(NEEDS REVIEW) confinement 'classic' not allowed` and
   asked for a request in the
   [classic-confinement forum category](https://forum.snapcraft.io/c/store-requests/classic-confinement/26).
   The ready-to-post forum request is in
   [`CLASSIC_CONFINEMENT_REQUEST.md`](CLASSIC_CONFINEMENT_REQUEST.md).
   After approval, rerun the Release workflow (or push a `v*` tag); the
   `snap-store` job publishes `dist/PrivacyShield-<version>-amd64.snap` to the
   `stable` channel automatically when `SNAPCRAFT_STORE_CREDENTIALS` is set,
   then runs `snapcraft upload-metadata --force` to sync the title, summary,
   description, license and icon from the snap. Screenshots and category are
   listing-only fields and still need to be uploaded once in the dashboard.
