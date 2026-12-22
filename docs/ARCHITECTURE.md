# Architecture (hexagonal / ports & adapters)

```
                 ┌──────────────── driving adapters ────────────────┐
                 │  egui overlay   CLI   Control socket   DNS proxy  │
                 │  (UDP/TCP)                                        │
                 └───────────────┬──────────────────────────────────┘
                                 │  ShieldControl (Command → Response)
                                 │  Shield::resolve(host) → Verdict
                 ┌───────────────▼──────────────────────────────────┐
                 │            privacyshield-core (no I/O)           │
                 │  domain: BlockLevel, Category, Rule, RuleIndex,  │
                 │          Policy::evaluate / plan, Stats          │
                 │  app:    Shield (use cases)                      │
                 │  ports:  RuleSource  PolicyStore  Enforcer  Clock│
                 └───────────────┬──────────────────────────────────┘
                                 │
                 ┌───────────────▼──────── driven adapters ─────────┐
                 │ EmbeddedRules  ListDirectory  JsonPolicyStore    │
                 │ HostsFileEnforcer  FirewallEnforcer (nft/netsh/pf)│
                 └──────────────────────────────────────────────────┘
```

| Crate | Role |
|---|---|
| `crates/core` | Pure domain and use cases. Depends only on `serde`. All decision logic is testable without network or filesystem. |
| `crates/adapters` | Implementations of ports and reusable driving adapters (DNS proxy, control socket and `RemoteShield` client, hosts/firewall enforcers, stores). |
| `apps/desktop` | Desktop **composition root** (`engine.rs`), CLI (`main.rs`), overlay (`ui/`), service installation (`service.rs`). |

## Main flows

**DNS query**: `DnsServer` → `Shield::resolve(host)` → `Policy::evaluate(&RuleIndex)` → `Verdict`.
If the host is blocked, it replies immediately with `0.0.0.0` / `::` (NODATA for other types). Otherwise it forwards
the query to the upstreams. Statistics are recorded in the core.

**Policy change** (UI or CLI): `Command::SetLevel` → `Shield::mutate` → `PolicyStore::save` →
`Policy::plan` → `Enforcer::apply` on every enforcer (hosts and firewall). The firewall enforcer skips the
nftables/netsh/pf call when its IP rules equal the last successful apply. Enforcer errors end up in
`Status.enforcers` and the UI displays them.

**Policy load**: `JsonPolicyStore::load` copies a damaged `policy.json` to `policy.json.corrupt-<ms>` before the
defaults are used. If the file cannot be read (I/O error), saves are refused so the lists are not overwritten.

**UI ↔ engine**: the overlay only knows the `ShieldControl` port. If the background service is running it uses
`RemoteShield` (TCP on loopback, newline-delimited JSON, token for mutation commands). Otherwise it starts an
embedded `Engine`. The UI code is the same in both cases.

## Adding an adapter

* A new enforcer (e.g. eBPF, WFP): `impl Enforcer` in `crates/adapters` + one line in `engine.rs`.
* A new rule source (e.g. blocklist download): `impl RuleSource`.
* A new frontend: use `Arc<dyn ShieldControl>`.

## Control protocol

```json
→ {"token":"<hex>","command":{"cmd":"set_level","level":"strict"}}
← {"type":"ok"}
→ {"command":{"cmd":"status"}}
← {"type":"status","data":{ "policy":{...}, "stats":{...}, ... }}
```
Read-only commands (`status`, `check`, `list_rules`) do not require the token.
