# Architettura (esagonale / ports & adapters)

```
                 ┌──────────────── driving adapters ────────────────┐
                 │  Overlay egui   CLI   Control socket   JNI/Android│
                 │  DNS proxy (UDP/TCP)          TUN packet filter   │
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

| Crate | Ruolo |
|---|---|
| `crates/core` | Dominio puro e casi d'uso. Dipende solo da `serde`. Tutta la logica di decisione è testabile senza rete né filesystem. |
| `crates/adapters` | Implementazioni delle porte e adapter "driving" riusabili (proxy DNS, filtro TUN, socket di controllo e client `RemoteShield`). |
| `apps/desktop` | **Composition root** desktop (`engine.rs`), CLI (`main.rs`), overlay (`ui/`), installazione dei servizi (`service.rs`). |
| `crates/android-ffi` | Composition root Android esposto via JNI. |
| `apps/android` | App Kotlin: `VpnService`, overlay flottante, tile Quick Settings, UI di controllo. |

## Flussi principali

**Query DNS**: `DnsServer` → `Shield::resolve(host)` → `Policy::evaluate(&RuleIndex)` → `Verdict`.
Se l'host è bloccato, risponde subito con `0.0.0.0` / `::` (NODATA per gli altri tipi); altrimenti inoltra la query
agli upstream. Le statistiche vengono registrate nel core.

**Cambio di policy** (UI, CLI o Android): `Command::SetLevel` → `Shield::mutate` → `PolicyStore::save` →
`Policy::plan` → `Enforcer::apply` su tutti gli enforcer (hosts e firewall). Gli errori degli enforcer finiscono
in `Status.enforcers` e l'UI li mostra.

**UI ↔ engine**: l'overlay conosce solo la porta `ShieldControl`. Se il servizio in background è attivo usa
`RemoteShield` (TCP su loopback, JSON a righe, token per i comandi che modificano lo stato). Altrimenti avvia un
`Engine` incorporato. Il codice dell'UI è lo stesso nei due casi.

## Aggiungere un adapter

* Un nuovo enforcer (es. eBPF, WFP): `impl Enforcer` in `crates/adapters` + una riga in `engine.rs`.
* Una nuova sorgente di regole (es. download di blocklist): `impl RuleSource`.
* Un nuovo frontend: usa `Arc<dyn ShieldControl>`.

## Protocollo di controllo

```json
→ {"token":"<hex>","command":{"cmd":"set_level","level":"strict"}}
← {"type":"ok"}
→ {"command":{"cmd":"status"}}
← {"type":"status","data":{ "policy":{...}, "stats":{...}, ... }}
```
I comandi in sola lettura (`status`, `check`, `list_rules`) non richiedono il token.
