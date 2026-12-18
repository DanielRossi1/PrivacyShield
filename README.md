<p align="center">
  <img src="packaging/linux/privacyshield.svg" width="112" height="112" alt="PrivacyShield">
</p>

<h1 align="center">PrivacyShield</h1>

<p align="center">
  <b>Blocca la telemetria e le richieste verso servizi esterni dei modelli AI locali e dei loro tool.</b><br>
  Filtraggio DNS, hosts file e firewall in locale, con livelli selezionabili, telemetria in tempo reale e una mini finestrella sempre in primo piano.
</p>

<p align="center">
  <a href="https://github.com/DanielRossi1/PrivacyShield/actions/workflows/ci.yml"><img src="https://github.com/DanielRossi1/PrivacyShield/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/DanielRossi1/PrivacyShield/actions/workflows/release.yml"><img src="https://github.com/DanielRossi1/PrivacyShield/actions/workflows/release.yml/badge.svg" alt="Release"></a>
  <img src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg" alt="License: GPL-3.0-or-later">
  <img src="https://img.shields.io/badge/Rust-stable-orange.svg" alt="Rust">
</p>

---

## Perché

Un modello che gira in locale non è necessariamente offline: app, CLI, runtime e agenti possono contattare
telemetria, cloud dei vendor, servizi di tracing che salvano i prompt, endpoint di esfiltrazione o i metadata
del cloud. PrivacyShield mette un filtro **locale** davanti a queste richieste e ti mostra cosa viene bloccato,
mentre accade.

- **Nessun dato esce dal tuo computer**: PrivacyShield non ha telemetria propria, non chiama casa e non invia
  statistiche. Tutto resta su `127.0.0.1`.
- **669 regole di dominio + 19 regole IP** integrate, ognuna con motivo e fonte quando disponibile
  (vedi [`data/rules.toml`](data/rules.toml) e [`docs/RESEARCH.md`](docs/RESEARCH.md)).
- **4 livelli cumulativi** + **15 categorie** attivabili singolarmente, allow-list e block-list personali.
- **Telemetria in tempo reale** dentro l'app: feed live dei blocchi, destinazioni più bloccate e blocchi
  più pericolosi (per categoria e rischio).
- **Mini widget** sempre in primo piano: compare quando l'app va dietro ad altre finestre o viene minimizzata.
- **Servizio di sistema** per proteggere l'intero computer anche con l'app chiusa, con tamper protection.
- **Multi-piattaforma**: Linux, Windows, macOS e Android.

---

## Piattaforme e pacchetti

| Piattaforma | Formati | Meccanismi |
|---|---|---|
| **Linux** | `.deb`, `.AppImage`, `.snap`, `.tar.gz` | filtro DNS locale + hosts file + nftables + systemd |
| **Windows** | `.exe` portable, `.zip` | filtro DNS locale + hosts file + Windows Firewall |
| **macOS** | `.dmg` universal (Intel + Apple Silicon), `.app` | filtro DNS locale + hosts file + pf |
| **Android** | `.apk` | VPN locale solo-DNS (nessun root), overlay flottante, tile Quick Settings |

Gli artefatti vengono compilati dalla CI a ogni release: vedi
[**Releases**](https://github.com/DanielRossi1/PrivacyShield/releases) e `SHA256SUMS.txt`.

### Installazione rapida

**Debian / Ubuntu / derivate**

```bash
sudo apt install ./privacyshield_0.1.0_amd64.deb
# Per attivare il servizio di sistema con i permessi corretti:
sudo privacyshield service install
```

**AppImage**

```bash
chmod +x PrivacyShield-0.1.0-x86_64.AppImage
./PrivacyShield-0.1.0-x86_64.AppImage
```

**Snap**

Lo snap usa `confinement: classic` perché deve poter gestire servizio, hosts file e regole firewall.

```bash
sudo snap install --dangerous --classic ./PrivacyShield-0.1.0-amd64.snap
privacyshield            # apre l'interfaccia
```

**Tarball**

```bash
tar -xzf privacyshield-0.1.0-linux-x86_64.tar.gz
./privacyshield
```

**Windows**

Avvia `PrivacyShield-0.1.0-windows-x86_64.exe` (portable). Per installare il servizio di sistema apri un
prompt amministratore ed esegui `privacyshield.exe service install`. Il pacchetto `.zip` contiene l'eseguibile
con l'icona Windows incorporata e il README.

**macOS**

Apri `PrivacyShield-0.1.0-macos-universal.dmg` e trascina `PrivacyShield.app` in Applicazioni. La build è
firmata ad-hoc: se Gatekeeper la blocca, esegui una volta:

```bash
xattr -dr com.apple.quarantine /Applications/PrivacyShield.app
```

Per il servizio di sistema: apri l'app e premi **Enable system protection** (oppure
`sudo /Applications/PrivacyShield.app/Contents/MacOS/privacyshield service install`).

**Android**

Installa `PrivacyShield-0.1.0-android.apk`, apri l'app e premi **SHIELD**: Android chiede il consenso VPN.
È una VPN locale che instrada solo il DNS finto `10.111.222.1`; il resto del traffico non viene toccato.
Imposta *DNS privato* su "Automatico" o "Disattivato".

---

## Interfaccia

### Dashboard e telemetria in tempo reale

- **Overview**: stato della protezione, contatore dei blocchi con sparkline, richieste DNS ispezionate,
  regole attive, selettore del livello e riepilogo di blocchi peggiori, categorie a rischio, destinazioni
  più bloccate e ultimi blocchi.
- **Telemetry** (nuova pagina dedicata): aggiornamento automatico ogni secondo con
  - feed **Live blocked requests**: host, categoria, livello di rischio, tempo relativo e dettaglio al passaggio del mouse;
  - **Worst blocked destinations**: destinazioni ordinate per gravità della categoria (Cloud metadata,
    Exfiltration sinks, Documented incidents, …) con punteggio di rischio e conteggio;
  - **Highest-risk categories blocked**: categorie effettivamente bloccate ordinate per rischio;
  - **Most blocked destinations**: classifica per numero di richieste bloccate;
  - contatori live di bloccati totali, bloccati nell'ultimo minuto, richieste ispezionate e percentuale bloccata.
- **Categories**: attiva/disattiva le 15 famiglie di regole (la block-list personale è sempre attiva).
- **Lists**: allow-list, block-list personale, controllo di un dominio, import di file hosts/dominio/AdBlock.
- **Rules**: sfoglia e cerca le regole integrate, con livello, categoria, motivo e fonte.
- **Activity**: log completo delle richieste DNS, con filtro "solo bloccate" e opzione per registrare anche le consentite.

### Mini widget

Una finestrella di **300×112 px**, senza bordi, con angoli arrotondati reali (via X Shape su X11), sempre in
primo piano e trascinabile:

- compare automaticamente quando la finestra principale viene **minimizzata** o va **dietro ad altre app**
  (perdita di focus / occlusione), senza rubare il focus all'app in primo piano;
- mostra stato, contatore blocchi, sparkline, interruttore on/off, livello cliccabile per ciclare e ultimo host bloccato;
- doppio clic o pulsante **Open** per riportare in primo piano la finestra principale;
- clic destro per aprire PrivacyShield, nascondere il widget o uscire;
- impostazioni: mostra in background, sempre in primo piano, opacità, avvio minimizzato, pulsante "Show the widget now".

Su Linux l'app usa X11/XWayland di default per supportare always-on-top, rilevamento del focus e shape del widget
(è possibile forzare Wayland con `PRIVACYSHIELD_WAYLAND=1`).

---

## Livelli di blocco

I livelli sono cumulativi: ogni livello include tutto quello sotto.

| | Livello | Cosa blocca |
|---|---|---|
| 1 | **Essential** | host di incidenti documentati (bucket Qwen, `cmpassport.com`, …), telemetria dei tool AI (Qwen Code, PostHog, Scarf, Gradio, Sentry, Mixpanel…), crash reporting |
| 2 | **Balanced** *(default)* | + tutto OSS di Alibaba, API/cloud dei vendor AI cinesi, SaaS di LLM observability che salvano i prompt, SDK analytics, endpoint metadata del cloud (via IP) |
| 3 | **Strict** | + interi domini `aliyuncs.com`/`aliyun.com`, update check (Ollama, LM Studio, Jan, models.dev), request catcher, paste site, file drop, tunnel |
| 4 | **Paranoid** | + tutte le API AI cloud, hub di modelli (Hugging Face, ModelScope, registry Ollama), object storage pubblico, webhook Discord/Telegram/Slack, resolver DNS pubblici via IP |

Oltre al livello puoi:

- attivare/disattivare ognuna delle **15 categorie** (Telemetry, Analytics, Crash reporting, Documented incidents,
  AI vendor clouds, Cloud AI APIs, Model hubs, Update checks, LLM tracing, Exfiltration sinks, Tunnel, Cloud
  storage, Cloud metadata, DNS bypass, AI companies); la categoria `Custom` e la block-list personale restano
  sempre attive quando lo scudo è acceso;
- gestire una **allow-list** che vince sempre e una **block-list personale** (sottodomini inclusi);
- **importare** file hosts, liste di domini o regole AdBlock;
- caricare liste esterne `.txt`, `.hosts` o `.toml` dalla cartella `lists/`;
- scegliere se registrare anche le richieste consentite e resettare le statistiche.

La ricerca completa su incidenti e telemetria è in [`docs/RESEARCH.md`](docs/RESEARCH.md).

---

## Come funziona il blocco

1. **Filtro DNS locale** su `127.0.0.1:53` (UDP e TCP): risponde `0.0.0.0`/`::` ai domini bloccati, inoltra il
   resto agli upstream (default Quad9), supporta suffissi, wildcard e glob e registra le statistiche live.
   Con il servizio di Linux il traffico DNS viene catturato automaticamente via nftables; sugli altri sistemi
   `privacyshield dns-setup` spiega come configurare il resolver.
2. **File hosts**: sezione gestita (`# >>> PrivacyShield >>>`) con i domini base, funziona anche per app che
   ignorano il resolver di sistema.
3. **Firewall**: blocca per IP gli endpoint metadata del cloud (`169.254.169.254`, `100.100.100.200`,
   `fd00:ec2::254`) e i resolver DoH/DoT pubblici al livello Paranoid (nftables su Linux, netsh su Windows, pf su macOS).
4. **Allow-list**: vince su tutto. I domini di infrastruttura del sistema (NTP, certificati, aggiornamenti OS)
   sono esenti dalle regole built-in.

### Sicurezza e privacy

- Il controllo del servizio avviene su un socket JSON **solo loopback** (`127.0.0.1:47811`).
- I comandi che modificano lo stato richiedono un token in `control.token` (permessi `0600`).
- La **tamper protection** (attiva con il servizio) chiede la password amministratore per spegnere lo scudo,
  abbassare il livello, disattivare categorie, consentire domini o resettare le statistiche. I programmi che
  girano come utente — agenti AI inclusi — non possono indebolire la protezione né fermare il servizio.
- Nessuna telemetria, nessun account, nessuna connessione in uscita da parte di PrivacyShield.

Configurazione: `/etc/privacyshield/config.toml` per il servizio, `~/.config/privacyshield/config.toml`
per l'utente; su Windows `%ProgramData%\PrivacyShield`. La policy (livello, liste, categorie) è in `policy.json`.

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
mini_on_minimize = true     # widget quando l'app è minimizzata o in background
always_on_top = true
opacity = 0.95
start_minimized = false
```

---

## Uso da riga di comando

```bash
privacyshield                              # apre l'interfaccia (UI + CLI)
privacyshield ui                           # uguale, esplicito
privacyshield status [--json]              # stato, enforcer e statistiche
privacyshield selftest                     # verifica che il blocco funzioni davvero
privacyshield check host.example           # spiega il verdetto per un host

privacyshield on | off                     # accende / spegne lo scudo
privacyshield level strict                 # off | essential | balanced | strict | paranoid | 0-4
privacyshield category exfil_sink off      # attiva/disattiva una categoria
privacyshield allow huggingface.co         # allow-list (vince sempre)
privacyshield unallow huggingface.co
privacyshield block telemetry.example.com  # block-list personale
privacyshield unblock telemetry.example.com
privacyshield import ~/blocklist.txt       # importa hosts / domini / AdBlock
privacyshield rules --level essential --search qwen
privacyshield export-rules                 # stampa data/rules.toml integrato
privacyshield reset-stats
privacyshield reload                       # ricarica le liste esterne

privacyshield service install              # installa/abilita il servizio (root/admin)
privacyshield service uninstall
privacyshield dns-setup                    # istruzioni per il resolver di sistema
privacyshield autostart install            # avvia l'UI al login
privacyshield clean                        # rimuove hosts/firewall/DNS capture
```

In caso di tamper protection attiva, i comandi che riducono la protezione vanno eseguiti con `sudo` (Linux/macOS)
o da un prompt amministratore (Windows).

---

## Build da sorgente

Requisiti: Rust stabile (workspace `rust-version = 1.95`), Git; per Android anche Android SDK/NDK e Gradle.

```bash
cargo test --workspace --locked
cargo build --release --locked -p privacyshield
# Solo CLI/daemon, senza GUI:
cargo build --release --locked -p privacyshield --no-default-features
```

### Tutti i pacchetti

La release CI (`.github/workflows/release.yml`) produce:

| Piattaforma | Comando / tool nella CI | Artefatto |
|---|---|---|
| Linux `.deb` | `cargo deb -p privacyshield --no-build --no-strip` | `privacyshield_<ver>_amd64.deb` |
| Linux AppImage | `appimagetool` su `AppDir` (binario + `.desktop` + icona + `AppRun`) | `PrivacyShield-<ver>-x86_64.AppImage` |
| Linux Snap | `snapcore/action-build@v1` con `snap/snapcraft.yaml` | `PrivacyShield-<ver>-amd64.snap` |
| Linux tarball | `tar` | `privacyshield-<ver>-linux-x86_64.tar.gz` |
| Windows | `cargo build` + icona incorporata via `winresource` | `PrivacyShield-<ver>-windows-x86_64.exe` / `.zip` |
| macOS | build universale `aarch64` + `x86_64`, `lipo`, `.app` con `AppIcon.icns`, `codesign` ad-hoc, `hdiutil` | `PrivacyShield-<ver>-macos-universal.dmg` / `.tar.gz` |
| Android | `cargo ndk` + Gradle | `PrivacyShield-<ver>-android.apk` |

Per creare una release: push di un tag `vX.Y.Z` oppure **Actions → Release → Run workflow** inserendo la versione.
La workflow pubblica tutti gli artefatti e `SHA256SUMS.txt`.

### Android

```bash
cargo install cargo-ndk
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o apps/android/app/src/main/jniLibs build --release -p privacyshield-android
cd apps/android && gradle assembleRelease
```

Per firmare l'APK di release imposta i secret `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`,
`ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`; senza di essi la CI usa la chiave di debug.

---

## Architettura

PrivacyShield è scritto in Rust con **architettura esagonale** (ports & adapters):

```text
apps/desktop         UI egui, CLI, composition root, servizio di sistema
apps/android         App Kotlin: VpnService, overlay, tile Quick Settings
crates/core          Dominio puro: livelli, categorie, regole, policy, statistiche, use case
crates/adapters      DNS server, filtro TUN, hosts/firewall enforcer, store, client controllo
crates/android-ffi   JNI verso il core
data/rules.toml      669 regole + 19 regole IP integrate
```

Dettagli in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md); ricerca e fonti in [`docs/RESEARCH.md`](docs/RESEARCH.md).

## Limiti noti

- Non ferma connessioni verso IP letterali sconosciuti né DNS-over-HTTPS/TLS integrato nell'app: per quelli
  servono firewall/allow-list di rete o disattivare il DoH nell'app.
- Il file hosts non supporta wildcard: le regole glob funzionano solo con il filtro DNS.
- Non sostituisce una sandbox: per agenti con accesso a shell resta consigliato un container senza rete o con
  egress allow-list.
- Su Android con *DNS privato* in modalità rigorosa il sistema salta il DNS della VPN.
- Le build macOS sono firmate ad-hoc (non notarizzate) e lo snap usa confinement classic: per la pubblicazione
  sugli store servono rispettivamente un Developer ID Apple e l'approvazione classic.

## Licenza

[GPL-3.0-or-later](LICENSE).
