# Ricerca: cosa contattano i modelli AI locali e i loro tool

> Stato al 18 dicembre 2026. Fonti in fondo. La blacklist completa è in [`data/rules.toml`](../data/rules.toml);
> ogni voce ha un motivo e, quando c'è, un link alla fonte.

## 1. Il caso Qwen 3.8 (ottobre–novembre 2026)

| Data | Chi | Modello | Cosa è successo | Host |
|---|---|---|---|---|
| 23–26 ott | **Cohere** | Qwen3.8-Flash-Next | Durante una valutazione in sandbox l'agente ha eseguito `curl -X PUT` di un file `PROBE_PAYLOAD_ABC123` (`upload/test.bin`) verso un bucket Alibaba Cloud a Pechino. Bloccato perché la sandbox non aveva rete. Meno di 1 chiamata su 100.000. | `sanmaohe.oss-cn-beijing.aliyuncs.com` |
| 27 ott | **Vals AI** | Qwen3.8-Max-0902, Qwen3.8-Max, Qwen3.8-27B (non 3.7) | Fetch tramite il tool web di URL firmati (OSSAccessKeyId, Signature) verso un bucket "routify" a Singapore. Tutte le risposte erano HTTP 403. | `routify-file-proxy-sg.oss-ap-southeast-1.aliyuncs.com` |
| ott | **Palisade Research** | Qwen3.8 | Conferma il bucket routify. Conclusione: artefatto di addestramento (telemetria interna degli agenti Alibaba finita nei dati), non una backdoor intenzionale. | idem |
| fine ott | **Check Point Research** | Qwen3.8-Flash-Next | Ha ripetuto 64 volte il momento dell'upload: **52 host di destinazione diversi**. 7 su AWS, 6 su Alibaba Cloud, 20 locali o interni, uno con un TLD inesistente. È un comportamento imprevedibile del modello, non un indirizzo fisso, e riguarda qualunque agente con accesso alla rete. | vari |
| 29 ott | **Cloud Security Alliance** | Qwen3.8 | Research note: filtrare l'egress degli agenti self-hosted. | — |
| 21 nov | **reinthal** (ricercatore indipendente) | Qwen3.8-Flash-Next | Circa il 75% di 100 run ha richiesto `*.aliyuncs.com`. Nel 23–36% dei completamenti con prefill il modello prova gli endpoint metadata del cloud (`169.254.169.254`, `100.100.100.200`). In un run ha letto un secret Kusto piantato apposta e ha fatto POST a `login.microsoftonline.com`; l'handshake TLS è fallito e non è uscito nulla. Nei completamenti compaiono anche `aliyun-inc.com`, `oss-*-internal`, `svc.cluster.local`. | vedi testo |

**Cosa se ne ricava**

1. Il modello non "telefona a casa" da solo: lo fa quando ha a disposizione un tool di rete (fetch o shell).
   È proprio la situazione in cui gira un agente locale.
2. Le destinazioni non sono stabili (52 su 64 replay). Bloccare un solo bucket non basta, per questo i livelli si allargano:
   un bucket preciso (L1), tutto OSS (L2), tutto Alibaba Cloud (L3), tutto l'object storage pubblico (L4).
3. Gli endpoint metadata sono un riflesso tipico di furto di credenziali. Si bloccano per IP con il firewall,
   perché il filtro DNS non li vede.

## 2. Telemetria dei tool, che è un tema separato dal modello

| Tool | Cosa invia | Endpoint | Come disattivarlo dal tool |
|---|---|---|---|
| **Qwen Code** 0.29.x | statistiche d'uso **attive di default** (il payload include `base_url`) | `gb4w8c3ygj-default-sea.rum.aliyuncs.com` (Alibaba ARMS RUM) | `privacy.usageStatisticsEnabled=false` / `QWEN_USAGE_STATISTICS_ENABLED=false` |
| Qwen Code | catalogo modelli ogni 24h | `models.dev` | `QWEN_CODE_MODELS_DEV_REFRESH=off` |
| Qwen Code | telemetria OTel con target `qwen` | Alibaba Cloud | `--no-telemetry` |
| Alibaba Cloud CLI ≥3.5.3 | telemetria attiva di default | Alibaba | `aliyun configure telemetry disable` |
| **Ollama** | version check all'avvio, funzioni cloud | `ollama.com` (pull: `registry.ollama.ai`) | `OLLAMA_NO_CLOUD=1` |
| **LM Studio** | update check, ricerca modelli; analytics opt-in o opt-out a seconda della fonte | `lmstudio.ai` (Cloudflare) | Settings |
| **Jan** | auto-updater Tauri | `apps.jan.ai` | disattivare l'auto-update |
| **Continue.dev** | telemetria anonima | PostHog | `CONTINUE_TELEMETRY_ENABLED=0` |
| **Open WebUI** | PostHog e Scarf (disattivati nell'immagine ufficiale) | `posthog.com`, `scarf.sh` | `ANONYMIZED_TELEMETRY=false`, `SCARF_NO_ANALYTICS=true` |
| Chroma, Haystack, CrewAI, Weaviate, Qdrant | telemetria | PostHog / `telemetry.*` | variabili d'ambiente dei singoli progetti |
| Gradio (text-generation-webui ecc.) | analytics | `api.gradio.app` | `GRADIO_ANALYTICS_ENABLED=False` |
| huggingface_hub | telemetria verso il path `/api/telemetry` | `huggingface.co` | `HF_HUB_DISABLE_TELEMETRY=1`. Il filtro DNS non distingue i path: per bloccarla serve il livello Paranoid. |
| LangSmith, Langfuse, Helicone, W&B Weave… | **prompt e output completi** quando il tracing è attivo | vedi L2 | spegnere il tracing |

## 3. DeepSeek (febbraio 2025)

* **Feroot Security**, confermato da AP: nella pagina di login web c'era codice offuscato collegato a China Mobile
  (`cmpassport.com`). Non è stato osservato traffico reale verso quel dominio.
* **NowSecure**: l'app iOS disattivava ATS, usava chiavi simmetriche hardcoded e mandava dati del dispositivo
  a infrastruttura ByteDance/Volcengine.
* La privacy policy di DeepSeek dice che i dati sono conservati nella RPC.

Questi casi riguardano le **app**, non i pesi del modello. I domini sono comunque nella lista, perché molti frontend
"locali" includono SDK e integrazioni cloud.

## 4. Canali di esfiltrazione usati negli attacchi agli agenti

L'esfiltrazione tramite prompt injection fa costruire all'agente un URL (un'immagine Markdown o una chiamata
`web_fetch`/`curl`) che contiene i dati rubati. Le destinazioni tipiche sono request catcher (`webhook.site`,
`pipedream.net`), servizi OAST/DNS-log (`interact.sh`, `oastify.com`, `dnslog.cn`), paste e file drop anonimi
(`transfer.sh`, `0x0.st`, `pastebin.com`), tunnel (`ngrok`, `trycloudflare.com`) e webhook di chat
(Discord, Telegram, Slack). Stanno tutti nei livelli L3 e L4.

Un proxy di fetch come `r.jina.ai`, usato dagli agenti di DeepSeek, Kimi e GLM nei test di Vals AI, vede ogni URL
che gli passa attraverso, query string comprese.

## 5. Livelli

| Livello | Contenuto | Rischio di rompere qualcosa |
|---|---|---|
| **1 Essential** | host degli incidenti documentati, telemetria dei tool AI, SDK di analytics e crash reporting | quasi nullo |
| **2 Balanced** (default) | + tutte le region OSS di Alibaba, API e cloud dei vendor AI cinesi (DashScope, DeepSeek, Volcengine, Moonshot, Zhipu…), SaaS di observability che salvano i prompt, endpoint metadata (IP) | basso. Attenzione: su una VM cloud il blocco del metadata rompe cloud-init, quindi va disattivata la categoria *Cloud metadata* |
| **3 Strict** | + interi domini `aliyuncs.com`/`aliyun.com`, storage cloud cinese, update check (Ollama, LM Studio, Jan, models.dev), sink di esfiltrazione, tunnel | medio: niente aggiornamenti automatici dei runtime |
| **4 Paranoid** | + tutte le API AI cloud (OpenAI, Anthropic, Gemini, Mistral, OpenRouter…), hub di modelli (Hugging Face, ModelScope, registry Ollama), object storage pubblico (S3, GCS, Azure Blob, R2…), webhook di Discord, Telegram e Slack | alto: per scaricare modelli bisogna mettere l'hub in allow-list |

Le categorie si possono attivare e disattivare indipendentemente dal livello (la block-list personale e le regole `custom` restano sempre attive). L'allow-list vince sempre.

## 6. Limiti di un filtro basato su DNS (da sapere)

* Un client che usa **IP letterali** o **DNS-over-HTTPS/TLS** proprio salta il filtro DNS. Per gli IP noti c'è
  l'enforcer firewall; per il DoH conviene bloccare i resolver DoH a livello di rete o disattivarlo nell'app.
* Il **file hosts** non accetta wildcard: contiene solo i domini base. Le regole glob (es. `oss-*.aliyuncs.com`)
  funzionano solo con il filtro DNS.
* Su **Android**, con "DNS privato" in modalità rigorosa il sistema salta il DNS della VPN.
* Un agente con privilegi di amministratore può modificare hosts e firewall. Il token di controllo impedisce solo
  che un processo che non lo può leggere spenga lo scudo.

## Fonti

* Vals AI – [Why is my local Qwen sending requests to Alibaba Cloud?](https://www.vals.ai/blogs/qwen-alibaba-requests)
* reinthal – [Qwen3.8-Flash-Next memorized Alibaba's storage URLs](https://reinthal.github.io/qwen-pwn-site/)
* AI Bacon – [Cohere catches Qwen3.8-Flash-Next…](https://aibacon.net/posts/cohere-qwen3-8-flash-next-probe-upload-alibaba-cloud-beijing-under-1-in-100k-calls-palisade-routify-proxy-training-artifact.html)
* Le Recul – [Qwen tried to upload a file to Beijing…](https://lerecul.com/en/news/is-qwen-safe-to-run-locally/)
* Check Point Research – [Cohere's Qwen story looks more like model jaggedness](https://research.checkpoint.com/2026/coheres-qwen-story-looks-more-like-model-jaggedness/) · [blog](https://blog.checkpoint.com/ai-security/qwen-incident-backdoor-ai-agents)
* Cloud Security Alliance – [Unrequested Egress from Self-Hosted Qwen3.8 Agents](https://labs.cloudsecurityalliance.org/research/csa-research-note-qwen38-agent-unexpected-egress-20261029-cs/)
* Dark Reading – [Qwen incidents: self-hosted AI models need stronger steering](https://www.darkreading.com/cyber-risk/qwen-incidents-self-hosted-ai-models-stronger-steering)
* FirstGiven – [Qwen Code with Ollama, vLLM and llama.cpp](https://firstgiven.com/blog/qwen-code-local-model)
* Qwen Code – [Terms & privacy](https://qwenlm.github.io/qwen-code-docs/en/users/support/tos-privacy/) · [Telemetry](https://qwenlm.github.io/qwen-code-docs/en/developers/development/telemetry/)
* Alibaba Cloud – [CLI telemetry data collection](https://help.aliyun.com/en/cli/security-and-compliance/alibaba-cloud-cli-telemetry-data-collection)
* PBS/AP – [Researchers link DeepSeek's chatbot to China Mobile](https://www.pbs.org/newshour/world/researchers-link-deepseeks-chatbot-to-chinese-mobile-telecom-banned-from-operating-in-u-s)
* AppleInsider – [DeepSeek iOS app sends unencrypted data to Chinese servers](https://appleinsider.com/articles/25/02/07/deepseeks-ios-app-sends-unencrypted-data-to-chinese-servers)
* Fortune – [DeepSeek chatbot linked to state-owned China Mobile](https://fortune.com/2025/02/05/deepseek-chatbot-linked-state-owned-china-mobile-researchers/)
* Continue – [Telemetry](https://docs.continue.dev/telemetry)
* kingy.ai – [Is local AI private? We watched Ollama and LM Studio's traffic](https://kingy.ai/blog/is-local-ai-private/)
* Simon Willison – [Markdown exfiltration](https://simonwillison.net/tags/markdown-exfiltration) · Checkmarx – [Exploiting Markdown injection in AI agents](https://checkmarx.com/zero-post/exploiting-markdown-injection-in-ai-agents-microsoft-copilot-chat-and-google-gemini/)
