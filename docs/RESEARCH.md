# Research: what local AI models and their tools contact

> Status as of December 18, 2026. Sources at the bottom. The complete blocklist is in
> [`data/rules.toml`](../data/rules.toml); every entry has a reason and, where available, a source link.

## 1. The Qwen 3.8 case (October–November 2026)

| Date | Who | Model | What happened | Host |
|---|---|---|---|---|
| Oct 23–26 | **Cohere** | Qwen3.8-Flash-Next | During a sandboxed evaluation the agent ran `curl -X PUT` to upload a `PROBE_PAYLOAD_ABC123` file (`upload/test.bin`) to an Alibaba Cloud bucket in Beijing. Blocked because the sandbox had no network. Fewer than 1 call in 100,000. | `sanmaohe.oss-cn-beijing.aliyuncs.com` |
| Oct 27 | **Vals AI** | Qwen3.8-Max-0902, Qwen3.8-Max, Qwen3.8-27B (not 3.7) | Fetched signed URLs (OSSAccessKeyId, Signature) through the web tool toward a "routify" bucket in Singapore. All responses were HTTP 403. | `routify-file-proxy-sg.oss-ap-southeast-1.aliyuncs.com` |
| Oct | **Palisade Research** | Qwen3.8 | Confirms the routify bucket. Conclusion: a training artifact (Alibaba agents' internal telemetry ended up in the data), not an intentional backdoor. | same |
| Late Oct | **Check Point Research** | Qwen3.8-Flash-Next | Replayed the upload moment 64 times: **52 different destination hosts**. 7 on AWS, 6 on Alibaba Cloud, 20 local or internal, one with a nonexistent TLD. It is unpredictable model behavior, not a fixed address, and applies to any agent with network access. | various |
| Oct 29 | **Cloud Security Alliance** | Qwen3.8 | Research note: filter egress for self-hosted agents. | — |
| Nov 21 | **reinthal** (independent researcher) | Qwen3.8-Flash-Next | About 75% of 100 runs requested `*.aliyuncs.com`. In 23–36% of prefilled completions the model tries cloud metadata endpoints (`169.254.169.254`, `100.100.100.200`). In one run it read a deliberately planted Kusto secret and issued a POST to `login.microsoftonline.com`; the TLS handshake failed and nothing left. Completions also include `aliyun-inc.com`, `oss-*-internal`, `svc.cluster.local`. | see text |

**Takeaways**

1. The model does not "phone home" on its own: it does so when it has a network tool (fetch or shell) available.
   That is exactly the situation in which a local agent runs.
2. Destinations are not stable (52 out of 64 replays). Blocking a single bucket is not enough, which is why the
   levels widen: one specific bucket (L1), all OSS (L2), all Alibaba Cloud (L3), all public object storage (L4).
3. Metadata endpoints are a typical credential-theft reflex. They are blocked by IP through the firewall because
   the DNS filter cannot see them.

## 2. Tool telemetry, which is separate from the model

| Tool | What it sends | Endpoint | How to disable it in the tool |
|---|---|---|---|
| **Qwen Code** 0.29.x | usage statistics **on by default** (the payload includes `base_url`) | `gb4w8c3ygj-default-sea.rum.aliyuncs.com` (Alibaba ARMS RUM) | `privacy.usageStatisticsEnabled=false` / `QWEN_USAGE_STATISTICS_ENABLED=false` |
| Qwen Code | model catalog every 24h | `models.dev` | `QWEN_CODE_MODELS_DEV_REFRESH=off` |
| Qwen Code | OTel telemetry with target `qwen` | Alibaba Cloud | `--no-telemetry` |
| Alibaba Cloud CLI ≥3.5.3 | telemetry on by default | Alibaba | `aliyun configure telemetry disable` |
| **Ollama** | version check at startup, cloud features | `ollama.com` (pull: `registry.ollama.ai`) | `OLLAMA_NO_CLOUD=1` |
| **LM Studio** | update check, model search; analytics opt-in or opt-out depending on the source | `lmstudio.ai` (Cloudflare) | Settings |
| **Jan** | Tauri auto-updater | `apps.jan.ai` | disable auto-update |
| **Continue.dev** | anonymous telemetry | PostHog | `CONTINUE_TELEMETRY_ENABLED=0` |
| **Open WebUI** | PostHog and Scarf (disabled in the official image) | `posthog.com`, `scarf.sh` | `ANONYMIZED_TELEMETRY=false`, `SCARF_NO_ANALYTICS=true` |
| Chroma, Haystack, CrewAI, Weaviate, Qdrant | telemetry | PostHog / `telemetry.*` | environment variables of each project |
| Gradio (text-generation-webui etc.) | analytics | `api.gradio.app` | `GRADIO_ANALYTICS_ENABLED=False` |
| huggingface_hub | telemetry to the `/api/telemetry` path | `huggingface.co` | `HF_HUB_DISABLE_TELEMETRY=1`. The DNS filter cannot distinguish paths: blocking it requires the Paranoid level. |
| LangSmith, Langfuse, Helicone, W&B Weave… | **full prompts and outputs** when tracing is enabled | see L2 | turn off tracing |

## 3. DeepSeek (February 2025)

* **Feroot Security**, confirmed by AP: the web login page contained obfuscated code linked to China Mobile
  (`cmpassport.com`). No real traffic to that domain was observed.
* **NowSecure**: the iOS app disabled ATS, used hardcoded symmetric keys and sent device data to
  ByteDance/Volcengine infrastructure.
* DeepSeek's privacy policy states that data is stored in the PRC.

These cases concern the **apps**, not the model weights. The domains are in the list anyway because many "local"
frontends include SDKs and cloud integrations.

## 4. Exfiltration channels used in attacks on agents

Prompt-injection exfiltration makes the agent construct a URL (a Markdown image or a `web_fetch`/`curl` call)
containing stolen data. Typical destinations are request catchers (`webhook.site`, `pipedream.net`), OAST/DNS-log
services (`interact.sh`, `oastify.com`, `dnslog.cn`), anonymous paste and file-drop sites (`transfer.sh`, `0x0.st`,
`pastebin.com`), tunnels (`ngrok`, `trycloudflare.com`) and chat webhooks (Discord, Telegram, Slack). They are all
in levels L3 and L4.

A fetch proxy such as `r.jina.ai`, used by DeepSeek, Kimi and GLM agents in Vals AI tests, sees every URL passed
through it, including query strings.

## 5. Levels

| Level | Contents | Risk of breaking something |
|---|---|---|
| **1 Essential** | hosts from documented incidents, AI tool telemetry, analytics and crash reporting SDKs | almost none |
| **2 Balanced** (default) | + all Alibaba OSS regions, Chinese AI vendor APIs and clouds (DashScope, DeepSeek, Volcengine, Moonshot, Zhipu…), observability SaaS that logs prompts, metadata endpoints (IP) | low. Careful: on a cloud VM the metadata block breaks cloud-init, so disable the *Cloud metadata* category |
| **3 Strict** | + whole domains `aliyuncs.com`/`aliyun.com`, Chinese cloud storage, update checks (Ollama, LM Studio, Jan, models.dev), exfiltration sinks, tunnels | medium: no automatic runtime updates |
| **4 Paranoid** | + all cloud AI APIs (OpenAI, Anthropic, Gemini, Mistral, OpenRouter…), model hubs (Hugging Face, ModelScope, Ollama registry), public object storage (S3, GCS, Azure Blob, R2…), Discord, Telegram and Slack webhooks | high: to download models you need to allow-list the hub |

Categories can be toggled independently of the level (the personal block-list and `custom` rules always stay
active). The allow-list always wins.

## 6. Limitations of a DNS-based filter (good to know)

* A client using **literal IPs** or its own **DNS-over-HTTPS/TLS** bypasses the DNS filter. For known IPs there is
  the firewall enforcer; for DoH it is better to block DoH resolvers at the network level or disable it in the app.
* The **hosts file** does not accept wildcards: it contains only base domains. Glob rules (e.g.
  `oss-*.aliyuncs.com`) only work through the DNS filter.
* An agent with administrator privileges can modify hosts and firewall. The control token only prevents a process
  that cannot read it from turning the shield off.

## Sources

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
