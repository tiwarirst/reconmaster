<div align="center">

```text
██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗ █████╗ ██╗
██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║██╔══██╗██║
██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║███████║██║
██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║██╔══██║██║
██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██║  ██║██║
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝
```

**AI-Augmented Attack Surface Intelligence & Automated Reconnaissance Platform**

*Async Orchestration · Asset Correlation · Threat Intelligence · Local/Remote LLM Reasoning*

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Version](https://img.shields.io/badge/Version-1.0.0%20(Genesis)-0A7EA4?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux%20%7C%20Linux%20%7C%20Windows-111827?style=for-the-badge&logo=linux&logoColor=white)
![AI](https://img.shields.io/badge/AI-Ollama%20%7C%20Local%20%26%20Remote%20GPU-6D28D9?style=for-the-badge)
![Architecture](https://img.shields.io/badge/Engine-AsyncIO%20%7C%20Event--Driven-EA580C?style=for-the-badge)

</div>

---

**ReconAI** is an enterprise-grade, modular attack surface intelligence platform built for offensive security engagements, bug bounty workflows, and continuous perimeter auditing. It combines an asynchronous, event-driven reconnaissance pipeline with SQLite-backed asset correlation, automated Proof-of-Concept (PoC) generation, quantitative risk scoring, and privacy-preserving LLM reasoning via local or remote Ollama deployments.

---

## Table of Contents

- [Core Capabilities](#core-capabilities)
- [Platform Architecture](#platform-architecture)
- [Installation & Deployment](#installation--deployment)
- [CLI Command Reference](#cli-command-reference)
- [Scan Modes & Profiles](#scan-modes--profiles)
- [Interactive AI Interfaces](#interactive-ai-interfaces)
- [Module Catalogue](#module-catalogue)
- [Intelligence, Correlation & Risk Scoring](#intelligence-correlation--risk-scoring)
- [Output & Reporting](#output--reporting)
- [MCP Server Integration](#mcp-server-integration)
- [Configuration & Remote GPU Setup](#configuration--remote-gpu-setup)
- [External Tool Ecosystem](#external-tool-ecosystem)
- [Optional OSINT API Keys](#optional-osint-api-keys)
- [Additional Documentation](#additional-documentation)
- [Authorized Use & Legal Notice](#authorized-use--legal-notice)

---

## Core Capabilities

| Pillar | Description |
|---|---|
| **Fail-Safe Execution** | Every external binary integration includes a pure-Python fallback. Missing binaries gracefully degrade without aborting the pipeline. |
| **Database-Mediated Handoff** | Modules read and persist structured findings into a per-scan SQLite database (`reconai.db`), enabling cross-stage enrichment, delta comparisons, and offline re-reporting. |
| **Scope Enforcement** | Supports permissive discovery mode for deep correlation or `--strict-scope` / `--scope-file` YAML boundaries to prevent out-of-scope traffic. |
| **Attack Surface Correlation** | Maps relationships across `Subdomain → IP → Port/Service → Technology → Cloud Asset → Vulnerability` and computes prioritized multi-hop attack paths. |
| **Actionable Exploitation Intel** | Enriches findings with NVD CVE lookups, ExploitDB/CISA KEV/Metasploit references, and generates runnable cURL, Python, Nuclei YAML, and raw HTTP PoCs. |
| **100% Private AI Stack** | Connects to local or remote GPU Ollama instances for executive summaries, kill-chain synthesis, WAF evasion advisories, false-positive verification, and interactive copilot sessions. |

---

## Platform Architecture

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                              R E C O N A I                                 │
├────────────────────┬─────────────────────────────────┬─────────────────────┤
│     CLI & TUI      │        Core Orchestrator        │   AI & Intel Layer  │
│                    │                                 │                     │
│  reconai scan      │  ┌───────────────────────────┐  │  ┌───────────────┐  │
│  reconai nexus     │  │   ScopeManager & Config   │  │  │ OllamaAdapter │  │
│  reconai shell     │  └─────────────┬─────────────┘  │  │ (Local / GPU) │  │
│  reconai report    │                ▼                │  └───────┬───────┘  │
│  reconai compare   │  ┌───────────────────────────┐  │          ▼          │
│  reconai doctor    │  │  AsyncIO EventBus         │  │  • Analyzer         │
│  reconai mcp       │  │  & ModuleRegistry         │  │  • NexusAgent       │
│                    │  └─────────────┬─────────────┘  │  • ShellAgent       │
│  Dedicated Pipes:  │                ▼                │  • ThreatProfiler   │
│  subs │ ports      │  ┌───────────────────────────┐  │  • DefensiveAdvisor │
│  web  │ cloud      │  │  CommandRunner & Stealth  │  │  • FuzzOptimizer    │
│  vuln              │  │  (Rate Limits & Jitter)   │  │  • Verifier         │
│                    │  └─────────────┬─────────────┘  │  • Copilot          │
│                    │                ▼                │                     │
│                    │  ┌───────────────────────────┐  │  ┌───────────────┐  │
│                    │  │  SQLite (reconai.db)      │◄─┼──┤ PoCGenerator  │  │
│                    │  │  & CorrelationEngine      │  │  │ CVELookup     │  │
│                    │  └─────────────┬─────────────┘  │  │ ExploitLookup │  │
│                    │                ▼                │  └───────────────┘  │
│                    │   HTML │ JSON │ MD │ CSV │ PoCs │                     │
└────────────────────┴─────────────────────────────────┴─────────────────────┘
```

---

## Installation & Deployment

### Prerequisites

- **Python**: `3.10` or higher (`3.11+` recommended)
- **OS**: Kali Linux / Debian / Ubuntu (primary), macOS, or Windows
- **Optional**: [Ollama](https://ollama.ai) for AI capabilities, plus standard security binaries (`subfinder`, `httpx`, `naabu`, `nmap`, `nuclei`, etc.)

### Automated Deployment (Kali Linux / Ubuntu)

```bash
git clone https://github.com/tiwarirst/reconmaster.git
cd reconmaster
chmod +x install.sh
./install.sh
```

The deployment script creates a `.venv` virtual environment, installs Python dependencies, installs the `reconai` CLI entrypoint, and audits system security binaries and wordlists (`/usr/share/seclists`, `/usr/share/wordlists`).

### Standard Python Environment Deployment

```bash
python3 -m venv .venv
source .venv/bin/activate          # Linux / macOS
# .venv\Scripts\Activate.ps1       # Windows PowerShell

pip install --upgrade pip
pip install .

# Optional: install Playwright for headless browser & authenticated SPA crawling
pip install ".[browser]"
playwright install chromium
```

### Verify Environment

```bash
reconai --version
reconai doctor
```

`reconai doctor` audits Python version, installed CLI binaries (including resolving `httpx-toolkit` cleanly without Python virtualenv `httpx` shadowing), and system readiness.

---

## CLI Command Reference

### Reconnaissance Pipelines

| Command | Description | Example |
|---|---|---|
| `reconai scan <target>` | Full orchestrated scan across selectable modes & profiles | `reconai scan example.com -m standard --ai` |
| `reconai subs <target>` | Dedicated passive + active subdomain intelligence pipeline | `reconai subs example.com` |
| `reconai ports <target>` | Dedicated port, service, banner, and CDN pipeline | `reconai ports example.com -p standard` |
| `reconai web <target>` | Dedicated web attack surface, crawling, fuzzing, and screenshots | `reconai web https://example.com` |
| `reconai cloud <target>` | Dedicated multi-cloud exposure, takeover, SSRF, and IAM pipeline | `reconai cloud example.com --ai` |
| `reconai vuln <target>` | Dedicated vulnerability, secrets, XSS, SQLi, and CVE pipeline | `reconai vuln https://example.com --ai` |

Common scan flags: `-m/--mode`, `-p/--profile`, `--timeout <sec>`, `--dry-run`, `--ai`, `--ai-url <url>`, `--ai-model <name>`, `--strict-scope`, `--scope-file <yaml>`, `--config <yaml>`.

### Intelligence, Post-Processing & Reporting

| Command | Description | Example |
|---|---|---|
| `reconai report <scan_id_or_path>` | Generate/regenerate HTML, Markdown, JSON, CSV reports and PoCs | `reconai report 20261203_120000_abc123 --ai` |
| `reconai ai <target_or_scan_id>` | Run or re-run AI executive summary & attack-chain analysis | `reconai ai 20261203_120000_abc123` |
| `reconai exploit <scan_id> <title>` | Generate targeted PoC + advanced exploitation guidance for a finding | `reconai exploit 20261203_120000_abc123 "XSS"` |
| `reconai verify <scan_id_or_path>` | AI false-positive triage and confidence verification | `reconai verify 20261203_120000_abc123` |
| `reconai threat-profile <scan>` | Adversary emulation & MITRE ATT&CK threat actor mapping | `reconai threat-profile 20261203_120000_abc123` |
| `reconai prioritize <scan>` | Rank discovered URLs/APIs by fuzzing & exploitation leverage | `reconai prioritize 20261203_120000_abc123 --limit 25` |
| `reconai waf-advisor <scan>` | Analyze perimeter defenses, WAF signatures & origin IP leaks | `reconai waf-advisor 20261203_120000_abc123` |
| `reconai compare <old_id> <new_id>` | Delta comparison of subdomains, ports & cloud assets across scans | `reconai compare scan_old scan_new` |

### AI Operations, Utilities & Onboarding

| Command | Description |
|---|---|
| `reconai nexus` | Launch NEXUS AI Security Operations terminal (`autopilot`, `copilot`, `manual`) |
| `reconai shell` | Launch Natural Language Security Shell (`agent_workspace/` session runner) |
| `reconai chat <scan>` / `reconai copilot <scan>` | Interactive Red Team AI Copilot scoped to a completed scan |
| `reconai agent <scan>` | Autonomous Red Team operation planner for a completed scan |
| `reconai mcp` | Start the JSON-RPC 2.0 Model Context Protocol (MCP) server over stdio |
| `reconai doctor` | Audit external security binary availability and environment health |
| `reconai help [command]` / `examples` / `quickstart` | Built-in command reference, operational recipes, and onboarding guide |

---

## Scan Modes & Profiles

### Scan Modes (`-m / --mode`)

| Mode | Modules | Operational Purpose |
|---|---|---|
| `passive` | 10 | Zero-touch OSINT (DNS, WHOIS, ASN, CT logs, Wayback/GAU, ParamSpider, DNSx, OSINT Fusion, Email Sec, SaaS) |
| `light` | 10 | Passive OSINT combined with live HTTP probing (`http_probe`) |
| `standard` | 23 | Balanced default: OSINT, HTTP/TLS probing, Naabu + Nmap ports, CDN, tech/headers/WAF, crawl, dirs, APIs, CVEs, screenshots |
| `deep` | 38 | Complete 7-stage pipeline: active subdomain brute-force, Katana, ffuf, Arjun, JS secrets, cloud/IAM/SSRF, Nuclei, SQLMap, Dalfox |
| `browser` | 14 | Standard recon enhanced with headless/CDP browser & SPA crawling (`browser_recon`, `host_browser_crawler`) |
| `authenticated` | 11 | Authenticated SPA crawling using an existing Chrome CDP session on port `9222` |
| `cloud` | 12 | DNS baseline + CDN classifier, multi-cloud buckets, `cloud_enum`, Subzy takeover, secrets, IMDS SSRF, IAM analyzer, Nuclei |
| `subs` | 6 | High-speed subdomain enumeration & validation (`dns_enum`, CT logs, archive, `dnsx`, `tls_probe`, active subdomains) |
| `ports` | 5 | Network perimeter mapping (`dns_enum`, `dnsx`, `naabu`, `nmap`, `cdn_classifier`) |
| `web` | 10 | Deep web surface discovery, tech fingerprinting, directory/parameter mining, dev artifacts, and screenshots |
| `vuln` | 9 | Offensive validation (`nuclei`, `secrets`, `dalfox`, `sqlmap`, `subzy`, CVE intelligence) |

### Port Scan Profiles (`-p / --profile`)

| Profile | Nmap Configuration | Best For |
|---|---|---|
| `quick` *(default)* | `-T4 --top-ports 100 -sV --version-light` | Rapid triage and CI/CD gates |
| `standard` | `-T3 --top-ports 1000 -sV` | General attack surface assessments |
| `service` | `-T3 -sV -sC --top-ports 1000` | Service enumeration with default NSE scripts |
| `full` | `-T3 -p- -sV -sC` | Exhaustive 65,535-port engagements |

---

## Interactive AI Interfaces

### NEXUS Operations Terminal (`reconai nexus`)

NEXUS dynamically catalogs installed Kali/security tools (`PATH`, `/usr/share/kali-menu`, `dpkg -l`, plus a 300+ tool knowledge base) and executes missions across three selectable modes:

| Mode | Command | Behavior |
|---|---|---|
| **Autopilot** | `reconai nexus --mode autopilot` | Decomposes natural-language mission goals into MITRE ATT&CK phases and executes via a ReAct loop. |
| **Copilot** *(default)* | `reconai nexus --mode copilot` | Proposes each command and rationale; waits for operator approval (`approve` / `run` / `next`). |
| **Manual + AI** | `reconai nexus --mode manual` | Operator executes arbitrary shell/tool commands (`exec ...`); AI monitors output, extracts findings, and recommends pivots. |

### Natural Language Shell (`reconai shell`)

Translates plain-English security tasks into concrete tool executions, parses results into `agent_workspace/`, and summarizes actionable findings.

---

## Module Catalogue

<details>
<summary><strong>Passive Reconnaissance — 10 Modules (<code>reconai/modules/passive/</code>)</strong></summary>

| Module | Capability |
|---|---|
| `dns_enum` | Full DNS record resolution (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SOA`, `CAA`, `PTR`, `SRV`) & zone transfer checks |
| `whois` | WHOIS & RDAP domain registration, registrar, and nameserver attribution |
| `asn_enum` | BGP ASN lookup, CIDR ownership, and infrastructure mapping |
| `cert_transparency` | Certificate Transparency log mining (`crt.sh`) for historical & shadow subdomains |
| `archive` | Historical URL harvesting via `gau` / `waybackurls` / Wayback CDX |
| `paramspider` | Parameterized endpoint extraction from archived web responses |
| `dnsx` | High-concurrency DNS resolution and wildcard filtering |
| `osint_fusion` | Multi-source threat & passive DNS correlation (Shodan, VirusTotal, Censys, SecurityTrails, OTX, Chaos) |
| `email_security` | SPF, DKIM, and DMARC validation with spoofing risk assessment |
| `saas_enum` | SaaS tenant footprinting (Microsoft 365, Google Workspace, Slack, etc.) |

</details>

<details>
<summary><strong>Active Reconnaissance — 6 Modules (<code>reconai/modules/active/</code>)</strong></summary>

| Module | Capability |
|---|---|
| `subdomains` | Multi-engine active & passive subdomain discovery (`subfinder`, `amass`, `dnsx`) |
| `http_probe` | Live HTTP/HTTPS probing, status codes, titles, redirects (`httpx` / `httpx-toolkit` + async fallback) |
| `naabu` | High-speed TCP SYN/CONNECT port discovery |
| `port_scan` | Detailed service, product, and version fingerprinting (`nmap` + async banner fallback) |
| `tlsx_probe` | TLS handshake inspection, SAN extraction, JARM fingerprinting, and expiry/cipher checks |
| `cdn_classifier` | CDN/WAF classification and direct origin IP identification |

</details>

<details>
<summary><strong>Web Analysis — 14 Modules (<code>reconai/modules/web/</code>)</strong></summary>

| Module | Capability |
|---|---|
| `crawler` / `katana` | Recursive web spidering, form parsing, and Next-Gen JS-aware crawling |
| `directory` / `ffuf` | High-speed directory, file, and content discovery using SecLists/wordlists |
| `technologies` / `waf` | Stack fingerprinting (`whatweb`, signature heuristics) and WAF identification (`wafw00f`) |
| `headers` | HTTP security header compliance audit (HSTS, CSP, XFO, COOP/COEP, Referrer-Policy) |
| `javascript` | Client-side bundle inspection for API routes, DOM sinks, and hardcoded secrets |
| `api_miner` | REST, OpenAPI/Swagger, and GraphQL endpoint extraction |
| `arjun_miner` | Differential hidden HTTP parameter discovery (`arjun`) |
| `dev_artifacts` | Detection of exposed `.git`, `.env`, backups, `phpinfo`, and debug endpoints |
| `browser` / `host_browser` | Playwright / Chrome CDP SPA crawling (supports authenticated sessions) |
| `screenshot` | Visual web surface capture (`gowitness` / Playwright) embedded into reports |

</details>

<details>
<summary><strong>Cloud & Vulnerability Assessment — 10 Modules (<code>reconai/modules/cloud/</code> & <code>vuln/</code>)</strong></summary>

| Module | Category | Capability |
|---|---|---|
| `bucket_enum` | Cloud | AWS S3, Google Cloud Storage, and Azure Blob enumeration + public/write checks |
| `cloud_enum` | Cloud | Multi-cloud OSINT & CNAME cloud-service fingerprinting |
| `subzy_takeover` | Cloud | Dangling CNAME subdomain takeover verification across 40+ services |
| `metadata_ssrf` | Cloud | Cloud instance metadata SSRF probing (AWS IMDSv1, GCP, Azure, Alibaba) |
| `iam_analyzer` | Cloud | Read-only validation and blast-radius analysis of discovered cloud credentials |
| `nuclei` | Vuln | Template-based vulnerability scanning across all severity tiers |
| `dalfox` | Vuln | Parameterized XSS scanning and payload verification |
| `sqlmap` | Vuln | Automated SQL injection detection and database fingerprinting |
| `secrets` | Vuln | Multi-engine credential/token detection (`gitleaks`, `trufflehog`, regex entropy) |
| `intelligence` | Vuln | Automated NVD CVE & ExploitDB/CISA KEV correlation per detected stack version |

</details>

---

## Intelligence, Correlation & Risk Scoring

### Asset Correlation & Attack Paths (`reconai/core/correlation/engine.py`)

ReconAI correlates isolated records into a directed attack-surface graph (`nodes` and `edges`) and computes risk-ranked multi-hop trajectories:

```text
Internet Perimeter ──▶ Subdomain ──▶ IP Address ──▶ Exposed Port/Service ──▶ Vulnerability / Cloud Asset
```

### Quantitative Risk Scoring (`reconai/reports/scoring.py`)

Every scan calculates a normalized **0–100 Risk Score** and **Security Grade (`A`–`F`)** across five individually capped components:

| Component | Max Weight | Basis |
|---|---|---|
| **Vulnerability Findings** | `55 pts` | Severity (`Critical: 20`, `High: 10`, `Medium: 4`, `Low: 1`) × Confidence (`verified: 1.0`, `likely: 0.8`, `potential: 0.5`, `info: 0.2`) |
| **Exposed Ports** | `20 pts` | Logarithmic scaling of non-standard open ports (excluding `80`, `443`, `8080`, `8443`) |
| **Subdomain Breadth** | `10 pts` | Logarithmic scaling of discovered subdomain footprint |
| **Cloud Exposure** | `10 pts` | Publicly accessible (`2.5 pts`) and writable (`4.0 pts`) cloud storage/assets |
| **Technology Fingerprint** | `5 pts` | Breadth of fingerprinted software stacks |

---

## Output & Reporting

Each scan creates an isolated, self-contained workspace under `output/<target>/<scan_id>/`:

```text
output/<target>/<scan_id>/
├── reconai.db                 # Authoritative per-scan SQLite database
├── logs/                      # Structured execution logs (sensitive values redacted)
├── screenshots/               # Captured PNG screenshots
├── pocs/                      # Auto-generated PoC packages (.py, .sh, .yaml)
└── reports/
    ├── report.html            # Self-contained dark-mode HTML report (visual risk bars,
    │                          # correlated host cards, Base64 screenshots, expandable PoCs)
    ├── report.md              # Executive & technical Markdown report
    ├── report.json            # Full machine-readable export (risk, asset_graph, attack_paths)
    ├── ai_analysis.md         # AI Executive Summary & Attack Kill Chain (when --ai enabled)
    └── csv/                   # Tabular exports: findings, subdomains, ports, urls,
                               # api_endpoints, cloud_assets
```

---

## MCP Server Integration

ReconAI implements a **Model Context Protocol (MCP)** JSON-RPC 2.0 server over `stdio`, allowing external AI clients (Claude Desktop, Cursor, etc.) to query scan databases directly:

```bash
reconai mcp
```

**Exposed MCP Tools (`reconai-mcp` v2.0.0):**
`get_scan_summary` · `get_subdomains` · `get_ports` · `get_findings` · `get_attack_graph` · `generate_poc` · `get_threat_profile` · `get_prioritized_endpoints` · `get_waf_advisory` · `ask_copilot`

Example client configuration:

```json
{
  "mcpServers": {
    "reconai": {
      "command": "/path/to/.venv/bin/reconai",
      "args": ["mcp"]
    }
  }
}
```

---

## Configuration & Remote GPU Setup

Configuration resolution follows a deterministic precedence order:

```text
CLI Flags  >  Environment Variables  >  config.yaml  >  Built-in Defaults
```

Supported environment variables: `OLLAMA_BASE_URL`, `OLLAMA_HOST`, `OLLAMA_MODEL`, `RECONAI_CONFIG`.

### Using a Remote GPU Machine for Ollama

On the GPU host:

```bash
export OLLAMA_HOST=0.0.0.0:11434
ollama serve
ollama pull llama3
ollama pull deepseek-r1:7b
```

From the ReconAI operator host (direct or via SSH tunnel):

```bash
# Option A: Direct LAN/VPN GPU endpoint
reconai scan example.com --mode deep --ai \
  --ai-url http://192.168.1.50:11434 \
  --ai-model deepseek-r1:7b

# Option B: Encrypted SSH tunnel
ssh -L 11434:localhost:11434 user@gpu-host -N &
reconai scan example.com --ai --ai-url http://localhost:11434
```

Set `ai.enabled: true` in [config.yaml](config.yaml) to automatically enable AI analysis on every scan without passing `--ai`.

---

## External Tool Ecosystem

All external binaries are optional; pure-Python fallback engines activate automatically if a binary is unavailable.

| Category | Integrated Tools |
|---|---|
| **Subdomain & DNS** | `subfinder`, `amass`, `dnsx`, `dig`, `whois` |
| **Port & TLS** | `naabu`, `nmap`, `tlsx` |
| **Web & Crawling** | `httpx` / `httpx-toolkit`, `katana`, `ffuf`, `arjun`, `gau`, `waybackurls`, `paramspider`, `whatweb`, `wafw00f`, `gowitness`, `playwright` |
| **Vuln, Secrets & Cloud** | `nuclei`, `dalfox`, `sqlmap`, `gitleaks`, `trufflehog`, `subzy`, `cloud_enum` |

---

## Optional OSINT API Keys

ReconAI operates out-of-the-box using free public OSINT endpoints (`crt.sh`, HackerTarget, AlienVault OTX, Wayback CDX, RDAP). Adding API keys under `api_keys:` in [config.yaml](config.yaml) unlocks extended coverage for:

`shodan` · `virustotal` · `censys_id` / `censys_secret` · `securitytrails` · `github` · `chaos` · `binaryedge` · `alienvault` · `hunter_io` · `whoisxml`

---

## Additional Documentation

- [Installation Guide](docs/installation.md)
- [Quick Start Guide](docs/quickstart.md)
- [System Architecture](docs/architecture.md)
- [AI & Red Team Capabilities](docs/ai_redteam.md)
- [External Tools Reference](docs/tools_reference.md)

---

## Authorized Use & Legal Notice

> **Important:** ReconAI is designed strictly for authorized penetration testing, red team operations under a signed Rules of Engagement, scoped bug bounty research, and defensive auditing of systems you own or have explicit written permission to test. Unauthorized scanning or exploitation against third-party infrastructure is illegal. Operators assume full responsibility for compliance with applicable laws and engagement scope.
