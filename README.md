# TriageIQ

Automated Tier-1 SOC Alert Triage & IOC Enrichment CLI.

Tier-1 SOC analysts spend 5–10 minutes per alert manually pivoting across VirusTotal, AbuseIPDB, OTX, Shodan, and GeoIP/WHOIS before writing ticket notes. **TriageIQ** automates that workflow in seconds with one command, consistent explainable scoring, SQLite caching, rate-limiting, MITRE ATT&CK mapping, `.eml` phishing analysis, and defanged Markdown/JSON ticket generation.

![TriageIQ Batch Enrichment Demo](docs/demo_batch.png)

## Architecture

```mermaid
flowchart LR
    A["Input (IOC / CSV / JSON / EML)"] --> B["Detector & Refanger"]
    B -->|Private IP| P["INTERNAL (Short-circuit)"]
    B -->|Public IOC| C["SQLite Per-Provider Cache"]
    C -->|Cache Miss| D["Async Rate Limiter + Parallel Providers"]
    D --> E["VirusTotal / AbuseIPDB / OTX / Shodan / GeoIP-RDAP"]
    C -->|Cache Hit| F["Weighted Scoring Engine + Allowlist"]
    E --> F
    F --> G["Verdict + Confidence + MITRE ATT&CK"]
    G --> H["Rich Terminal / Markdown Ticket / JSON"]
```

## Features
- **IOC Detection & Safety**: Classifies IPv4, IPv6, Domain, URL, MD5, SHA1, and SHA256; refangs inputs (`45[.]33[.]32[.]156`, `hxxps://...`), short-circuits private/non-routable IPs (`10.x`, `192.168.x`, `127.0.0.1`), and defangs outputs by default.
- **5 Threat-Intel Providers (Async)**: VirusTotal v3, AbuseIPDB v2, AlienVault OTX, Shodan, and keyless GeoIP/RDAP (`ip-api.com` / `rdap.org`).
- **Explainable Weighted Scoring**: Normalizes each provider to `0–100`, applies configurable weights from `config.yaml`, tracks confidence (`HIGH` / `MEDIUM` / `LOW` / `NONE`), excludes no-data responses (`has_data=False`), applies a VirusTotal strong-signal override, and guards against single weak-signal false positives.
- **`UNKNOWN` Verdict Handling**: Distinguishes unindexed/no-data IOCs (`UNKNOWN`) from clean analyses (`BENIGN`) and failed lookups (`UNAVAILABLE`), and includes actionable **Recommended Next Step** guidance (sandbox/manual analysis, 24–48h re-check, and manual alert-source investigation).
- **MITRE ATT&CK Mapping**: Automatically maps flagged verdicts and provider signals (exposed ports/CVEs, OTX pulse keywords, scanning confidence, URL/hash indicators) to ATT&CK techniques.
- **Phishing `.eml` Analyzer (`phish`)**: Inspects `From` / `Reply-To` / `Return-Path` mismatches, parses `SPF` / `DKIM` / `DMARC` results, hashes attachments (`SHA-256`), extracts public relay IPs and body URLs, and enriches all extracted IOCs.
- **Production Controls**: Per-provider SQLite TTL cache (`.triageiq_cache.db`), per-provider async rate limiting, exponential backoff retries on `429`/timeouts, and graceful degradation when keys are missing or APIs fail.
- **Batch Mode**: Deduplicates CSV/JSON alert exports, shows live progress, and generates prioritized Markdown triage reports or JSON.

## Quick Start

### 1. Local Install
```bash
pip install -e ".[dev]"
cp .env.example .env
# Add your API keys to .env (ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY, OTX_API_KEY, SHODAN_API_KEY)
```

### 2. Docker
```bash
docker build -t triageiq .
docker run --rm --env-file .env triageiq enrich 45.33.32.156
```

## CLI Usage

```bash
# Enrich a single IOC (Rich terminal table, defanged output)
triageiq enrich 45.33.32.156

# Output a Markdown SOC ticket note
triageiq enrich "hxxps://evil[.]example[.]com/login" --markdown -o ticket.md

# Output JSON for SIEM/SOAR pipelines, bypassing cache
triageiq enrich 44d88612fea8a8f36de82e1278abb02f --json --no-cache

# Batch triage from CSV or JSON alert exports
triageiq batch samples/alerts.csv --column dst_ip -o report.md
triageiq batch samples/alerts.json --format json -o report.json

# Phishing .eml analysis (headers, SPF/DKIM/DMARC, attachment SHA-256, extracted IOCs + MITRE ATT&CK)
triageiq phish samples/phishing_sample.eml -o phish_report.md

# Clear SQLite cache
triageiq cache-clear
```

## Use Cases
1. **Brute-Force Source IP**: `triageiq enrich 45.33.32.156` checks AbuseIPDB report confidence, VirusTotal detections, OTX pulses, Shodan exposed ports, and GeoIP/ASN in one pass.
2. **Suspicious File Hash**: `triageiq enrich 44d88612fea8a8f36de82e1278abb02f` automatically skips IP-only providers (AbuseIPDB, Shodan) and queries VirusTotal + OTX.
3. **Phishing Email (`.eml`)**: `triageiq phish samples/phishing_sample.eml` flags SPF/DKIM/DMARC failures and Reply-To domain spoofing, hashes attachments, extracts URLs/IPs, and generates a defanged triage report.

## Scoring & False-Positive Mitigation
- Default weights (`config.yaml`): `virustotal: 0.40`, `abuseipdb: 0.30`, `otx: 0.20`, `shodan: 0.10` (`geoip_whois` is informational context with weight `0`).
- **Thresholds**: `>= 70` `MALICIOUS`, `30–69` `SUSPICIOUS`, `< 30` `BENIGN`.
- **No-data exclusion (`has_data`) & `UNKNOWN` verdict**: Providers returning no data (e.g., OTX 0 pulses, VirusTotal 404 or `0/0` engines, Shodan 404) are excluded from the weighted average rather than treated as a `0` score. If no provider returns usable data, the verdict is `UNKNOWN` (*"Absence of evidence is not evidence of safety"*) and flagged for manual investigation.
- **Strong-signal override**: If VirusTotal reports `>= 15` malicious engines or `>= 40%` malicious ratio, the score is floored at `85` (`MALICIOUS`).
- **Allowlist**: Known-good IPs/domains (e.g., `8.8.8.8`, `1.1.1.1`) in `config.yaml` override noisy scores to `BENIGN`.
- **Weak-signal guard**: A single low-weight provider (such as Shodan alone) cannot escalate an IOC to `MALICIOUS` without corroboration.

## Benchmark (Real Threat-Intel Dataset)

Validated against **50 real known-malicious IOCs** (14 IPs + 36 SHA-256 hashes) sourced from **[abuse.ch](https://abuse.ch/)** (**URLhaus** and **MalwareBazaar**) in [`Real_Testing/real_iocs.csv`](Real_Testing/real_iocs.csv) (full output in [`Real_Testing/benchmark.md`](Real_Testing/benchmark.md)):

| Verdict | Before (Initial Run) | After (Fixed Scoring Logic) |
|---|---:|---:|
| **MALICIOUS** | 4 | 29 |
| **SUSPICIOUS** | 32 | 10 |
| **BENIGN** | 14 | 6 |
| **UNKNOWN** | 0 | 5 |
| **UNAVAILABLE** | 0 | 0 |

Fixing no-data exclusion (`has_data`), adding the VirusTotal strong-signal override, and separating `UNKNOWN` from `BENIGN` moved high-detection hashes out of `67/100 SUSPICIOUS` into `MALICIOUS` and ensured unindexed hashes (`Not found` / `0/0` engines) are flagged as `UNKNOWN` for manual review instead of `BENIGN`.

![TriageIQ Benchmark Report](docs/benchmark_report.png)

## Limitations
- **AbuseIPDB scope:** AbuseIPDB tracks abuse/scanning/brute-force reports rather than malware hosting, so IPs that only serve malware payloads may score low.
- **Fresh samples:** Very recent malware samples may have low VirusTotal engine detections until signatures propagate.
- **Consumer/botnet IPs:** Botnet-infected residential or consumer ISP IPs often have weaker reputation scores than dedicated C2 infrastructure.

## Running Tests

```bash
pytest -v
```
Includes **40 unit tests** covering IOC detection/defanging, mocked provider responses, SQLite caching, batch CSV/JSON deduplication, retry backoff, weighted scoring, MITRE ATT&CK mapping, and `.eml` phishing analysis.
