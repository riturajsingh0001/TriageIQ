# TriageIQ

Automated Tier-1 SOC Alert Triage & IOC Enrichment CLI.

Tier-1 SOC analysts spend 5–10 minutes per alert manually pivoting across VirusTotal, AbuseIPDB, OTX, Shodan, and GeoIP/WHOIS before writing ticket notes. **TriageIQ** automates that workflow in seconds with one command, consistent explainable scoring, SQLite caching, rate-limiting, and defanged Markdown/JSON ticket generation.

## Architecture

```mermaid
flowchart LR
    A["Input (IOC / CSV / JSON)"] --> B["Detector & Refanger"]
    B -->|Private IP| P["INTERNAL (Short-circuit)"]
    B -->|Public IOC| C["SQLite Per-Provider Cache"]
    C -->|Cache Miss| D["Async Rate Limiter + Parallel Providers"]
    D --> E["VirusTotal / AbuseIPDB / OTX / Shodan / GeoIP-RDAP"]
    C -->|Cache Hit| F["Weighted Scoring Engine + Allowlist"]
    E --> F
    F --> G["Verdict + Confidence"]
    G --> H["Rich Terminal / Markdown Ticket / JSON"]
```

## Features
- **IOC Detection & Safety**: Classifies IPv4, IPv6, Domain, URL, MD5, SHA1, and SHA256; refangs inputs (`45[.]33[.]32[.]156`, `hxxps://...`), short-circuits private/non-routable IPs (`10.x`, `192.168.x`, `127.0.0.1`), and defangs outputs by default.
- **5 Threat-Intel Providers (Async)**: VirusTotal v3, AbuseIPDB v2, AlienVault OTX, Shodan, and keyless GeoIP/RDAP (`ip-api.com` / `rdap.org`).
- **Explainable Weighted Scoring**: Normalizes each provider to `0–100`, applies configurable weights from `config.yaml`, tracks confidence (`HIGH` / `MEDIUM` / `LOW`), guards against single weak-signal false positives, and supports IP/domain allowlists.
- **Production Controls**: Per-provider SQLite TTL cache (`.triageiq_cache.db`), per-provider async rate limiting, exponential backoff retries on `429`/timeouts, and graceful degradation when keys are missing or APIs fail.
- **Batch Mode**: Deduplicates CSV/JSON alert exports and generates prioritized Markdown triage reports or JSON.

## Quick Start

### 1. Local Install
```bash
pip install -e ".[dev]"
cp .env.example .env
# Add your API keys to .env (e.g., ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY, OTX_API_KEY, SHODAN_API_KEY)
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
3. **Phishing URL**: `triageiq enrich "hxxps://login-verify[.]example[.]com/auth" --markdown` refangs the URL for lookup, scores it, and produces a defanged Markdown ticket ready to paste into Jira/ServiceNow.

## Scoring & False-Positive Mitigation
- Default weights (`config.yaml`): `virustotal: 0.40`, `abuseipdb: 0.30`, `otx: 0.20`, `shodan: 0.10` (`geoip_whois` is informational context with weight `0`).
- **Thresholds**: `>= 70` `MALICIOUS`, `30–69` `SUSPICIOUS`, `< 30` `BENIGN`.
- **Allowlist**: Known-good IPs/domains (e.g., `8.8.8.8`, `1.1.1.1`) in `config.yaml` override noisy scores to `BENIGN`.
- **Weak-signal guard**: A single low-weight provider (such as Shodan alone) cannot escalate an IOC to `MALICIOUS` without corroboration.

## Running Tests

```bash
pytest -v
```
