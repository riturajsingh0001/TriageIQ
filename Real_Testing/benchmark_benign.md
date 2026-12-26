# TriageIQ Batch Triage Report

- **Total Unique IOCs:** 13
- **MALICIOUS:** 0
- **SUSPICIOUS:** 2
- **BENIGN:** 11
- **UNKNOWN:** 0
- **INTERNAL:** 0
- **UNAVAILABLE:** 0

## Summary Table

| IOC | Type | Verdict | Score | Confidence | Key Reasoning |
|---|---|---|---:|---|---|
| `208[.]67[.]220[.]220` | IPV4 | **SUSPICIOUS** | 40/100 | HIGH | virustotal: 2/92 engines malicious; abuseipdb: 0% confidence, 1 reports (US, Cisco OpenDNS, LLC) [Whitelisted] |
| `208[.]67[.]222[.]222` | IPV4 | **SUSPICIOUS** | 30/100 | HIGH | virustotal: 1/92 engines malicious; abuseipdb: 0% confidence, 9 reports (US, Cisco OpenDNS, LLC) [Whitelisted] |
| `e4224d18c3c96826e6f4240893fac02c8a1ff335ce92614fc8744369594dd468` | SHA256 | **BENIGN** | 12/100 | MEDIUM | virustotal: 0/68 engines malicious; otx: 1 threat pulse (C:\Windows\System32\ -> Type: Application, .exe - 04.17.26) |
| `8[.]8[.]8[.]8` | IPV4 | **BENIGN** | 0/100 | HIGH | allowlist: IOC matched local allowlist.; virustotal: 0/92 engines malicious |
| `8[.]8[.]4[.]4` | IPV4 | **BENIGN** | 0/100 | HIGH | allowlist: IOC matched local allowlist.; virustotal: 1/92 engines malicious, 1 suspicious |
| `1[.]1[.]1[.]1` | IPV4 | **BENIGN** | 0/100 | HIGH | allowlist: IOC matched local allowlist.; virustotal: 0/92 engines malicious |
| `1[.]0[.]0[.]1` | IPV4 | **BENIGN** | 0/100 | HIGH | allowlist: IOC matched local allowlist.; virustotal: 0/92 engines malicious |
| `9[.]9[.]9[.]9` | IPV4 | **BENIGN** | 0/100 | HIGH | allowlist: IOC matched local allowlist.; virustotal: 0/92 engines malicious, 1 suspicious |
| `2d0b3948c1edc5c6a1d1f3e3658613252cfbbfa1b98b46cb7cc8e5bf2efb158f` | SHA256 | **BENIGN** | 0/100 | MEDIUM | virustotal: 0/68 engines malicious; otx: 0 threat pulses (no data) (excluded from score) |
| `ccd79a7568ea9240ccd6fe124807b9d3e4dbc3a4cf92954299ac3029f4a91d02` | SHA256 | **BENIGN** | 0/100 | MEDIUM | virustotal: 0/70 engines malicious; otx: 0 threat pulses (no data) (excluded from score) |
| `378162d36d350678b830fce4cfafafee3d84aca6f6241b30970ef82237f03fbc` | SHA256 | **BENIGN** | 0/100 | MEDIUM | virustotal: 0/70 engines malicious; otx: 0 threat pulses (no data) (excluded from score) |
| `a582d5de5fd193fe6a9cad0dc6b13f31bce2b4bb5b46505949692c46d1ed58f7` | SHA256 | **BENIGN** | 0/100 | MEDIUM | virustotal: 0/70 engines malicious; otx: 0 threat pulses (no data) (excluded from score) |
| `d01d48a0fa6fa89fa408b1927eee1c3793ecf75b13e2c35c4dc2e5fa043ac3d5` | SHA256 | **BENIGN** | 0/100 | MEDIUM | virustotal: 0/69 engines malicious; otx: 0 threat pulses (no data) (excluded from score) |

---

# Flagged IOC Tickets

## TriageIQ Alert Note: `208[.]67[.]220[.]220`

- **IOC Type:** `IPV4`
- **Verdict:** **SUSPICIOUS**
- **Risk Score:** `40/100` (Confidence: `HIGH`)

### Provider Findings

| Provider | Status | Score | Details |
|---|---|---:|---|
| virustotal | OK | 45 | 2/92 engines malicious |
| abuseipdb | OK | 0 | 0% confidence, 1 reports (US, Cisco OpenDNS, LLC) [Whitelisted] |
| otx | OK | 90 | 48 threat pulses (Twitter Feed - skocherhan - 15-12-2026, Cloudflare to stop its 1.1.1.1 DNS service in Belgium on January 2, CnC.MiraiBotnet.Monster & Scan.MiraiBotnet.Monster (DOD Network Information Center)) |
| shodan | ERROR | - | Invalid Shodan API key |
| geoip_whois | OK | 0 | San Jose, US | AS36692 Cisco OpenDNS, LLC [Hosting/Cloud] |

### Recommended Next Step

Monitor closely and correlate with SIEM logs (DNS, proxy, authentication). Escalate if additional malicious indicators appear.

### MITRE ATT&CK Mapping

- **T1071** (Command and Control): Application Layer Protocol — _OTX pulse context matched (otx)_
- **T1110** (Credential Access): Brute Force — _OTX pulse context matched (otx)_

## TriageIQ Alert Note: `208[.]67[.]222[.]222`

- **IOC Type:** `IPV4`
- **Verdict:** **SUSPICIOUS**
- **Risk Score:** `30/100` (Confidence: `HIGH`)

### Provider Findings

| Provider | Status | Score | Details |
|---|---|---:|---|
| virustotal | OK | 30 | 1/92 engines malicious |
| abuseipdb | OK | 0 | 0% confidence, 9 reports (US, Cisco OpenDNS, LLC) [Whitelisted] |
| otx | OK | 90 | 50 threat pulses (IOC Records Provided by @NextRayAI, Twitter Feed - skocherhan - 15-12-2026, Cloudflare to stop its 1.1.1.1 DNS service in Belgium on January 2) |
| shodan | OK | 0 | Ports: [53, 80, 443, 5353], 0 CVEs (Cisco OpenDNS, LLC) |
| geoip_whois | OK | 0 | San Jose, US | AS36692 Cisco OpenDNS, LLC [Hosting/Cloud] |

### Recommended Next Step

Monitor closely and correlate with SIEM logs (DNS, proxy, authentication). Escalate if additional malicious indicators appear.
