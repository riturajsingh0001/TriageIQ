"""MITRE ATT&CK technique mapping from enrichment signals."""

from dataclasses import dataclass

from triageiq.models import IOCType, ProviderResult, Verdict


@dataclass(frozen=True, slots=True)
class MitreTechnique:
    """A mapped MITRE ATT&CK technique with supporting reason."""

    technique_id: str
    name: str
    tactic: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.technique_id,
            "name": self.name,
            "tactic": self.tactic,
            "reason": self.reason,
        }


_PORT_MAP: dict[int, tuple[str, str, str]] = {
    22: ("T1021.004", "Remote Services: SSH", "Lateral Movement"),
    445: ("T1021.002", "Remote Services: SMB/Windows Admin Shares", "Lateral Movement"),
    3389: ("T1021.001", "Remote Services: Remote Desktop Protocol", "Lateral Movement"),
}

_KEYWORD_MAP: list[tuple[tuple[str, ...], str, str, str]] = [
    (("phish", "credential", "login"), "T1566", "Phishing", "Initial Access"),
    (("cobalt", "c2", "beacon", "rat", "botnet"), "T1071", "Application Layer Protocol", "Command and Control"),
    (("ransom", "locker", "encrypt"), "T1486", "Data Encrypted for Impact", "Impact"),
    (("brute", "ssh", "rdp", "scan"), "T1110", "Brute Force", "Credential Access"),
    (("powershell", "script", "macro"), "T1059", "Command and Scripting Interpreter", "Execution"),
]


def map_mitre_techniques(verdict: Verdict) -> list[dict[str, str]]:
    """Infer relevant MITRE ATT&CK techniques from a Verdict and its provider details."""
    if verdict.label in {"BENIGN", "INTERNAL", "UNAVAILABLE"}:
        return []

    mapped: dict[str, MitreTechnique] = {}

    def _add(tid: str, name: str, tactic: str, reason: str) -> None:
        if tid not in mapped:
            mapped[tid] = MitreTechnique(tid, name, tactic, reason)

    for res in verdict.results:
        if not res.ok:
            continue

        if res.provider == "shodan":
            ports = res.details.get("ports", [])
            vulns = res.details.get("vulns", [])
            for port in ports:
                if port in _PORT_MAP:
                    tid, name, tactic = _PORT_MAP[port]
                    _add(tid, name, tactic, f"Shodan observed exposed port {port}")
            if vulns:
                _add(
                    "T1190",
                    "Exploit Public-Facing Application",
                    "Initial Access",
                    f"Shodan reported {len(vulns)} CVE(s)",
                )

        if res.provider == "otx":
            pulses = " ".join(res.details.get("top_pulses", [])).lower()
            for keywords, tid, name, tactic in _KEYWORD_MAP:
                if any(kw in pulses for kw in keywords):
                    _add(tid, name, tactic, f"OTX pulse context matched ({res.provider})")

        if res.provider == "abuseipdb" and res.normalized_score >= 50:
            _add(
                "T1595",
                "Active Scanning",
                "Reconnaissance",
                f"AbuseIPDB confidence {res.normalized_score}%",
            )

    if verdict.ioc.ioc_type == IOCType.URL and verdict.label in {"MALICIOUS", "SUSPICIOUS"}:
        _add("T1566.002", "Phishing: Spearphishing Link", "Initial Access", "Flagged malicious/suspicious URL")
    elif verdict.ioc.ioc_type.is_hash and verdict.label in {"MALICIOUS", "SUSPICIOUS"}:
        _add("T1204.002", "User Execution: Malicious File", "Execution", "Flagged file hash")

    return [t.to_dict() for t in mapped.values()]
