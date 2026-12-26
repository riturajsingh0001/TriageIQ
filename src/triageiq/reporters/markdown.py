"""Markdown incident ticket and batch report generator."""

from collections import Counter

from triageiq.detector import defang
from triageiq.models import Verdict

_RECOMMENDATIONS = {
    "MALICIOUS": "Escalate to Tier-2 / Incident Response. Block IOC at perimeter firewall/EDR and hunt for related internal activity.",
    "SUSPICIOUS": "Monitor closely and correlate with SIEM logs (DNS, proxy, authentication). Escalate if additional malicious indicators appear.",
    "BENIGN": "No immediate action required. Document triage findings and close alert if no anomalous host behavior is observed.",
    "INTERNAL": "Internal/non-routable IP address. Verify asset ownership and investigate local lateral movement if unexpected.",
    "UNKNOWN": (
        "No provider had data on this IOC (absence of evidence is not evidence of safety). "
        "(1) Submit the file or IOC to a sandbox or perform manual analysis, "
        "(2) re-check after 24-48 hours since new IOCs often lack reputation data yet, and "
        "(3) investigate the source of the alert manually before closing."
    ),
    "UNAVAILABLE": "Automated enrichment unavailable. Perform manual verification via OSINT portals before closing.",
}


def render_markdown_ticket(verdict: Verdict, *, defang_output: bool = True) -> str:
    """Format a single IOC Verdict as a Markdown SOC ticket note."""
    display_ioc = defang(verdict.ioc.value) if defang_output else verdict.ioc.value
    action = _RECOMMENDATIONS.get(verdict.label, _RECOMMENDATIONS["UNAVAILABLE"])

    lines = [
        f"## TriageIQ Alert Note: `{display_ioc}`",
        "",
        f"- **IOC Type:** `{verdict.ioc.ioc_type.value.upper()}`",
        f"- **Verdict:** **{verdict.label}**",
        f"- **Risk Score:** `{verdict.score}/100` (Confidence: `{verdict.confidence}`)",
        "",
        "### Provider Findings",
        "",
        "| Provider | Status | Score | Details |",
        "|---|---|---:|---|",
    ]

    for res in verdict.results:
        if res.ok:
            if not res.has_data:
                status = "NO DATA (cached)" if res.cached else "NO DATA"
                score = "-"
            else:
                status = "OK (cached)" if res.cached else "OK"
                score = str(res.normalized_score)
            details = res.summary
        elif res.error and "not configured" in res.error:
            status = "SKIPPED"
            score = "-"
            details = res.error
        else:
            status = "ERROR"
            score = "-"
            details = res.error or "Lookup failed"
        lines.append(f"| {res.provider} | {status} | {score} | {details} |")

    lines.extend(
        [
            "",
            "### Recommended Next Step",
            "",
            action,
            "",
        ]
    )
    if verdict.mitre_techniques:
        lines.extend(["### MITRE ATT&CK Mapping", ""])
        for tech in verdict.mitre_techniques:
            lines.append(f"- **{tech['id']}** ({tech['tactic']}): {tech['name']} — _{tech['reason']}_")
        lines.append("")
    return "\n".join(lines)


def render_batch_markdown(verdicts: list[Verdict], *, defang_output: bool = True) -> str:
    """Format a list of Verdicts as a prioritized Markdown triage report."""
    counts = Counter(v.label for v in verdicts)
    ordered = sorted(verdicts, key=lambda v: v.score, reverse=True)

    lines = [
        "# TriageIQ Batch Triage Report",
        "",
        f"- **Total Unique IOCs:** {len(verdicts)}",
        f"- **MALICIOUS:** {counts.get('MALICIOUS', 0)}",
        f"- **SUSPICIOUS:** {counts.get('SUSPICIOUS', 0)}",
        f"- **BENIGN:** {counts.get('BENIGN', 0)}",
        f"- **UNKNOWN:** {counts.get('UNKNOWN', 0)}",
        f"- **INTERNAL:** {counts.get('INTERNAL', 0)}",
        f"- **UNAVAILABLE:** {counts.get('UNAVAILABLE', 0)}",
        "",
        "## Summary Table",
        "",
        "| IOC | Type | Verdict | Score | Confidence | Key Reasoning |",
        "|---|---|---|---:|---|---|",
    ]

    for v in ordered:
        display_ioc = defang(v.ioc.value) if defang_output else v.ioc.value
        if v.label == "UNKNOWN":
            reasoning = "No provider had data on this IOC. Absence of evidence is not evidence of safety."
        else:
            ok_summaries = [f"{r.provider}: {r.summary}" for r in v.results if r.ok and r.summary]
            reasoning = "; ".join(ok_summaries[:2]) if ok_summaries else "No provider data"
        lines.append(
            f"| `{display_ioc}` | {v.ioc.ioc_type.value.upper()} | **{v.label}** | "
            f"{v.score}/100 | {v.confidence} | {reasoning} |"
        )

    flagged = [v for v in ordered if v.label in {"MALICIOUS", "SUSPICIOUS", "UNKNOWN"}]
    if flagged:
        lines.extend(["", "---", "", "# Flagged IOC Tickets", ""])
        for v in flagged:
            lines.append(render_markdown_ticket(v, defang_output=defang_output))

    return "\n".join(lines)
