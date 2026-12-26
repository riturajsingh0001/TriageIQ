"""Phishing .eml email parser and IOC extractor."""

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from typing import Any

from triageiq.detector import defang, detect_ioc, refang
from triageiq.models import IOCType, Verdict

_URL_RE = re.compile(r"(?:https?|hxxps?)://[^\s<>\"'()]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_AUTH_TOKEN_RE = re.compile(r"\b(spf|dkim|dmarc)=(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.IGNORECASE)


@dataclass(slots=True)
class AttachmentInfo:
    """Metadata and SHA-256 hash of an email attachment."""

    filename: str
    content_type: str
    size_bytes: int
    sha256: str


@dataclass(slots=True)
class PhishingAnalysis:
    """Structured triage findings from an .eml email file."""

    subject: str
    sender: str
    reply_to: str
    return_path: str
    auth_results: dict[str, str] = field(default_factory=dict)
    spoofing_flags: list[str] = field(default_factory=list)
    attachments: list[AttachmentInfo] = field(default_factory=list)
    extracted_iocs: list[str] = field(default_factory=list)
    verdicts: list[Verdict] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize analysis and IOC verdicts to JSON-friendly dict."""
        return {
            "subject": self.subject,
            "sender": self.sender,
            "reply_to": self.reply_to,
            "return_path": self.return_path,
            "auth_results": self.auth_results,
            "spoofing_flags": self.spoofing_flags,
            "attachments": [
                {
                    "filename": a.filename,
                    "content_type": a.content_type,
                    "size_bytes": a.size_bytes,
                    "sha256": a.sha256,
                }
                for a in self.attachments
            ],
            "extracted_iocs": self.extracted_iocs,
            "verdicts": [v.to_dict() for v in self.verdicts],
        }


def _extract_domain(addr_header: str) -> str:
    _, email_addr = parseaddr(addr_header)
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].strip().lower()
    return ""


def parse_eml(path: Path) -> PhishingAnalysis:
    """Parse an .eml file and extract headers, auth signals, attachments, and IOCs."""
    msg = BytesParser(policy=policy.default).parsebytes(path.read_bytes())

    subject = str(msg.get("Subject", "(no subject)"))
    sender = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    return_path = str(msg.get("Return-Path", ""))

    # Parse Authentication-Results
    auth_raw = " ".join(str(v) for v in msg.get_all("Authentication-Results", []))
    auth_results = {
        proto.lower(): status.lower()
        for proto, status in _AUTH_TOKEN_RE.findall(auth_raw)
    }

    # Check header spoofing / domain mismatches
    spoofing_flags: list[str] = []
    sender_domain = _extract_domain(sender)
    reply_domain = _extract_domain(reply_to)
    return_domain = _extract_domain(return_path)

    if reply_domain and sender_domain and reply_domain != sender_domain:
        spoofing_flags.append(f"Reply-To domain ({reply_domain}) differs from From domain ({sender_domain})")
    if return_domain and sender_domain and return_domain != sender_domain:
        spoofing_flags.append(f"Return-Path domain ({return_domain}) differs from From domain ({sender_domain})")
    for proto in ("spf", "dkim", "dmarc"):
        if auth_results.get(proto) in {"fail", "softfail"}:
            spoofing_flags.append(f"{proto.upper()} check {auth_results[proto]}")

    # Extract relay IPs from Received headers (public IPs only)
    seen_iocs: set[str] = set()
    extracted_iocs: list[str] = []

    def _add_ioc(raw: str) -> None:
        parsed = detect_ioc(raw)
        if parsed.ioc_type == IOCType.UNKNOWN or parsed.is_private:
            return
        if parsed.value not in seen_iocs:
            seen_iocs.add(parsed.value)
            extracted_iocs.append(parsed.value)

    for received in msg.get_all("Received", []):
        for ip_match in _IPV4_RE.findall(str(received)):
            _add_ioc(ip_match)

    # Walk body parts & attachments
    attachments: list[AttachmentInfo] = []
    for part in msg.walk():
        disposition = str(part.get_content_disposition() or "").lower()
        filename = part.get_filename()

        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            sha256 = hashlib.sha256(payload).hexdigest()
            attachments.append(
                AttachmentInfo(
                    filename=filename or "unnamed_attachment",
                    content_type=part.get_content_type(),
                    size_bytes=len(payload),
                    sha256=sha256,
                )
            )
            _add_ioc(sha256)
            continue

        if part.get_content_type() in {"text/plain", "text/html"}:
            try:
                body = part.get_content()
            except Exception:
                raw_bytes = part.get_payload(decode=True) or b""
                body = raw_bytes.decode("utf-8", errors="replace")

            for raw_url in _URL_RE.findall(str(body)):
                cleaned_url = refang(raw_url.rstrip(".,;)]}>"))
                _add_ioc(cleaned_url)

    return PhishingAnalysis(
        subject=subject,
        sender=sender,
        reply_to=reply_to,
        return_path=return_path,
        auth_results=auth_results,
        spoofing_flags=spoofing_flags,
        attachments=attachments,
        extracted_iocs=extracted_iocs,
    )


def render_phishing_markdown(analysis: PhishingAnalysis, *, defang_output: bool = True) -> str:
    """Format a PhishingAnalysis and its enriched IOC verdicts as Markdown."""
    lines = [
        f"# TriageIQ Phishing Email Report: {analysis.subject}",
        "",
        f"- **From:** `{analysis.sender}`",
        f"- **Reply-To:** `{analysis.reply_to or 'N/A'}`",
        f"- **Return-Path:** `{analysis.return_path or 'N/A'}`",
        f"- **Auth Results:** {', '.join(f'{k.upper()}={v}' for k, v in analysis.auth_results.items()) or 'None'}",
        "",
    ]

    if analysis.spoofing_flags:
        lines.append("## Header / Auth Warnings")
        lines.append("")
        for flag in analysis.spoofing_flags:
            lines.append(f"- **WARNING:** {flag}")
        lines.append("")

    if analysis.attachments:
        lines.extend(["## Attachments", "", "| Filename | Type | Size (bytes) | SHA-256 |", "|---|---|---:|---|"])
        for att in analysis.attachments:
            lines.append(f"| `{att.filename}` | {att.content_type} | {att.size_bytes} | `{att.sha256}` |")
        lines.append("")

    lines.extend(["## Extracted IOC Verdicts", "", "| IOC | Type | Verdict | Score | MITRE ATT&CK |", "|---|---|---|---:|---|"])
    for v in sorted(analysis.verdicts, key=lambda item: item.score, reverse=True):
        display_ioc = defang(v.ioc.value) if defang_output else v.ioc.value
        mitre = ", ".join(t["id"] for t in v.mitre_techniques) or "-"
        lines.append(
            f"| `{display_ioc}` | {v.ioc.ioc_type.value.upper()} | **{v.label}** | {v.score}/100 | {mitre} |"
        )
    lines.append("")
    return "\n".join(lines)
