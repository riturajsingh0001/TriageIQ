"""Tests for batch CSV/JSON parsing, deduplication, retry backoff, and Markdown output."""

import json
from pathlib import Path

import httpx

from triageiq.batch import enrich_batch, extract_iocs_from_csv, extract_iocs_from_json
from triageiq.cache import ProviderCache
from triageiq.detector import detect_ioc
from triageiq.models import IOCType, ProviderResult
from triageiq.providers.base import BaseProvider
from triageiq.reporters.markdown import render_batch_markdown, render_markdown_ticket
from triageiq.scoring import ScoringConfig, score_results
from triageiq.utils import AsyncRateLimiter, lookup_with_policy


class _FlakyProvider(BaseProvider):
    name = "abuseipdb"
    supported_types = {IOCType.IPV4}

    def __init__(self) -> None:
        self.calls = 0

    async def lookup(self, ioc, client):
        self.calls += 1
        if self.calls == 1:
            return ProviderResult(provider=self.name, ok=False, error="Rate limit exceeded (429)")
        return ProviderResult(provider=self.name, ok=True, normalized_score=75, summary="Recovered")


def test_extract_csv_deduplicates_and_refangs(tmp_path: Path) -> None:
    csv_file = tmp_path / "alerts.csv"
    csv_file.write_text(
        "dst_ip,note\n8.8.8.8,dns\n8[.]8[.]8[.]8,dup\ninvalid,bad\n45.33.32.156,ssh\n",
        encoding="utf-8",
    )
    iocs = extract_iocs_from_csv(csv_file)
    assert iocs == ["8.8.8.8", "45.33.32.156"]


def test_extract_json_deduplicates(tmp_path: Path) -> None:
    json_file = tmp_path / "alerts.json"
    json_file.write_text(
        json.dumps([{"ioc": "evil.com"}, {"ioc": "evil[.]com"}, {"ioc": "1.1.1.1"}]),
        encoding="utf-8",
    )
    iocs = extract_iocs_from_json(json_file)
    assert iocs == ["evil.com", "1.1.1.1"]


async def test_retry_on_429_and_cache_population(tmp_path: Path) -> None:
    provider = _FlakyProvider()
    cache = ProviderCache(tmp_path / "cache.db")
    ioc = detect_ioc("45.33.32.156")

    async with httpx.AsyncClient() as client:
        first = await lookup_with_policy(
            provider,
            ioc,
            client,
            cache=cache,
            rate_limiter=AsyncRateLimiter({"abuseipdb": 0.0}),
            max_retries=2,
            backoff_base=0.01,
        )
        second = await lookup_with_policy(
            provider,
            ioc,
            client,
            cache=cache,
            rate_limiter=AsyncRateLimiter({"abuseipdb": 0.0}),
        )

    assert first.ok is True
    assert first.cached is False
    assert provider.calls == 2  # 1 failed + 1 retry
    assert second.ok is True
    assert second.cached is True
    assert provider.calls == 2  # served from cache


async def test_enrich_batch_and_markdown_report(tmp_path: Path) -> None:
    provider = _FlakyProvider()
    cfg = ScoringConfig(allowlist_ips={"8.8.8.8"})
    verdicts = await enrich_batch(
        ["8.8.8.8", "192.168.1.10", "45.33.32.156"],
        providers=[provider],
        config=cfg,
        cache=ProviderCache(tmp_path / "batch.db"),
        rate_limiter=AsyncRateLimiter({"abuseipdb": 0.0}),
    )

    assert [v.label for v in verdicts] == ["BENIGN", "INTERNAL", "MALICIOUS"]

    md = render_batch_markdown(verdicts, defang_output=True)
    assert "# TriageIQ Batch Triage Report" in md
    assert "45[.]33[.]32[.]156" in md
    assert "# Flagged IOC Tickets" in md

    ticket = render_markdown_ticket(score_results(detect_ioc("45.33.32.156"), [
        ProviderResult(provider="abuseipdb", ok=True, normalized_score=75, summary="75% confidence")
    ]))
    assert "## TriageIQ Alert Note: `45[.]33[.]32[.]156`" in ticket
    assert "Escalate to Tier-2" in ticket

    unknown_verdict = score_results(
        detect_ioc("8839684bba2430c8161b50f18f99e3bb11c8a08ea6095ff79a7023be09550447"),
        [ProviderResult(provider="virustotal", ok=True, has_data=False, summary="Not found in VirusTotal (no data)")],
    )
    unknown_md = render_batch_markdown([unknown_verdict], defang_output=True)
    assert "- **UNKNOWN:** 1" in unknown_md
    assert "Absence of evidence is not evidence of safety." in unknown_md
    assert "# Flagged IOC Tickets" in unknown_md
    assert "### Recommended Next Step" in unknown_md
    assert "sandbox" in unknown_md
    assert "24-48 hours" in unknown_md
    assert "investigate the source of the alert manually" in unknown_md

    unknown_ticket = render_markdown_ticket(unknown_verdict, defang_output=True)
    assert "### Recommended Next Step" in unknown_ticket
    assert "sandbox" in unknown_ticket
    assert "24-48 hours" in unknown_ticket
    assert "investigate the source of the alert manually" in unknown_ticket

    from io import StringIO
    from rich.console import Console
    from triageiq.reporters.terminal import render_verdict

    buf = StringIO()
    render_verdict(unknown_verdict, console=Console(file=buf, force_terminal=False, width=120))
    term_out = buf.getvalue()
    assert "Recommended Next Step:" in term_out
    assert "sandbox" in term_out
    assert "24-48 hours" in term_out
    assert "investigate the source of the alert manually" in term_out
