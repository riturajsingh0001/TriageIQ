"""Tests for v2 extensions: MITRE ATT&CK mapping and .eml phishing analyzer."""

import hashlib
from pathlib import Path

from triageiq.detector import detect_ioc
from triageiq.models import ProviderResult
from triageiq.phishing import parse_eml, render_phishing_markdown
from triageiq.scoring import ScoringConfig, score_results


def test_mitre_mapping_for_malicious_ip_with_shodan_and_otx() -> None:
    ioc = detect_ioc("45.33.32.156")
    results = [
        ProviderResult(provider="virustotal", ok=True, normalized_score=90),
        ProviderResult(provider="abuseipdb", ok=True, normalized_score=80),
        ProviderResult(
            provider="otx",
            ok=True,
            normalized_score=65,
            details={"top_pulses": ["Cobalt Strike C2"]},
        ),
        ProviderResult(
            provider="shodan",
            ok=True,
            normalized_score=50,
            details={"ports": [22, 3389], "vulns": ["CVE-2019-0708"]},
        ),
    ]
    verdict = score_results(ioc, results, config=ScoringConfig())
    ids = {t["id"] for t in verdict.mitre_techniques}
    assert "T1021.004" in ids  # SSH
    assert "T1021.001" in ids  # RDP
    assert "T1190" in ids      # Exploit public-facing app
    assert "T1071" in ids      # C2
    assert "T1595" in ids      # Active scanning


def test_mitre_mapping_skipped_for_benign() -> None:
    ioc = detect_ioc("8.8.8.8")
    verdict = score_results(
        ioc,
        [ProviderResult(provider="abuseipdb", ok=True, normalized_score=0)],
        config=ScoringConfig(),
    )
    assert verdict.label == "BENIGN"
    assert verdict.mitre_techniques == []


def test_parse_eml_extracts_spoofing_attachments_and_iocs() -> None:
    eml_path = Path("samples/phishing_sample.eml")
    analysis = parse_eml(eml_path)

    assert analysis.auth_results == {"spf": "fail", "dkim": "fail", "dmarc": "fail"}
    assert any("Reply-To domain" in f for f in analysis.spoofing_flags)
    assert any("SPF check fail" in f for f in analysis.spoofing_flags)

    assert len(analysis.attachments) == 1
    att = analysis.attachments[0]
    assert att.filename == "invoice.js"
    expected_sha256 = hashlib.sha256(b"alert('test');").hexdigest()
    assert att.sha256 == expected_sha256

    # Public relay IP, refanged URL, and attachment SHA-256 extracted; private 10.0.0.5 skipped
    assert "45.33.32.156" in analysis.extracted_iocs
    assert "https://login-verify.example.com/auth" in analysis.extracted_iocs
    assert expected_sha256 in analysis.extracted_iocs
    assert "10.0.0.5" not in analysis.extracted_iocs

    md = render_phishing_markdown(analysis, defang_output=True)
    assert "# TriageIQ Phishing Email Report" in md
    assert "invoice.js" in md
