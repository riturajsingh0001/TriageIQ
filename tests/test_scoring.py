"""Tests for the weighted scoring engine."""

from triageiq.detector import detect_ioc
from triageiq.models import ProviderResult
from triageiq.scoring import ScoringConfig, score_results


def test_weighted_score_all_providers() -> None:
    ioc = detect_ioc("45.33.32.156")
    results = [
        ProviderResult(provider="virustotal", ok=True, normalized_score=90),
        ProviderResult(provider="abuseipdb", ok=True, normalized_score=80),
        ProviderResult(provider="otx", ok=True, normalized_score=65),
        ProviderResult(provider="shodan", ok=True, normalized_score=20),
        ProviderResult(provider="geoip_whois", ok=True, normalized_score=0),
    ]
    verdict = score_results(ioc, results, config=ScoringConfig())
    # (90*0.4 + 80*0.3 + 65*0.2 + 20*0.1) = 36 + 24 + 13 + 2 = 75
    assert verdict.score == 75
    assert verdict.label == "MALICIOUS"
    assert verdict.confidence == "HIGH"


def test_graceful_degradation_skips_failed_providers() -> None:
    ioc = detect_ioc("45.33.32.156")
    results = [
        ProviderResult(provider="virustotal", ok=False, error="Rate limit exceeded"),
        ProviderResult(provider="abuseipdb", ok=True, normalized_score=50),
        ProviderResult(provider="otx", ok=True, normalized_score=50),
    ]
    verdict = score_results(ioc, results, config=ScoringConfig())
    assert verdict.score == 50
    assert verdict.label == "SUSPICIOUS"
    assert verdict.confidence == "MEDIUM"


def test_weak_signal_guard_caps_shodan_only_at_suspicious() -> None:
    ioc = detect_ioc("45.33.32.156")
    results = [
        ProviderResult(provider="shodan", ok=True, normalized_score=90),
    ]
    verdict = score_results(ioc, results, config=ScoringConfig())
    assert verdict.score == 90
    assert verdict.label == "SUSPICIOUS"
    assert verdict.confidence == "LOW"


def test_allowlist_overrides_malicious_scores() -> None:
    cfg = ScoringConfig(allowlist_ips={"8.8.8.8"}, allowlist_domains={"google.com"})
    ioc = detect_ioc("8.8.8.8")
    results = [ProviderResult(provider="abuseipdb", ok=True, normalized_score=85)]
    verdict = score_results(ioc, results, config=cfg)
    assert verdict.score == 0
    assert verdict.label == "BENIGN"
    assert verdict.confidence == "HIGH"
    assert verdict.results[0].provider == "allowlist"

    sub_ioc = detect_ioc("dns.google.com")
    sub_verdict = score_results(sub_ioc, [], config=cfg)
    assert sub_verdict.label == "BENIGN"


def test_all_providers_failed_returns_unavailable() -> None:
    ioc = detect_ioc("45.33.32.156")
    results = [
        ProviderResult(provider="virustotal", ok=False, error="Timeout"),
        ProviderResult(provider="abuseipdb", ok=False, error="Not configured"),
    ]
    verdict = score_results(ioc, results, config=ScoringConfig())
    assert verdict.score == 0
    assert verdict.label == "UNAVAILABLE"
    assert verdict.confidence == "NONE"
