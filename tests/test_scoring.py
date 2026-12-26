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
        ProviderResult(provider="abuseipdb", ok=False, error="Rate limit exceeded (429)"),
    ]
    verdict = score_results(ioc, results, config=ScoringConfig())
    assert verdict.score == 0
    assert verdict.label == "UNAVAILABLE"
    assert verdict.confidence == "NONE"


def test_vt_high_detection_with_otx_no_data_is_malicious() -> None:
    ioc = detect_ioc("8839684bba2430c8161b50f18f99e3bb11c8a08ea6095ff79a7023be09550447")
    results = [
        ProviderResult(
            provider="virustotal",
            ok=True,
            has_data=True,
            normalized_score=100,
            summary="58/68 engines malicious",
            details={"malicious": 58, "total_engines": 68},
        ),
        ProviderResult(
            provider="otx",
            ok=True,
            has_data=False,
            normalized_score=0,
            summary="0 threat pulses (no data)",
            details={"pulse_count": 0},
        ),
    ]
    verdict = score_results(ioc, results, config=ScoringConfig())
    assert verdict.score >= 85
    assert verdict.label == "MALICIOUS"
    assert "excluded from score" in results[1].summary


def test_vt_strong_signal_override_with_low_other_scores() -> None:
    ioc = detect_ioc("8839684bba2430c8161b50f18f99e3bb11c8a08ea6095ff79a7023be09550447")
    results = [
        ProviderResult(
            provider="virustotal",
            ok=True,
            has_data=True,
            normalized_score=100,
            details={"malicious": 58, "total_engines": 68},
        ),
        ProviderResult(
            provider="otx",
            ok=True,
            has_data=True,
            normalized_score=35,
            details={"pulse_count": 1},
        ),
    ]
    verdict = score_results(ioc, results, config=ScoringConfig())
    assert verdict.score >= 85
    assert verdict.label == "MALICIOUS"


def test_vt_moderate_with_otx_no_data_not_dragged_down() -> None:
    ioc = detect_ioc("8839684bba2430c8161b50f18f99e3bb11c8a08ea6095ff79a7023be09550447")
    results = [
        ProviderResult(
            provider="virustotal",
            ok=True,
            has_data=True,
            normalized_score=55,
            summary="13/65 engines malicious",
            details={"malicious": 13, "total_engines": 65},
        ),
        ProviderResult(
            provider="otx",
            ok=True,
            has_data=False,
            normalized_score=0,
            summary="0 threat pulses (no data)",
        ),
    ]
    verdict = score_results(ioc, results, config=ScoringConfig())
    assert verdict.score == 55
    assert verdict.label == "SUSPICIOUS"
    assert "excluded from score" in results[1].summary


def test_vt_not_found_and_otx_no_data_returns_unknown() -> None:
    ioc = detect_ioc("8839684bba2430c8161b50f18f99e3bb11c8a08ea6095ff79a7023be09550447")
    results = [
        ProviderResult(
            provider="virustotal",
            ok=True,
            has_data=False,
            normalized_score=0,
            summary="Not found in VirusTotal (no data)",
            details={"malicious": 0, "total_engines": 0},
        ),
        ProviderResult(
            provider="otx",
            ok=True,
            has_data=False,
            normalized_score=0,
            summary="0 threat pulses (no data)",
        ),
    ]
    verdict = score_results(ioc, results, config=ScoringConfig())
    assert verdict.score == 0
    assert verdict.label == "UNKNOWN"
    assert verdict.confidence == "NONE"


def test_vt_zero_engines_returns_unknown() -> None:
    ioc = detect_ioc("8839684bba2430c8161b50f18f99e3bb11c8a08ea6095ff79a7023be09550447")
    results = [
        ProviderResult(
            provider="virustotal",
            ok=True,
            has_data=False,
            normalized_score=0,
            summary="0/0 engines (no analysis data)",
            details={"malicious": 0, "total_engines": 0},
        ),
    ]
    verdict = score_results(ioc, results, config=ScoringConfig())
    assert verdict.label == "UNKNOWN"


def test_vt_clean_analysis_with_otx_no_data_returns_benign() -> None:
    ioc = detect_ioc("8839684bba2430c8161b50f18f99e3bb11c8a08ea6095ff79a7023be09550447")
    results = [
        ProviderResult(
            provider="virustotal",
            ok=True,
            has_data=True,
            normalized_score=0,
            summary="0/63 engines malicious",
            details={"malicious": 0, "total_engines": 63},
        ),
        ProviderResult(
            provider="otx",
            ok=True,
            has_data=False,
            normalized_score=0,
            summary="0 threat pulses (no data)",
        ),
    ]
    verdict = score_results(ioc, results, config=ScoringConfig())
    assert verdict.score == 0
    assert verdict.label == "BENIGN"
    assert verdict.confidence == "MEDIUM"
