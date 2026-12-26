"""Tests for the SQLite per-provider cache."""

import time
from pathlib import Path

from triageiq.cache import ProviderCache
from triageiq.models import ProviderResult


def test_cache_hit_and_miss(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path / "test_cache.db")
    res = ProviderResult(
        provider="abuseipdb",
        ok=True,
        normalized_score=80,
        summary="80% confidence",
        details={"total_reports": 12},
    )
    cache.set("45.33.32.156", "abuseipdb", res)

    hit = cache.get("45.33.32.156", "abuseipdb", ttl_seconds=3600)
    assert hit is not None
    assert hit.cached is True
    assert hit.normalized_score == 80
    assert hit.details["total_reports"] == 12

    assert cache.get("1.1.1.1", "abuseipdb", ttl_seconds=3600) is None


def test_cache_ignores_failed_results(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path / "test_cache.db")
    failed = ProviderResult(provider="virustotal", ok=False, error="Rate limit exceeded")
    cache.set("45.33.32.156", "virustotal", failed)

    assert cache.get("45.33.32.156", "virustotal", ttl_seconds=3600) is None


def test_cache_ttl_expiration_and_clear(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path / "test_cache.db")
    res = ProviderResult(provider="otx", ok=True, normalized_score=35, summary="1 pulse")
    cache.set("evil.com", "otx", res)

    # Simulate an old entry by sleeping briefly with tiny TTL
    time.sleep(0.05)
    assert cache.get("evil.com", "otx", ttl_seconds=0.01) is None

    removed = cache.clear()
    assert removed == 1
