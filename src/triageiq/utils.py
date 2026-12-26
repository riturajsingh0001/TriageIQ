"""Async rate limiting and retry-with-backoff utilities."""

import asyncio
import time

import httpx

from triageiq.cache import ProviderCache
from triageiq.models import IOC, ProviderResult
from triageiq.providers.base import BaseProvider

# Minimum interval (seconds) between requests per provider to respect free-tier quotas.
DEFAULT_MIN_INTERVALS: dict[str, float] = {
    "virustotal": 15.0,   # 4 requests / minute on VT public API
    "abuseipdb": 1.0,
    "otx": 0.5,
    "shodan": 1.0,
    "geoip_whois": 1.5,   # ip-api.com allows 45 req / minute
}


class AsyncRateLimiter:
    """Per-provider async spacing limiter."""

    def __init__(self, min_intervals: dict[str, float] | None = None) -> None:
        self._intervals = dict(DEFAULT_MIN_INTERVALS)
        if min_intervals:
            self._intervals.update(min_intervals)
        self._locks: dict[str, asyncio.Lock] = {}
        self._last_call: dict[str, float] = {}

    async def acquire(self, provider: str) -> None:
        """Wait if needed so calls to the same provider respect min_interval."""
        interval = self._intervals.get(provider, 0.0)
        if interval <= 0:
            return

        lock = self._locks.setdefault(provider, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            last = self._last_call.get(provider)
            if last is not None:
                wait_for = interval - (now - last)
                if wait_for > 0:
                    await asyncio.sleep(wait_for)
            self._last_call[provider] = time.monotonic()


def _is_transient(result: ProviderResult) -> bool:
    """Return True if a failed ProviderResult is worth retrying."""
    if result.ok or not result.error:
        return False
    err = result.error.lower()
    return "429" in err or "timed out" in err or "rate limit" in err


async def lookup_with_policy(
    provider: BaseProvider,
    ioc: IOC,
    client: httpx.AsyncClient,
    *,
    cache: ProviderCache | None = None,
    cache_ttl_seconds: float = 86400.0,
    rate_limiter: AsyncRateLimiter | None = None,
    max_retries: int = 2,
    backoff_base: float = 1.0,
) -> ProviderResult:
    """Execute provider.lookup with cache check, rate limiting, and exponential backoff."""
    if not provider.is_configured():
        return await provider.lookup(ioc, client)

    if cache is not None:
        cached = cache.get(ioc.value, provider.name, ttl_seconds=cache_ttl_seconds)
        if cached is not None:
            return cached

    result = ProviderResult(provider=provider.name, ok=False, error="Lookup not executed")
    for attempt in range(max_retries + 1):
        if rate_limiter is not None:
            await rate_limiter.acquire(provider.name)

        result = await provider.lookup(ioc, client)
        if result.ok or not _is_transient(result) or attempt == max_retries:
            break

        await asyncio.sleep(backoff_base * (2**attempt))

    if cache is not None and result.ok:
        cache.set(ioc.value, provider.name, result)

    return result
