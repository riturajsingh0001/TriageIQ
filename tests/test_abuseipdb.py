"""Tests for the AbuseIPDB provider using mocked HTTP responses."""

import httpx

from triageiq.detector import detect_ioc
from triageiq.providers.abuseipdb import AbuseIPDBProvider


async def test_abuseipdb_success() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Key"] == "test-key"
        assert request.url.params["ipAddress"] == "45.33.32.156"
        return httpx.Response(
            200,
            json={
                "data": {
                    "ipAddress": "45.33.32.156",
                    "abuseConfidenceScore": 87,
                    "totalReports": 1200,
                    "numDistinctUsers": 45,
                    "countryCode": "US",
                    "isp": "Example Hosting",
                    "isWhitelisted": False,
                }
            },
        )

    provider = AbuseIPDBProvider(api_key="test-key")
    ioc = detect_ioc("45.33.32.156")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await provider.lookup(ioc, client)

    assert result.ok is True
    assert result.normalized_score == 87
    assert "87% confidence" in result.summary
    assert "1,200 reports" in result.summary
    assert result.details["country_code"] == "US"


async def test_abuseipdb_missing_key() -> None:
    provider = AbuseIPDBProvider(api_key="")
    ioc = detect_ioc("45.33.32.156")

    async with httpx.AsyncClient() as client:
        result = await provider.lookup(ioc, client)

    assert result.ok is False
    assert "not configured" in (result.error or "")


async def test_abuseipdb_rate_limit() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(429, json={"errors": [{"detail": "Too many requests"}]})

    provider = AbuseIPDBProvider(api_key="test-key")
    ioc = detect_ioc("45.33.32.156")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await provider.lookup(ioc, client)

    assert result.ok is False
    assert "429" in (result.error or "")


async def test_abuseipdb_unsupported_ioc() -> None:
    provider = AbuseIPDBProvider(api_key="test-key")
    ioc = detect_ioc("evil.example.com")

    async with httpx.AsyncClient() as client:
        result = await provider.lookup(ioc, client)

    assert result.ok is False
    assert "Unsupported IOC type" in (result.error or "")
