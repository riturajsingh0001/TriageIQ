"""Tests for VirusTotal, OTX, Shodan, and GeoIP/RDAP providers."""

import httpx

from triageiq.detector import detect_ioc
from triageiq.providers import GeoIPWhoisProvider, OTXProvider, ShodanProvider, VirusTotalProvider


async def test_virustotal_tiered_scoring() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-apikey"] == "vt-key"
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 5,
                            "suspicious": 1,
                            "harmless": 70,
                            "undetected": 14,
                        }
                    }
                }
            },
        )

    provider = VirusTotalProvider(api_key="vt-key")
    ioc = detect_ioc("45.33.32.156")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await provider.lookup(ioc, client)

    assert result.ok is True
    assert result.normalized_score == 72
    assert "5/90 engines malicious" in result.summary


async def test_virustotal_not_found_is_no_data() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"error": {"code": "NotFoundError"}})

    provider = VirusTotalProvider(api_key="vt-key")
    ioc = detect_ioc("44d88612fea8a8f36de82e1278abb02f")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await provider.lookup(ioc, client)

    assert result.ok is True
    assert result.has_data is False
    assert result.normalized_score == 0


async def test_virustotal_zero_engines_is_no_data() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 0,
                            "harmless": 0,
                            "undetected": 0,
                        }
                    }
                }
            },
        )

    provider = VirusTotalProvider(api_key="vt-key")
    ioc = detect_ioc("44d88612fea8a8f36de82e1278abb02f")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await provider.lookup(ioc, client)

    assert result.ok is True
    assert result.has_data is False
    assert result.normalized_score == 0


async def test_virustotal_clean_analysis_has_data() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 0,
                            "harmless": 50,
                            "undetected": 13,
                        }
                    }
                }
            },
        )

    provider = VirusTotalProvider(api_key="vt-key")
    ioc = detect_ioc("44d88612fea8a8f36de82e1278abb02f")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await provider.lookup(ioc, client)

    assert result.ok is True
    assert result.has_data is True
    assert result.normalized_score == 0


async def test_otx_pulses() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["X-OTX-API-KEY"] == "otx-key"
        return httpx.Response(
            200,
            json={
                "pulse_info": {
                    "count": 4,
                    "pulses": [{"name": "Cobalt Strike C2"}, {"name": "Botnet Scan"}],
                },
                "country_code": "DE",
            },
        )

    provider = OTXProvider(api_key="otx-key")
    ioc = detect_ioc("evil.example.com")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await provider.lookup(ioc, client)

    assert result.ok is True
    assert result.normalized_score == 65
    assert "4 threat pulses" in result.summary
    assert "Cobalt Strike C2" in result.summary


async def test_shodan_ports_and_vulns() -> None:
    def handler(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "ports": [22, 445, 3389],
                "vulns": ["CVE-2019-0708"],
                "org": "Shady Hosting",
            },
        )

    provider = ShodanProvider(api_key="shodan-key")
    ioc = detect_ioc("45.33.32.156")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await provider.lookup(ioc, client)

    assert result.ok is True
    # 1 CVE (20) + 3 risky ports (30) = 50
    assert result.normalized_score == 50
    assert "1 CVEs" in result.summary


async def test_geoip_ip_and_domain_rdap() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "ip-api.com" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "countryCode": "US",
                    "city": "Ashburn",
                    "as": "AS15169 Google LLC",
                    "hosting": True,
                    "proxy": False,
                },
            )
        return httpx.Response(
            200,
            json={
                "events": [{"eventAction": "registration", "eventDate": "2020-01-15T00:00:00Z"}],
                "status": ["client transfer prohibited"],
            },
        )

    provider = GeoIPWhoisProvider()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        ip_res = await provider.lookup(detect_ioc("8.8.8.8"), client)
        dom_res = await provider.lookup(detect_ioc("example.com"), client)

    assert ip_res.ok is True
    assert "Ashburn, US" in ip_res.summary
    assert "Hosting/Cloud" in ip_res.summary

    assert dom_res.ok is True
    assert "2020-01-15" in dom_res.summary
