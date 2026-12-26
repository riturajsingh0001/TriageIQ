"""VirusTotal v3 threat intelligence provider."""

import base64
import os

import httpx

from triageiq.models import IOC, IOCType, ProviderResult
from triageiq.providers.base import BaseProvider


def _vt_score(malicious: int, suspicious: int) -> int:
    """Map VirusTotal engine detections to a 0-100 risk score using a tiered curve."""
    if malicious >= 8:
        return min(100, 90 + (malicious - 8))
    if malicious >= 3:
        return 60 + (malicious - 3) * 6
    if malicious >= 1:
        return 30 + (malicious - 1) * 15
    if suspicious >= 3:
        return 35
    if suspicious >= 1:
        return 20
    return 0


class VirusTotalProvider(BaseProvider):
    """Enrich IPs, domains, URLs, and file hashes via VirusTotal v3."""

    name = "virustotal"
    supported_types = {
        IOCType.IPV4,
        IOCType.IPV6,
        IOCType.DOMAIN,
        IOCType.URL,
        IOCType.MD5,
        IOCType.SHA1,
        IOCType.SHA256,
    }
    base_url = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("VIRUSTOTAL_API_KEY", "").strip()

    def is_configured(self) -> bool:
        """Return True when VIRUSTOTAL_API_KEY is set."""
        return bool(self.api_key)

    def _endpoint_for(self, ioc: IOC) -> str:
        if ioc.ioc_type.is_ip:
            return f"{self.base_url}/ip_addresses/{ioc.value}"
        if ioc.ioc_type == IOCType.DOMAIN:
            return f"{self.base_url}/domains/{ioc.value}"
        if ioc.ioc_type == IOCType.URL:
            url_id = base64.urlsafe_b64encode(ioc.value.encode()).decode().rstrip("=")
            return f"{self.base_url}/urls/{url_id}"
        return f"{self.base_url}/files/{ioc.value}"

    async def lookup(self, ioc: IOC, client: httpx.AsyncClient) -> ProviderResult:
        """Query VirusTotal v3 for last_analysis_stats."""
        if not self.supports(ioc):
            return ProviderResult(
                provider=self.name,
                ok=False,
                error=f"Unsupported IOC type: {ioc.ioc_type.value}",
            )
        if not self.api_key:
            return ProviderResult(
                provider=self.name,
                ok=False,
                error="VIRUSTOTAL_API_KEY is not configured",
            )

        headers = {"x-apikey": self.api_key, "Accept": "application/json"}
        try:
            response = await client.get(self._endpoint_for(ioc), headers=headers, timeout=15.0)
        except httpx.TimeoutException:
            return ProviderResult(provider=self.name, ok=False, error="Request timed out")
        except httpx.HTTPError as exc:
            return ProviderResult(provider=self.name, ok=False, error=f"HTTP error: {exc}")

        if response.status_code == 404:
            return ProviderResult(
                provider=self.name,
                ok=True,
                has_data=False,
                normalized_score=0,
                summary="Not found in VirusTotal (no data)",
                details={"malicious": 0, "suspicious": 0, "total_engines": 0},
            )
        if response.status_code == 401:
            return ProviderResult(provider=self.name, ok=False, error="Invalid VirusTotal API key")
        if response.status_code == 429:
            return ProviderResult(provider=self.name, ok=False, error="Rate limit exceeded (429)")
        if response.status_code >= 400:
            return ProviderResult(
                provider=self.name,
                ok=False,
                error=f"API returned HTTP {response.status_code}",
            )

        attrs = response.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        total = malicious + suspicious + harmless + undetected

        if total == 0:
            return ProviderResult(
                provider=self.name,
                ok=True,
                has_data=False,
                normalized_score=0,
                summary="0/0 engines (no analysis data)",
                details={
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 0,
                    "total_engines": 0,
                    "reputation": attrs.get("reputation"),
                },
            )

        score = _vt_score(malicious, suspicious)
        summary = f"{malicious}/{total} engines malicious"
        if suspicious:
            summary += f", {suspicious} suspicious"

        return ProviderResult(
            provider=self.name,
            ok=True,
            has_data=True,
            normalized_score=score,
            summary=summary,
            details={
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
                "total_engines": total,
                "reputation": attrs.get("reputation"),
            },
        )
