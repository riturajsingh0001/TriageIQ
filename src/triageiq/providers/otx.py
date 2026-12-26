"""AlienVault OTX threat intelligence provider."""

import os
from urllib.parse import quote

import httpx

from triageiq.models import IOC, IOCType, ProviderResult
from triageiq.providers.base import BaseProvider


def _otx_score(pulse_count: int) -> int:
    """Map OTX threat pulse count to a 0-100 risk score."""
    if pulse_count >= 6:
        return 90
    if pulse_count >= 3:
        return 65
    if pulse_count >= 1:
        return 35
    return 0


class OTXProvider(BaseProvider):
    """Enrich IPs, domains, URLs, and hashes via AlienVault OTX."""

    name = "otx"
    supported_types = {
        IOCType.IPV4,
        IOCType.IPV6,
        IOCType.DOMAIN,
        IOCType.URL,
        IOCType.MD5,
        IOCType.SHA1,
        IOCType.SHA256,
    }
    base_url = "https://otx.alienvault.com/api/v1/indicators"

    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("OTX_API_KEY", "").strip()

    def is_configured(self) -> bool:
        """Return True when OTX_API_KEY is set."""
        return bool(self.api_key)

    def _endpoint_for(self, ioc: IOC) -> str:
        if ioc.ioc_type == IOCType.IPV4:
            return f"{self.base_url}/IPv4/{ioc.value}/general"
        if ioc.ioc_type == IOCType.IPV6:
            return f"{self.base_url}/IPv6/{ioc.value}/general"
        if ioc.ioc_type == IOCType.DOMAIN:
            return f"{self.base_url}/domain/{ioc.value}/general"
        if ioc.ioc_type == IOCType.URL:
            return f"{self.base_url}/url/{quote(ioc.value, safe='')}/general"
        return f"{self.base_url}/file/{ioc.value}/general"

    async def lookup(self, ioc: IOC, client: httpx.AsyncClient) -> ProviderResult:
        """Query AlienVault OTX for pulse mentions."""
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
                error="OTX_API_KEY is not configured",
            )

        headers = {"X-OTX-API-KEY": self.api_key, "Accept": "application/json"}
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
                summary="0 threat pulses (no data)",
                details={"pulse_count": 0},
            )
        if response.status_code in (401, 403):
            return ProviderResult(provider=self.name, ok=False, error="Invalid OTX API key")
        if response.status_code == 429:
            return ProviderResult(provider=self.name, ok=False, error="Rate limit exceeded (429)")
        if response.status_code >= 400:
            return ProviderResult(
                provider=self.name,
                ok=False,
                error=f"API returned HTTP {response.status_code}",
            )

        data = response.json()
        pulse_info = data.get("pulse_info", {})
        pulse_count = int(pulse_info.get("count", 0))
        pulses = [p.get("name") for p in pulse_info.get("pulses", [])[:3] if p.get("name")]

        has_data = pulse_count > 0
        score = _otx_score(pulse_count)
        summary = f"{pulse_count} threat pulse{'s' if pulse_count != 1 else ''}"
        if not has_data:
            summary += " (no data)"
        elif pulses:
            summary += f" ({', '.join(pulses)})"

        return ProviderResult(
            provider=self.name,
            ok=True,
            has_data=has_data,
            normalized_score=score,
            summary=summary,
            details={
                "pulse_count": pulse_count,
                "top_pulses": pulses,
                "country": data.get("country_code"),
                "asn": data.get("asn"),
            },
        )
