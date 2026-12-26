"""Shodan threat intelligence provider."""

import os

import httpx

from triageiq.models import IOC, IOCType, ProviderResult
from triageiq.providers.base import BaseProvider

_RISKY_PORTS = {21, 22, 23, 445, 1433, 3306, 3389, 5900, 6379, 27017}


def _shodan_score(ports: list[int], vulns: list[str]) -> int:
    """Compute a heuristic exposure score (0-100) from open risky ports and CVEs."""
    risky_open = [p for p in ports if p in _RISKY_PORTS]
    score = min(60, len(vulns) * 20) + min(40, len(risky_open) * 10)
    return max(0, min(100, score))


class ShodanProvider(BaseProvider):
    """Enrich IP addresses with open ports, services, and CVEs via Shodan."""

    name = "shodan"
    supported_types = {IOCType.IPV4, IOCType.IPV6}
    base_url = "https://api.shodan.io/shodan/host"

    def __init__(self, api_key: str | None = None) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("SHODAN_API_KEY", "").strip()

    def is_configured(self) -> bool:
        """Return True when SHODAN_API_KEY is set."""
        return bool(self.api_key)

    async def lookup(self, ioc: IOC, client: httpx.AsyncClient) -> ProviderResult:
        """Query Shodan host endpoint for open ports and vulnerabilities."""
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
                error="SHODAN_API_KEY is not configured",
            )

        try:
            response = await client.get(
                f"{self.base_url}/{ioc.value}",
                params={"key": self.api_key},
                timeout=15.0,
            )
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
                summary="No open ports indexed in Shodan (no data)",
                details={"ports": [], "vulns": []},
            )
        if response.status_code in (401, 403):
            return ProviderResult(provider=self.name, ok=False, error="Invalid Shodan API key")
        if response.status_code == 429:
            return ProviderResult(provider=self.name, ok=False, error="Rate limit exceeded (429)")
        if response.status_code >= 400:
            return ProviderResult(
                provider=self.name,
                ok=False,
                error=f"API returned HTTP {response.status_code}",
            )

        data = response.json()
        ports = sorted(int(p) for p in data.get("ports", []))
        vulns = sorted(str(v) for v in data.get("vulns", []))
        org = data.get("org") or "Unknown Org"

        score = _shodan_score(ports, vulns)
        ports_preview = ", ".join(str(p) for p in ports[:6])
        if len(ports) > 6:
            ports_preview += f" (+{len(ports) - 6} more)"
        summary = f"Ports: [{ports_preview or 'none'}], {len(vulns)} CVEs ({org})"

        return ProviderResult(
            provider=self.name,
            ok=True,
            normalized_score=score,
            summary=summary,
            details={
                "ports": ports,
                "vulns": vulns,
                "org": org,
                "isp": data.get("isp"),
                "os": data.get("os"),
                "country_code": data.get("country_code"),
            },
        )
