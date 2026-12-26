"""GeoIP and RDAP/WHOIS context provider (no API key required)."""

import httpx

from triageiq.models import IOC, IOCType, ProviderResult
from triageiq.providers.base import BaseProvider


class GeoIPWhoisProvider(BaseProvider):
    """Fetch GeoIP/ASN for IPs (ip-api.com) and RDAP registration info for domains."""

    name = "geoip_whois"
    supported_types = {IOCType.IPV4, IOCType.IPV6, IOCType.DOMAIN}

    async def lookup(self, ioc: IOC, client: httpx.AsyncClient) -> ProviderResult:
        """Query free GeoIP or RDAP endpoints for analyst context."""
        if not self.supports(ioc):
            return ProviderResult(
                provider=self.name,
                ok=False,
                error=f"Unsupported IOC type: {ioc.ioc_type.value}",
            )

        if ioc.ioc_type.is_ip:
            return await self._lookup_ip(ioc, client)
        return await self._lookup_domain(ioc, client)

    async def _lookup_ip(self, ioc: IOC, client: httpx.AsyncClient) -> ProviderResult:
        url = f"http://ip-api.com/json/{ioc.value}"
        params = {"fields": "status,message,country,countryCode,city,isp,org,as,proxy,hosting"}
        try:
            response = await client.get(url, params=params, timeout=10.0)
        except httpx.TimeoutException:
            return ProviderResult(provider=self.name, ok=False, error="Request timed out")
        except httpx.HTTPError as exc:
            return ProviderResult(provider=self.name, ok=False, error=f"HTTP error: {exc}")

        if response.status_code >= 400:
            return ProviderResult(
                provider=self.name,
                ok=False,
                error=f"GeoIP returned HTTP {response.status_code}",
            )

        data = response.json()
        if data.get("status") != "success":
            return ProviderResult(
                provider=self.name,
                ok=False,
                error=data.get("message", "GeoIP lookup failed"),
            )

        country = data.get("countryCode") or data.get("country") or "Unknown"
        city = data.get("city") or ""
        asn = data.get("as") or data.get("org") or "Unknown ASN"
        loc = f"{city}, {country}".strip(", ")

        flags: list[str] = []
        if data.get("hosting"):
            flags.append("Hosting/Cloud")
        if data.get("proxy"):
            flags.append("Proxy/VPN")
        flag_str = f" [{', '.join(flags)}]" if flags else ""

        return ProviderResult(
            provider=self.name,
            ok=True,
            normalized_score=0,
            summary=f"{loc} | {asn}{flag_str}",
            details=data,
        )

    async def _lookup_domain(self, ioc: IOC, client: httpx.AsyncClient) -> ProviderResult:
        url = f"https://rdap.org/domain/{ioc.value}"
        try:
            response = await client.get(url, timeout=10.0, follow_redirects=True)
        except httpx.TimeoutException:
            return ProviderResult(provider=self.name, ok=False, error="Request timed out")
        except httpx.HTTPError as exc:
            return ProviderResult(provider=self.name, ok=False, error=f"HTTP error: {exc}")

        if response.status_code == 404:
            return ProviderResult(
                provider=self.name,
                ok=True,
                normalized_score=0,
                summary="Domain not found in RDAP",
                details={},
            )
        if response.status_code >= 400:
            return ProviderResult(
                provider=self.name,
                ok=False,
                error=f"RDAP returned HTTP {response.status_code}",
            )

        data = response.json()
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
        created = (events.get("registration") or "Unknown")[:10]
        statuses = data.get("status", [])
        status_str = statuses[0] if statuses else "unknown"

        return ProviderResult(
            provider=self.name,
            ok=True,
            normalized_score=0,
            summary=f"Registered: {created} | Status: {status_str}",
            details={
                "registration_date": created,
                "expiration_date": (events.get("expiration") or "")[:10],
                "status": statuses,
            },
        )
