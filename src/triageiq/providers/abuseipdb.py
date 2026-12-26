"""AbuseIPDB threat intelligence provider."""

import os

import httpx

from triageiq.models import IOC, IOCType, ProviderResult
from triageiq.providers.base import BaseProvider


class AbuseIPDBProvider(BaseProvider):
    """Enrich IPv4 and IPv6 addresses via the AbuseIPDB v2 API."""

    name = "abuseipdb"
    supported_types = {IOCType.IPV4, IOCType.IPV6}
    endpoint = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, api_key: str | None = None, max_age_days: int = 90) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("ABUSEIPDB_API_KEY", "").strip()
        self.max_age_days = max_age_days

    def is_configured(self) -> bool:
        """Return True when ABUSEIPDB_API_KEY is set."""
        return bool(self.api_key)

    async def lookup(self, ioc: IOC, client: httpx.AsyncClient) -> ProviderResult:
        """Query AbuseIPDB for IP reputation and report counts."""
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
                error="ABUSEIPDB_API_KEY is not configured",
            )

        headers = {
            "Key": self.api_key,
            "Accept": "application/json",
        }
        params = {
            "ipAddress": ioc.value,
            "maxAgeInDays": str(self.max_age_days),
            "verbose": "",
        }

        try:
            response = await client.get(self.endpoint, headers=headers, params=params, timeout=15.0)
        except httpx.TimeoutException:
            return ProviderResult(provider=self.name, ok=False, error="Request timed out")
        except httpx.HTTPError as exc:
            return ProviderResult(provider=self.name, ok=False, error=f"HTTP error: {exc}")

        if response.status_code == 401:
            return ProviderResult(provider=self.name, ok=False, error="Invalid AbuseIPDB API key")
        if response.status_code == 429:
            return ProviderResult(provider=self.name, ok=False, error="Rate limit exceeded (429)")
        if response.status_code >= 400:
            return ProviderResult(
                provider=self.name,
                ok=False,
                error=f"API returned HTTP {response.status_code}",
            )

        payload = response.json().get("data", {})
        confidence = int(payload.get("abuseConfidenceScore", 0))
        total_reports = int(payload.get("totalReports", 0))
        distinct_users = int(payload.get("numDistinctUsers", 0))
        country = payload.get("countryCode") or "Unknown"
        isp = payload.get("isp") or "Unknown ISP"
        is_whitelisted = bool(payload.get("isWhitelisted", False))

        score = max(0, min(100, confidence))
        summary = f"{confidence}% confidence, {total_reports:,} reports ({country}, {isp})"
        if is_whitelisted:
            summary += " [Whitelisted]"

        return ProviderResult(
            provider=self.name,
            ok=True,
            normalized_score=score,
            summary=summary,
            details={
                "abuse_confidence_score": confidence,
                "total_reports": total_reports,
                "num_distinct_users": distinct_users,
                "country_code": country,
                "isp": isp,
                "domain": payload.get("domain"),
                "usage_type": payload.get("usageType"),
                "is_whitelisted": is_whitelisted,
                "last_reported_at": payload.get("lastReportedAt"),
            },
        )
