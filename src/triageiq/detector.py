"""IOC detection, refanging, and defanging utilities."""

import ipaddress
import re
from urllib.parse import urlparse

from triageiq.models import IOC, IOCType

_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
_IPV4_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$")
_IPV6_BRACKET_PORT_RE = re.compile(r"^\[([^\]]+)\]:(\d{1,5})$")


def refang(value: str) -> str:
    """Convert defanged IOCs (e.g. hxxps://evil[.]com) back to standard form."""
    cleaned = value.strip()
    cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".")
    cleaned = cleaned.replace("[://]", "://").replace("[:]", ":")
    return cleaned


def defang(value: str) -> str:
    """Defang an IOC for safe sharing in tickets and reports."""
    result = re.sub(r"^https://", "hxxps://", value, flags=re.IGNORECASE)
    result = re.sub(r"^http://", "hxxp://", result, flags=re.IGNORECASE)
    return result.replace(".", "[.]")


def _parse_ip(value: str) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address] | None:
    """Parse an IPv4/IPv6 string, stripping an optional port if present."""
    candidate = value
    if match := _IPV4_PORT_RE.match(value):
        candidate = match.group(1)
    elif match := _IPV6_BRACKET_PORT_RE.match(value):
        candidate = match.group(1)

    try:
        ip_obj = ipaddress.ip_address(candidate)
        return str(ip_obj), ip_obj
    except ValueError:
        return None


def detect_ioc(raw: str) -> IOC:
    """Classify a raw IOC string into a normalized IOC object."""
    normalized = refang(raw)
    if not normalized:
        return IOC(raw=raw, value="", ioc_type=IOCType.UNKNOWN)

    # 1. URL check
    if normalized.lower().startswith(("http://", "https://")):
        parsed = urlparse(normalized)
        if parsed.netloc:
            return IOC(raw=raw, value=normalized, ioc_type=IOCType.URL)
        return IOC(raw=raw, value=normalized, ioc_type=IOCType.UNKNOWN)

    # 2. IPv4 / IPv6 check
    if parsed_ip := _parse_ip(normalized):
        ip_str, ip_obj = parsed_ip
        ioc_type = IOCType.IPV4 if ip_obj.version == 4 else IOCType.IPV6
        return IOC(
            raw=raw,
            value=ip_str,
            ioc_type=ioc_type,
            is_private=not ip_obj.is_global,
        )

    # 3. File hash checks (normalize to lowercase)
    if _MD5_RE.match(normalized):
        return IOC(raw=raw, value=normalized.lower(), ioc_type=IOCType.MD5)
    if _SHA1_RE.match(normalized):
        return IOC(raw=raw, value=normalized.lower(), ioc_type=IOCType.SHA1)
    if _SHA256_RE.match(normalized):
        return IOC(raw=raw, value=normalized.lower(), ioc_type=IOCType.SHA256)

    # 4. Domain check (strip trailing dot if present)
    domain_candidate = normalized.rstrip(".").lower()
    if _DOMAIN_RE.match(domain_candidate):
        return IOC(raw=raw, value=domain_candidate, ioc_type=IOCType.DOMAIN)

    return IOC(raw=raw, value=normalized, ioc_type=IOCType.UNKNOWN)
