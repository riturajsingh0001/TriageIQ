"""Core data models for TriageIQ."""

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class IOCType(str, Enum):
    """Supported Indicator of Compromise types."""

    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    UNKNOWN = "unknown"

    @property
    def is_ip(self) -> bool:
        """Return True if the IOC type is an IP address."""
        return self in {IOCType.IPV4, IOCType.IPV6}

    @property
    def is_hash(self) -> bool:
        """Return True if the IOC type is a file hash."""
        return self in {IOCType.MD5, IOCType.SHA1, IOCType.SHA256}


@dataclass(slots=True)
class IOC:
    """Normalized Indicator of Compromise."""

    raw: str
    value: str
    ioc_type: IOCType
    is_private: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "raw": self.raw,
            "value": self.value,
            "ioc_type": self.ioc_type.value,
            "is_private": self.is_private,
        }


@dataclass(slots=True)
class ProviderResult:
    """Normalized enrichment result from a single threat-intel provider."""

    provider: str
    ok: bool
    normalized_score: int = 0
    summary: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    cached: bool = False
    has_data: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return asdict(self)


@dataclass(slots=True)
class Verdict:
    """Aggregated triage verdict for an IOC."""

    ioc: IOC
    score: int
    label: str
    confidence: str
    results: list[ProviderResult] = field(default_factory=list)
    mitre_techniques: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "ioc": self.ioc.to_dict(),
            "score": self.score,
            "label": self.label,
            "confidence": self.confidence,
            "mitre_techniques": self.mitre_techniques,
            "results": [r.to_dict() for r in self.results],
        }
