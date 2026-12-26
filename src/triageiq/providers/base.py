"""Abstract base class for threat intelligence providers."""

from abc import ABC, abstractmethod

import httpx

from triageiq.models import IOC, IOCType, ProviderResult


class BaseProvider(ABC):
    """Interface that all TriageIQ enrichment providers must implement."""

    name: str
    supported_types: set[IOCType]

    def supports(self, ioc: IOC) -> bool:
        """Return True if this provider can enrich the given IOC type."""
        return ioc.ioc_type in self.supported_types

    def is_configured(self) -> bool:
        """Return True if required credentials/config are present."""
        return True

    @abstractmethod
    async def lookup(self, ioc: IOC, client: httpx.AsyncClient) -> ProviderResult:
        """Query the provider for the given IOC and return a normalized result."""
        ...
