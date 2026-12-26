"""Batch alert file parsing, deduplication, and enrichment."""

import asyncio
import csv
import json
from pathlib import Path
from typing import Callable, Sequence

import httpx

from triageiq.cache import ProviderCache
from triageiq.detector import detect_ioc
from triageiq.models import IOCType, ProviderResult, Verdict
from triageiq.providers import (
    AbuseIPDBProvider,
    BaseProvider,
    GeoIPWhoisProvider,
    OTXProvider,
    ShodanProvider,
    VirusTotalProvider,
)
from triageiq.scoring import ScoringConfig, load_config, score_results
from triageiq.utils import AsyncRateLimiter, lookup_with_policy

_CANDIDATE_COLUMNS = (
    "ioc",
    "indicator",
    "ip",
    "src_ip",
    "dst_ip",
    "dest_ip",
    "domain",
    "url",
    "hash",
    "sha256",
    "md5",
    "value",
)


def _deduplicate_valid_iocs(raw_values: Sequence[str]) -> list[str]:
    """Deduplicate raw IOC strings by normalized value while preserving order."""
    seen: set[str] = set()
    unique: list[str] = []
    for raw in raw_values:
        candidate = str(raw).strip()
        if not candidate:
            continue
        parsed = detect_ioc(candidate)
        if parsed.ioc_type == IOCType.UNKNOWN:
            continue
        if parsed.value not in seen:
            seen.add(parsed.value)
            unique.append(parsed.value)
    return unique


def extract_iocs_from_csv(path: Path, column: str | None = None) -> list[str]:
    """Extract and deduplicate IOCs from a CSV alert export."""
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            return []

        target_col = column
        if target_col is None:
            lower_map = {name.lower(): name for name in reader.fieldnames}
            for candidate in _CANDIDATE_COLUMNS:
                if candidate in lower_map:
                    target_col = lower_map[candidate]
                    break
            if target_col is None:
                target_col = reader.fieldnames[0]
        elif target_col not in reader.fieldnames:
            raise ValueError(f"Column '{target_col}' not found in {path.name}")

        raw_values = [row.get(target_col, "") or "" for row in reader]
    return _deduplicate_valid_iocs(raw_values)


def extract_iocs_from_json(path: Path, key: str | None = None) -> list[str]:
    """Extract and deduplicate IOCs from a JSON list, object list, or {iocs: [...]} file."""
    data = json.loads(path.read_text(encoding="utf-8"))

    if isinstance(data, dict):
        if "iocs" in data and isinstance(data["iocs"], list):
            data = data["iocs"]
        else:
            raise ValueError("JSON object must contain an 'iocs' list.")

    if not isinstance(data, list):
        raise ValueError("JSON input must be a list of IOCs or alert objects.")

    raw_values: list[str] = []
    for item in data:
        if isinstance(item, str):
            raw_values.append(item)
        elif isinstance(item, dict):
            target_key = key
            if target_key is None:
                lower_map = {str(k).lower(): str(k) for k in item.keys()}
                for candidate in _CANDIDATE_COLUMNS:
                    if candidate in lower_map:
                        target_key = lower_map[candidate]
                        break
            if target_key and target_key in item:
                raw_values.append(str(item[target_key]))
    return _deduplicate_valid_iocs(raw_values)


def default_providers() -> list[BaseProvider]:
    """Instantiate all supported enrichment providers."""
    return [
        VirusTotalProvider(),
        AbuseIPDBProvider(),
        OTXProvider(),
        ShodanProvider(),
        GeoIPWhoisProvider(),
    ]


async def enrich_single(
    ioc_str: str,
    *,
    providers: Sequence[BaseProvider] | None = None,
    config: ScoringConfig | None = None,
    cache: ProviderCache | None = None,
    rate_limiter: AsyncRateLimiter | None = None,
    client: httpx.AsyncClient | None = None,
) -> Verdict:
    """Enrich a single IOC using cache, rate limiting, and weighted scoring."""
    cfg = config or load_config()
    ioc = detect_ioc(ioc_str)

    if ioc.is_private:
        return score_results(
            ioc,
            [
                ProviderResult(
                    provider="local",
                    ok=True,
                    normalized_score=0,
                    summary="Private or non-routable IP address; skipped external lookups.",
                )
            ],
            config=cfg,
        )

    active_providers = list(providers) if providers is not None else default_providers()
    supported = [p for p in active_providers if p.supports(ioc)]
    if not supported:
        return Verdict(
            ioc=ioc,
            score=0,
            label="UNAVAILABLE",
            confidence="NONE",
            results=[
                ProviderResult(
                    provider="triageiq",
                    ok=False,
                    error=f"No provider supports IOC type '{ioc.ioc_type.value}'.",
                )
            ],
        )

    ttl_seconds = cfg.cache_ttl_hours * 3600.0

    async def _run_with_client(http_client: httpx.AsyncClient) -> list[ProviderResult]:
        tasks = [
            lookup_with_policy(
                provider,
                ioc,
                http_client,
                cache=cache,
                cache_ttl_seconds=ttl_seconds,
                rate_limiter=rate_limiter,
            )
            for provider in supported
        ]
        raw_results = await asyncio.gather(*tasks, return_exceptions=True)
        parsed: list[ProviderResult] = []
        for provider, item in zip(supported, raw_results, strict=True):
            if isinstance(item, BaseException):
                parsed.append(
                    ProviderResult(
                        provider=provider.name,
                        ok=False,
                        error=f"Unexpected error: {item}",
                    )
                )
            else:
                parsed.append(item)
        return parsed

    if client is not None:
        results = await _run_with_client(client)
    else:
        async with httpx.AsyncClient() as owned_client:
            results = await _run_with_client(owned_client)

    return score_results(ioc, results, config=cfg)


async def enrich_batch(
    iocs: Sequence[str],
    *,
    providers: Sequence[BaseProvider] | None = None,
    config: ScoringConfig | None = None,
    cache: ProviderCache | None = None,
    rate_limiter: AsyncRateLimiter | None = None,
    concurrency: int = 5,
    on_progress: Callable[[int, int, str], None] | None = None,
) -> list[Verdict]:
    """Enrich a deduplicated sequence of IOCs with bounded concurrency."""
    cfg = config or load_config()
    limiter = rate_limiter or AsyncRateLimiter()
    semaphore = asyncio.Semaphore(max(1, concurrency))
    active_providers = list(providers) if providers is not None else default_providers()
    total = len(iocs)
    completed = 0

    async with httpx.AsyncClient() as client:
        async def _worker(ioc_val: str) -> Verdict:
            nonlocal completed
            async with semaphore:
                verdict = await enrich_single(
                    ioc_val,
                    providers=active_providers,
                    config=cfg,
                    cache=cache,
                    rate_limiter=limiter,
                    client=client,
                )
            completed += 1
            if on_progress is not None:
                on_progress(completed, total, ioc_val)
            return verdict

        return list(await asyncio.gather(*(_worker(val) for val in iocs)))
