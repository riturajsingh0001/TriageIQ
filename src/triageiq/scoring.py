"""Weighted risk scoring engine for TriageIQ."""

from dataclasses import dataclass, field
from pathlib import Path

import yaml

from triageiq.mitre import map_mitre_techniques
from triageiq.models import IOC, IOCType, ProviderResult, Verdict

DEFAULT_WEIGHTS: dict[str, float] = {
    "virustotal": 0.40,
    "abuseipdb": 0.30,
    "otx": 0.20,
    "shodan": 0.10,
}

DEFAULT_THRESHOLDS: dict[str, int] = {
    "malicious": 70,
    "suspicious": 30,
}


@dataclass(slots=True)
class ScoringConfig:
    """Configuration for weighted scoring, verdict thresholds, allowlists, and cache."""

    weights: dict[str, float] = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    thresholds: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_THRESHOLDS))
    allowlist_ips: set[str] = field(default_factory=set)
    allowlist_domains: set[str] = field(default_factory=set)
    cache_enabled: bool = True
    cache_ttl_hours: float = 24.0
    cache_db_path: str = ".triageiq_cache.db"


def load_config(config_path: Path | None = None) -> ScoringConfig:
    """Load scoring configuration from config.yaml, falling back to defaults."""
    path = config_path or Path("config.yaml")
    if not path.exists():
        return ScoringConfig()

    with path.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    weights = {str(k): float(v) for k, v in (raw.get("weights") or DEFAULT_WEIGHTS).items()}
    thresholds = {str(k): int(v) for k, v in (raw.get("thresholds") or DEFAULT_THRESHOLDS).items()}
    allowlist = raw.get("allowlist") or {}
    allowlist_ips = {str(ip).strip() for ip in allowlist.get("ips", [])}
    allowlist_domains = {str(d).strip().lower() for d in allowlist.get("domains", [])}
    cache_cfg = raw.get("cache") or {}

    return ScoringConfig(
        weights=weights,
        thresholds=thresholds,
        allowlist_ips=allowlist_ips,
        allowlist_domains=allowlist_domains,
        cache_enabled=bool(cache_cfg.get("enabled", True)),
        cache_ttl_hours=float(cache_cfg.get("ttl_hours", 24.0)),
        cache_db_path=str(cache_cfg.get("db_path", ".triageiq_cache.db")),
    )


def is_allowlisted(ioc: IOC, config: ScoringConfig) -> bool:
    """Return True if the IOC matches the configured IP or domain allowlist."""
    if ioc.ioc_type.is_ip:
        return ioc.value in config.allowlist_ips
    if ioc.ioc_type == IOCType.DOMAIN:
        return any(
            ioc.value == domain or ioc.value.endswith(f".{domain}")
            for domain in config.allowlist_domains
        )
    return False


def _confidence_level(ok_count: int, weight_sum: float) -> str:
    if ok_count == 0 or weight_sum <= 0:
        return "NONE"
    if ok_count >= 3 or weight_sum >= 0.70:
        return "HIGH"
    if ok_count == 2 or weight_sum >= 0.35:
        return "MEDIUM"
    return "LOW"


def score_results(
    ioc: IOC,
    results: list[ProviderResult],
    config: ScoringConfig | None = None,
) -> Verdict:
    """Aggregate normalized provider results into a weighted Verdict."""
    cfg = config or load_config()

    if ioc.is_private:
        return Verdict(
            ioc=ioc,
            score=0,
            label="INTERNAL",
            confidence="HIGH",
            results=results,
        )

    if is_allowlisted(ioc, cfg):
        return Verdict(
            ioc=ioc,
            score=0,
            label="BENIGN",
            confidence="HIGH",
            results=[
                ProviderResult(
                    provider="allowlist",
                    ok=True,
                    normalized_score=0,
                    summary="IOC matched local allowlist.",
                ),
                *results,
            ],
        )

    weighted_ok = [r for r in results if r.ok and cfg.weights.get(r.provider, 0.0) > 0]
    if not weighted_ok:
        return Verdict(
            ioc=ioc,
            score=0,
            label="UNAVAILABLE",
            confidence="NONE",
            results=results,
        )

    for res in weighted_ok:
        if not res.has_data and "excluded from score" not in res.summary:
            res.summary = (
                f"{res.summary} (excluded from score)"
                if res.summary
                else "no data (excluded from score)"
            )

    scoring_results = [r for r in weighted_ok if r.has_data]
    if not scoring_results:
        return Verdict(
            ioc=ioc,
            score=0,
            label="UNKNOWN",
            confidence="NONE",
            results=results,
        )

    weighted_sum = sum(r.normalized_score * cfg.weights[r.provider] for r in scoring_results)
    weight_sum = sum(cfg.weights[r.provider] for r in scoring_results)
    final_score = round(weighted_sum / weight_sum) if weight_sum > 0 else 0

    # Strong-signal override: high VirusTotal detection count or ratio guarantees MALICIOUS (>= 85).
    for res in scoring_results:
        if res.provider == "virustotal":
            vt_mal = int(res.details.get("malicious", 0))
            vt_total = int(res.details.get("total_engines", 0))
            vt_ratio = (vt_mal / vt_total) if vt_total > 0 else 0.0
            if vt_mal >= 15 or vt_ratio >= 0.40:
                final_score = max(final_score, 85)
            break

    confidence = _confidence_level(len(scoring_results), weight_sum)

    malicious_min = cfg.thresholds.get("malicious", 70)
    suspicious_min = cfg.thresholds.get("suspicious", 30)

    if final_score >= malicious_min:
        # Guard against a single low-weight signal (e.g. Shodan alone) marking an IOC MALICIOUS.
        if len(scoring_results) == 1 and weight_sum <= 0.15:
            label = "SUSPICIOUS"
        else:
            label = "MALICIOUS"
    elif final_score >= suspicious_min:
        label = "SUSPICIOUS"
    else:
        label = "BENIGN"

    verdict = Verdict(
        ioc=ioc,
        score=final_score,
        label=label,
        confidence=confidence,
        results=results,
    )
    verdict.mitre_techniques = map_mitre_techniques(verdict)
    return verdict
