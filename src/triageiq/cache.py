"""SQLite caching layer for per-provider IOC enrichment results."""

import json
import sqlite3
import time
from pathlib import Path

from triageiq.models import ProviderResult


class ProviderCache:
    """Persist successful ProviderResult records in SQLite with a configurable TTL."""

    def __init__(self, db_path: str | Path = ".triageiq_cache.db") -> None:
        self.db_path = Path(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS provider_cache (
                    ioc_value TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    fetched_at REAL NOT NULL,
                    PRIMARY KEY (ioc_value, provider)
                )
                """
            )

    def get(self, ioc_value: str, provider: str, ttl_seconds: float) -> ProviderResult | None:
        """Return a cached ProviderResult if present and within TTL, else None."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT result_json, fetched_at FROM provider_cache WHERE ioc_value = ? AND provider = ?",
                (ioc_value, provider),
            ).fetchone()

        if row is None:
            return None

        result_json, fetched_at = row
        if (time.time() - float(fetched_at)) > ttl_seconds:
            return None

        data = json.loads(result_json)
        return ProviderResult(
            provider=data["provider"],
            ok=data["ok"],
            normalized_score=data.get("normalized_score", 0),
            summary=data.get("summary", ""),
            details=data.get("details", {}),
            error=data.get("error"),
            cached=True,
            has_data=bool(data.get("has_data", True)),
        )

    def set(self, ioc_value: str, provider: str, result: ProviderResult) -> None:
        """Store a successful ProviderResult in the cache."""
        if not result.ok:
            return

        payload = json.dumps(result.to_dict())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO provider_cache (ioc_value, provider, result_json, fetched_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ioc_value, provider) DO UPDATE SET
                    result_json = excluded.result_json,
                    fetched_at = excluded.fetched_at
                """,
                (ioc_value, provider, payload, time.time()),
            )

    def clear(self) -> int:
        """Delete all cached entries and return the number of rows removed."""
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM provider_cache")
            return cursor.rowcount
