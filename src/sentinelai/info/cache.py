"""Local JSON cache with TTL validation and graceful offline fallback."""

import json
import os
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinelai.info.parser import NewsItem

__all__ = [
    "CacheLoadResult",
    "NewsCache",
    "default_cache_path",
]

_CACHE_SCHEMA_VERSION = 1


def default_cache_path() -> Path:
    """Return the default Windows cache path `%LOCALAPPDATA%\\SentinelAI\\cache\\news_cache.json`."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data and local_app_data.strip():
        base = Path(local_app_data.strip())
    else:
        base = Path.home() / "AppData" / "Local"
    return base / "SentinelAI" / "cache" / "news_cache.json"


def _parse_iso_utc(raw: str) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    candidate = raw.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


@dataclass(frozen=True)
class CacheLoadResult:
    """Cached news items paired with age and TTL staleness metadata."""

    items: tuple[NewsItem, ...]
    cached_at_utc: str
    age_seconds: float
    stale: bool
    categories: tuple[str, ...] = ()


class NewsCache:
    """File-backed JSON cache for parsed, untrusted external news items."""

    def __init__(self, cache_path: Path | None = None) -> None:
        self._cache_path = (
            cache_path if cache_path is not None else default_cache_path()
        )

    @property
    def cache_path(self) -> Path:
        """Return the resolved path of the JSON cache file."""
        return self._cache_path

    def save(
        self,
        items: Sequence[NewsItem],
        *,
        cached_at: datetime | None = None,
        categories: Sequence[str] = (),
    ) -> str:
        """Persist `items` to the JSON cache atomically and return `cached_at_utc`."""
        ts = (cached_at if cached_at is not None else datetime.now(UTC)).astimezone(UTC)
        cached_at_utc = ts.strftime("%Y-%m-%dT%H:%M:%SZ")
        payload: dict[str, Any] = {
            "schema_version": _CACHE_SCHEMA_VERSION,
            "cached_at_utc": cached_at_utc,
            "categories": list(categories),
            "items": [item.to_dict() for item in items],
        }

        self._cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._cache_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp_path.replace(self._cache_path)
        return cached_at_utc

    def load(
        self,
        *,
        ttl_minutes: int = 30,
        now: datetime | None = None,
    ) -> CacheLoadResult | None:
        """Load cached items if present and valid; returns `None` when missing/corrupt."""
        if not self._cache_path.exists():
            return None

        try:
            raw_text = self._cache_path.read_text(encoding="utf-8")
            parsed = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None

        if not isinstance(parsed, dict):
            return None
        if parsed.get("schema_version") != _CACHE_SCHEMA_VERSION:
            return None

        cached_at_raw = parsed.get("cached_at_utc")
        cached_dt = (
            _parse_iso_utc(cached_at_raw) if isinstance(cached_at_raw, str) else None
        )
        if cached_dt is None:
            return None

        raw_items = parsed.get("items")
        if not isinstance(raw_items, list):
            return None

        items: list[NewsItem] = []
        for entry in raw_items:
            if not isinstance(entry, dict):
                continue
            try:
                items.append(NewsItem.from_dict(entry))
            except (KeyError, TypeError, ValueError):
                continue

        raw_cats = parsed.get("categories", [])
        categories = (
            tuple(str(c) for c in raw_cats if isinstance(c, str))
            if isinstance(raw_cats, list)
            else ()
        )

        ref_now = (now if now is not None else datetime.now(UTC)).astimezone(UTC)
        age_seconds = max(0.0, (ref_now - cached_dt).total_seconds())
        stale = age_seconds > (ttl_minutes * 60)

        return CacheLoadResult(
            items=tuple(items),
            cached_at_utc=cached_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            age_seconds=age_seconds,
            stale=stale,
            categories=categories,
        )

    def clear(self) -> None:
        """Remove the cache file if it exists."""
        if self._cache_path.exists():
            self._cache_path.unlink()
