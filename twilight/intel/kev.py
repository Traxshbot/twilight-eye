"""CISA Known Exploited Vulnerabilities (KEV) catalogue.

The full public JSON feed is cached in SQLite.  A stale cache is used as a
fallback when CISA is unreachable, keeping risk scoring available during
outages; KEV membership is always treated as confirmed only from the feed.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Mapping

import httpx

from twilight.core.config import Settings, get_settings
from twilight.intel.cache import IntelCache

logger = logging.getLogger(__name__)

KEV_CACHE_KEY = "kev:catalog"


@dataclass(slots=True)
class KevEntry:
    cve_id: str
    vendor_project: str = ""
    product: str = ""
    vulnerability_name: str = ""
    date_added: str = ""
    short_description: str = ""
    required_action: str = ""
    due_date: str = ""
    known_ransomware: str = "Unknown"
    notes: str = ""
    cwes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "vendor_project": self.vendor_project,
            "product": self.product,
            "vulnerability_name": self.vulnerability_name,
            "date_added": self.date_added,
            "short_description": self.short_description,
            "required_action": self.required_action,
            "due_date": self.due_date,
            "known_ransomware": self.known_ransomware,
            "notes": self.notes,
            "cwes": self.cwes,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> KevEntry:
        return cls(
            cve_id=str(data.get("cve_id") or data.get("cveID") or "").upper(),
            vendor_project=str(data.get("vendor_project") or data.get("vendorProject") or ""),
            product=str(data.get("product") or ""),
            vulnerability_name=str(
                data.get("vulnerability_name") or data.get("vulnerabilityName") or ""
            ),
            date_added=str(data.get("date_added") or data.get("dateAdded") or ""),
            short_description=str(
                data.get("short_description") or data.get("shortDescription") or ""
            ),
            required_action=str(data.get("required_action") or data.get("requiredAction") or ""),
            due_date=str(data.get("due_date") or data.get("dueDate") or ""),
            known_ransomware=str(
                data.get("known_ransomware") or data.get("knownRansomwareCampaignUse") or "Unknown"
            ),
            notes=str(data.get("notes") or ""),
            cwes=[str(item) for item in data.get("cwes") or []],
        )


class KevClient:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        cache: IntelCache | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.cache = cache
        self._client = client
        self._owns_client = client is None
        self._entries: dict[str, KevEntry] | None = None
        self._lock = asyncio.Lock()
        self.available = False
        self.error: str | None = None
        self.catalog_version: str | None = None
        self.released: str | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(60.0, connect=15.0),
                headers={"User-Agent": self.settings.user_agent},
                follow_redirects=True,
                trust_env=False,
            )
            self._owns_client = True
        return self._client

    async def close(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None

    async def _load_cached(self, *, allow_expired: bool = False) -> list[KevEntry] | None:
        if self.cache is None:
            return None
        payload = await self.cache.get_json(KEV_CACHE_KEY, allow_expired=allow_expired)
        if not isinstance(payload, dict):
            return None
        self.catalog_version = str(payload.get("catalog_version") or "") or None
        self.released = str(payload.get("released") or "") or None
        entries = payload.get("entries")
        if not isinstance(entries, list):
            return None
        return [KevEntry.from_dict(item) for item in entries if isinstance(item, Mapping)]

    async def _download(self) -> tuple[list[KevEntry], str | None, str | None]:
        client = await self._get_client()
        response = await client.get(self.settings.kev_url, headers={"Accept": "application/json"})
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, Mapping):
            raise ValueError("unexpected KEV payload")
        entries: list[KevEntry] = []
        seen: set[str] = set()
        for item in payload.get("vulnerabilities") or []:
            if not isinstance(item, Mapping):
                continue
            entry = KevEntry.from_dict(item)
            if entry.cve_id and entry.cve_id not in seen:
                seen.add(entry.cve_id)
                entries.append(entry)
        return (
            entries,
            str(payload.get("catalogVersion") or "") or None,
            str(payload.get("dateReleased") or "") or None,
        )

    async def sync(self, *, force: bool = False) -> list[KevEntry]:
        async with self._lock:
            if self._entries is not None and not force:
                return list(self._entries.values())
            if not force:
                cached = await self._load_cached()
                if cached is not None:
                    self._entries = {entry.cve_id: entry for entry in cached}
                    self.available = True
                    self.error = None
                    return list(self._entries.values())
            try:
                entries, catalog_version, released = await self._download()
                self._entries = {entry.cve_id: entry for entry in entries}
                self.catalog_version = catalog_version
                self.released = released
                self.available = True
                self.error = None
                if self.cache is not None:
                    await self.cache.set_json(
                        KEV_CACHE_KEY,
                        {
                            "catalog_version": catalog_version,
                            "released": released,
                            "entries": [entry.as_dict() for entry in entries],
                        },
                        self.settings.kev_cache_ttl,
                    )
                return list(self._entries.values())
            except (httpx.HTTPError, ValueError, KeyError) as exc:
                self.error = f"{type(exc).__name__}: {exc}"[:512]
                logger.warning("CISA KEV download failed: %s", self.error)
                stale = await self._load_cached(allow_expired=True)
                if stale:
                    self._entries = {entry.cve_id: entry for entry in stale}
                    self.available = True
                    logger.info("using stale CISA KEV cache with %d entries", len(stale))
                    return list(self._entries.values())
                self.available = False
                self._entries = {}
                return []

    async def load(self) -> dict[str, KevEntry]:
        entries = await self.sync()
        return {entry.cve_id: entry for entry in entries}

    @property
    def entries(self) -> dict[str, KevEntry]:
        return dict(self._entries or {})

    def is_known(self, cve_id: str) -> bool:
        return (cve_id or "").strip().upper() in (self._entries or {})

    def get_entry(self, cve_id: str) -> KevEntry | None:
        return (self._entries or {}).get((cve_id or "").strip().upper())

    def get(self, cve_id: str) -> KevEntry | None:
        return self.get_entry(cve_id)

    def lookup(self, cve_id: str) -> KevEntry | None:
        return self.get_entry(cve_id)

    def __contains__(self, cve_id: object) -> bool:
        return isinstance(cve_id, str) and self.is_known(cve_id)


KevService = KevClient


async def load_kev(
    settings: Settings | None = None,
    cache: IntelCache | None = None,
    *,
    force: bool = False,
) -> KevClient:
    client = KevClient(settings, cache=cache)
    try:
        await client.sync(force=force)
        return client
    finally:
        await client.close()


__all__ = ["KEV_CACHE_KEY", "KevClient", "KevEntry", "KevService", "load_kev"]
