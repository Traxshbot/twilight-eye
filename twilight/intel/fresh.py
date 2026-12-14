"""Fresh CVE feed aggregation and watchlist matching."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

import httpx

from twilight.core.config import Settings, get_settings
from twilight.core.risk import compute_tri, severity_for
from twilight.intel.cache import IntelCache
from twilight.intel.circl import CIRCLClient, CIRCLError
from twilight.intel.cve_v5 import CVEV5Client
from twilight.intel.epss import EpssClient
from twilight.intel.kev import KevClient
from twilight.intel.nvd import NVDClient

logger = logging.getLogger(__name__)


def watchlist_matches(item: Mapping[str, Any], watchlist: Mapping[str, Any]) -> bool:
    query_type = str(watchlist.get("query_type") or "keyword").lower()
    query = str(watchlist.get("query_value") or "").lower().strip()
    if not query:
        return False
    if query_type == "cwe":
        return any(query == str(value).lower() for value in item.get("cwe") or [])
    if query_type == "cpe":
        return any(
            query in str(affected.get("cpe") or "").lower()
            for affected in item.get("affected") or []
            if isinstance(affected, Mapping)
        )
    fields: list[str] = []
    if query_type in {"vendor", "product", "package", "keyword"}:
        fields.extend(
            str(affected.get(key) or "")
            for affected in item.get("affected") or []
            if isinstance(affected, Mapping)
            for key in ("vendor", "product", "technology", "package", "cpe")
        )
        fields.extend(
            str(item.get(key) or "")
            for key in ("vendor", "product", "package", "description", "summary")
        )
    else:
        fields.extend(
            str(item.get(key) or "")
            for key in ("cve_id", "description", "summary", "vendor", "product")
        )
        fields.extend(str(value) for value in item.get("aliases") or [])
    return query in " ".join(fields).lower()


class FreshFeedService:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        repository: Any | None = None,
        cache: IntelCache | None = None,
        client: httpx.AsyncClient | None = None,
        nvd: NVDClient | None = None,
        kev: KevClient | None = None,
        epss: EpssClient | None = None,
        circl: CIRCLClient | None = None,
        cve_v5: CVEV5Client | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.repository = repository
        self.cache = cache
        self._client = client
        self._owns_client = client is None
        self.nvd = nvd or NVDClient(self.settings, cache=cache)
        self.kev = kev or KevClient(self.settings, cache=cache)
        self.epss = epss or EpssClient(
            self.settings,
            cache=cache,
            session_factory=cache.session_factory if cache is not None else None,
        )
        self.circl = circl or (
            CIRCLClient(self.settings, cache=cache)
            if self.settings.circl_vulnerability_enabled
            else None
        )
        self.cve_v5 = cve_v5 or (
            CVEV5Client(self.settings, cache=cache)
            if self.settings.cve_services_enabled
            else None
        )

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.regional_timeout),
                headers={"User-Agent": self.settings.user_agent, "Accept": "application/json"},
                follow_redirects=True,
                trust_env=False,
            )
            self._owns_client = True
        return self._client

    async def close(self) -> None:
        await self.nvd.close()
        await self.kev.close()
        await self.epss.close()
        if self.circl is not None:
            await self.circl.close()
        if self.cve_v5 is not None:
            await self.cve_v5.close()
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None

    async def _circl_last(self) -> list[dict[str, Any]]:
        if self.circl is not None:
            try:
                records = await self.circl.last(50)
                if records:
                    return [record.as_dict() for record in records]
            except CIRCLError as exc:
                logger.debug("CIRCL Vulnerability-Lookup last failed: %s", exc)
        key = "fresh:circl:last"
        if self.cache is not None:
            cached = await self.cache.get_json(key)
            if isinstance(cached, list):
                return [item for item in cached if isinstance(item, Mapping)]
        client = await self._get_client()

        async def _request() -> httpx.Response:
            return await client.get(self.settings.circl_last_url)

        try:
            response = await asyncio.wait_for(
                _request(), timeout=self.settings.regional_timeout
            )
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, asyncio.TimeoutError, ValueError) as exc:
            logger.debug("CIRCL last feed failed: %s", exc)
            return []
        rows = payload if isinstance(payload, list) else payload.get("data") if isinstance(payload, Mapping) else []
        if not isinstance(rows, list):
            rows = []
        normalized = [item for item in rows if isinstance(item, Mapping)]
        if self.cache is not None:
            await self.cache.set_json(key, normalized, 900)
        return normalized

    async def fetch(
        self,
        period: str = "24h",
        *,
        watchlist_only: bool = False,
        limit: int = 100,
    ) -> dict[str, Any]:
        hours = 168 if str(period).lower() in {"7d", "7", "week", "168h"} else 24
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")
        local: list[dict[str, Any]] = []
        watchlists: list[dict[str, Any]] = []
        if self.repository is not None:
            local = await self.repository.fresh_vulnerabilities(since=since, limit=limit * 2)
            watchlists = await self.repository.list_watchlists()
        circl_items = await self._circl_last()
        nvd_items: list[dict[str, Any]] = []
        if not local or circl_items:
            try:
                rows = await self.nvd.recent(hours=hours, limit=min(limit, 50))
                nvd_items = [
                    {**row.as_dict(), "sources": ["NVD"], "source": "NVD"}
                    for row in rows
                ]
            except Exception as exc:  # noqa: BLE001
                logger.debug("NVD fresh feed failed: %s", exc)
        merged: dict[str, dict[str, Any]] = {}
        for item in local:
            cve = str(item.get("cve_id") or item.get("id") or "").upper()
            if cve:
                entry = merged.setdefault(cve, {})
                entry.update(dict(item))
                entry["sources"] = sorted(
                    set(entry.get("sources") or []) | {"LOCAL DB"}
                )
        for item in nvd_items:
            cve = str(item.get("cve_id") or item.get("id") or "").upper()
            if not cve:
                continue
            entry = merged.setdefault(cve, {"cve_id": cve, "id": cve})
            for key, value in dict(item).items():
                if entry.get(key) in (None, "", [], {}) or key == "sources":
                    entry[key] = value
            entry["sources"] = sorted(set(entry.get("sources") or []) | {"NVD"})
        for raw in circl_items:
            cve = str(raw.get("id") or raw.get("cve") or raw.get("cve_id") or "").upper()
            if not cve:
                continue
            entry = merged.setdefault(cve, {"cve_id": cve, "id": cve})
            for key in (
                "description",
                "title",
                "summary",
                "cvss_vector",
                "cvss_severity",
                "cwe",
                "references",
                "euvd_ids",
                "gcve_ids",
                "bulletins",
                "affected",
            ):
                value = raw.get(key)
                if value not in (None, "", [], {}) and entry.get(key) in (
                    None,
                    "",
                    [],
                    {},
                ):
                    entry[key] = value
            entry.setdefault("summary", raw.get("summary") or raw.get("description") or "")
            entry.setdefault(
                "cvss_score",
                raw.get("cvss") or raw.get("cvss_score") or raw.get("cvss3"),
            )
            entry.setdefault(
                "published",
                raw.get("Published") or raw.get("published") or raw.get("date"),
            )
            entry["aliases"] = sorted(
                set(entry.get("aliases") or [])
                | set(raw.get("aliases") or [])
                | {cve}
            )
            entry["sources"] = sorted(
                set(entry.get("sources") or [])
                | set(raw.get("sources") or [])
                | {"CIRCL/EUVD"}
            )
        if self.cve_v5 is not None and merged:
            incomplete = [
                cve
                for cve, item in merged.items()
                if not item.get("description") or item.get("cvss_score") is None
            ][:20]
            if incomplete:
                try:
                    records = await self.cve_v5.fetch_many(incomplete)
                except Exception as exc:  # noqa: BLE001 - feed must degrade
                    logger.debug("CVE Services fresh enrichment failed: %s", exc)
                    records = {}
                for cve, record in records.items():
                    entry = merged.get(cve)
                    if entry is None:
                        continue
                    payload = record.as_dict()
                    for key in ("description", "title", "cvss_score", "cvss_vector", "cvss_severity", "published"):
                        if entry.get(key) in (None, "", [], {}) and payload.get(key) not in (
                            None,
                            "",
                            [],
                            {},
                        ):
                            entry[key] = payload[key]
                    for key in ("aliases", "cwe", "references"):
                        entry[key] = list(
                            dict.fromkeys(
                                [*(entry.get(key) or []), *(payload.get(key) or [])]
                            )
                        )
                    entry["cna_cvss"] = record.cvss_score
                    entry["affected"] = entry.get("affected") or payload.get("affected") or []
                    entry["sources"] = sorted(
                        set(entry.get("sources") or []) | set(record.sources)
                    )
        cve_ids = sorted(merged)
        epss_scores = {}
        if cve_ids:
            try:
                await self.kev.sync()
            except Exception as exc:  # noqa: BLE001 - feed must degrade
                logger.debug("fresh KEV sync failed: %s", exc)
            try:
                epss_scores = await self.epss.fetch_scores(cve_ids)
            except Exception as exc:  # noqa: BLE001
                logger.debug("fresh EPSS lookup failed: %s", exc)
        for cve, item in merged.items():
            epss = epss_scores.get(cve)
            kev_entry = self.kev.get_entry(cve)
            if epss is not None:
                item["epss"] = epss.epss
                item["epss_percentile"] = epss.percentile
                item["epss_delta"] = epss.delta
                item["epss_spike"] = bool(epss.spike)
            item["kev"] = bool(item.get("kev") or kev_entry is not None)
            if kev_entry is not None:
                item["kev_due_date"] = kev_entry.due_date
            try:
                score = float(item.get("cvss_score")) if item.get("cvss_score") is not None else None
            except (TypeError, ValueError):
                score = None
            if not item.get("tri"):
                item["tri"] = compute_tri(
                    score,
                    item.get("epss"),
                    item["kev"],
                    exposure=(
                        self.settings.exposure
                        if self.settings.exposure in {"external", "internal"}
                        else "external"
                    ),
                    epss_spike=bool(item.get("epss_spike")),
                )
            if not item.get("severity"):
                item["severity"] = severity_for(float(item.get("tri") or 0))
        items: list[dict[str, Any]] = []
        for item in merged.values():
            matches = [
                watchlist
                for watchlist in watchlists
                if watchlist_matches(item, watchlist)
                and float(item.get("tri") or item.get("cvss_score") or 0)
                >= float(watchlist.get("min_tri") or 0)
            ]
            if watchlist_only and not matches:
                continue
            item["matched_watchlists"] = [
                str(watchlist.get("name") or "") for watchlist in matches
            ]
            item.setdefault("sources", [])
            item["sources"] = sorted(set(item["sources"]))
            items.append(item)
        items.sort(
            key=lambda item: (
                float(item.get("tri") or item.get("cvss_score") or 0),
                str(item.get("cve_id") or ""),
            ),
            reverse=True,
        )
        return {
            "period": f"{hours}h",
            "watchlist_only": bool(watchlist_only),
            "items": items[:limit],
            "total": len(items[:limit]),
            "watchlists": watchlists,
            "errors": [],
        }


async def fetch_fresh(
    period: str = "24h",
    *,
    watchlist_only: bool = False,
    settings: Settings | None = None,
    repository: Any | None = None,
    cache: IntelCache | None = None,
) -> dict[str, Any]:
    service = FreshFeedService(
        settings, repository=repository, cache=cache
    )
    try:
        return await service.fetch(period, watchlist_only=watchlist_only)
    finally:
        await service.close()


__all__ = ["FreshFeedService", "fetch_fresh", "watchlist_matches"]
