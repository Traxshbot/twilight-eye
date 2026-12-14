"""Reverse lookup of vulnerabilities fixed by a patch, release or advisory."""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any, Mapping

from twilight.core.config import Settings, get_settings
from twilight.core.risk import compute_tri, severity_for
from twilight.intel.cache import IntelCache
from twilight.intel.epss import EpssClient
from twilight.intel.ghsa import GhsaClient
from twilight.intel.kev import KevClient
from twilight.intel.nvd import NVDClient
from twilight.intel.osv import OsvClient

logger = logging.getLogger(__name__)

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
PRODUCT_VERSION_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._+-]*)\s+(?:v)?(?P<version>\d[\w.+-]*)\s*$"
)


def _merge_item(target: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    if not target:
        return dict(incoming)
    target["sources"] = sorted(
        set(target.get("sources") or []) | set(incoming.get("sources") or [])
    )
    target["aliases"] = sorted(
        set(target.get("aliases") or []) | set(incoming.get("aliases") or [])
    )
    for key in ("patched_versions", "fixed_versions"):
        target[key] = list(
            dict.fromkeys([*(target.get(key) or []), *(incoming.get(key) or [])])
        )
    for key in ("summary", "description"):
        if not target.get(key) and incoming.get(key):
            target[key] = incoming[key]
    for key in ("cvss_score", "epss", "tri"):
        if target.get(key) is None and incoming.get(key) is not None:
            target[key] = incoming[key]
    target["kev"] = bool(target.get("kev") or incoming.get("kev"))
    if target.get("severity") in {None, "", "none"}:
        target["severity"] = incoming.get("severity") or "none"
    for key in ("affected", "references", "cwe"):
        if not target.get(key) and incoming.get(key):
            target[key] = incoming[key]
    return target


class PatchLookupService:
    """Search local data plus live NVD/OSV/GHSA for a patch or release."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        repository: Any | None = None,
        cache: IntelCache | None = None,
        nvd: NVDClient | None = None,
        osv: OsvClient | None = None,
        ghsa: GhsaClient | None = None,
        kev: KevClient | None = None,
        epss: EpssClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.repository = repository
        self.nvd = nvd or NVDClient(self.settings, cache=cache)
        self.osv = osv or OsvClient(self.settings, cache=cache)
        self.ghsa = ghsa or GhsaClient(self.settings, cache=cache)
        self.kev = kev or KevClient(self.settings, cache=cache)
        self.epss = epss or EpssClient(
            self.settings,
            cache=cache,
            session_factory=cache.session_factory if cache is not None else None,
        )

    async def close(self) -> None:
        await self.nvd.close()
        await self.osv.close()
        await self.ghsa.close()
        await self.kev.close()
        await self.epss.close()

    async def _local(self, query: str) -> list[dict[str, Any]]:
        if self.repository is None:
            return []
        try:
            payload = await self.repository.search_cve_catalog(
                query=query, limit=500
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("local patch lookup failed: %s", exc)
            return []
        items = []
        for item in payload.get("items") or []:
            row = dict(item)
            row.setdefault("sources", ["LOCAL DB"])
            row.setdefault("source", "LOCAL DB")
            items.append(row)
        return items

    async def _live(self, query: str) -> tuple[list[dict[str, Any]], list[str]]:
        errors: list[str] = []
        value = query.strip()
        product = PRODUCT_VERSION_RE.match(value)
        tasks: list[Any] = []
        if CVE_RE.match(value):
            tasks = [
                self.nvd.fetch_cve(value),
                self.osv.get_vulnerability(value),
                self.ghsa.search_cve(value),
            ]
        elif product:
            name = product.group("name")
            version = product.group("version")
            tasks = [
                self.nvd.search_keyword(value, limit=50),
                self.osv.query_package(name, version),
                self.ghsa.search_affects(name),
            ]
        else:
            tasks = [
                self.nvd.search_keyword(value, limit=50),
                self.osv.query_package(value.split()[0] if value.split() else value),
                self.ghsa.search(value),
            ]
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
        records: list[dict[str, Any]] = []
        for outcome in outcomes:
            if isinstance(outcome, BaseException):
                errors.append(f"{type(outcome).__name__}: {outcome}")
                continue
            rows = outcome if isinstance(outcome, list) else [outcome] if outcome else []
            for row in rows:
                data = (
                    row.as_dict()
                    if hasattr(row, "as_dict")
                    else dict(row)
                    if isinstance(row, Mapping)
                    else None
                )
                if not data:
                    continue
                cve_id = str(
                    data.get("cve_id") or data.get("id") or data.get("ghsa_id") or ""
                ).upper()
                if not cve_id:
                    continue
                item = {
                    "cve_id": cve_id,
                    "id": data.get("id") or cve_id,
                    "summary": data.get("summary") or data.get("description") or "",
                    "description": data.get("description") or data.get("summary") or "",
                    "cvss_score": data.get("cvss_score"),
                    "severity": data.get("severity") or "none",
                    "cwe": data.get("cwe") or [],
                    "references": data.get("references") or [],
                    "patched_versions": data.get("patched_versions") or data.get("fixed_versions") or [],
                    "fixed_versions": data.get("fixed_versions") or [],
                    "aliases": data.get("aliases") or [],
                    "affected": data.get("affected") or [],
                    "sources": [data.get("source") or "NVD"],
                }
                records.append(item)
        return records, errors

    async def lookup(self, query: str, *, live: bool = True) -> dict[str, Any]:
        value = str(query or "").strip()
        local = await self._local(value)
        live_items: list[dict[str, Any]] = []
        errors: list[str] = []
        if live and value:
            live_items, errors = await self._live(value)
        merged: dict[str, dict[str, Any]] = {}
        for item in [*local, *live_items]:
            key = str(item.get("cve_id") or item.get("id") or "").upper()
            if key:
                merged[key] = _merge_item(merged.get(key, {}), item)
        cve_ids = sorted(merged)
        epss_scores = {}
        if cve_ids:
            try:
                await self.kev.sync()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"KEV: {type(exc).__name__}: {exc}")
            try:
                epss_scores = await self.epss.fetch_scores(cve_ids)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"EPSS: {type(exc).__name__}: {exc}")
        exposure = self.settings.exposure
        items = []
        for cve_id in cve_ids:
            item = merged[cve_id]
            epss = epss_scores.get(cve_id)
            kev_entry = self.kev.get_entry(cve_id)
            score = item.get("cvss_score")
            item["epss"] = epss.epss if epss else None
            item["epss_percentile"] = epss.percentile if epss else None
            item["epss_delta"] = epss.delta if epss else None
            item["epss_spike"] = bool(epss and epss.spike)
            item["kev"] = kev_entry is not None
            item["kev_due_date"] = kev_entry.due_date if kev_entry else None
            item["tri"] = compute_tri(
                score,
                item["epss"],
                item["kev"],
                exposure=exposure if exposure in {"external", "internal"} else "external",
                epss_spike=item["epss_spike"],
            )
            item["severity"] = severity_for(item["tri"]) if item["tri"] else item.get("severity") or "none"
            item["sources"] = sorted(set(item.get("sources") or []))
            item["aliases"] = sorted(set(item.get("aliases") or []) | {cve_id})
            items.append(item)
        items.sort(
            key=lambda item: (
                bool(item.get("kev")),
                float(item.get("tri") or 0),
                str(item.get("cve_id")),
            ),
            reverse=True,
        )
        return {
            "query": value,
            "items": items,
            "total": len(items),
            "stats": {
                "total": len(items),
                "kev": sum(1 for item in items if item.get("kev")),
                "critical": sum(1 for item in items if item.get("severity") == "critical"),
                "high": sum(1 for item in items if item.get("severity") == "high"),
                "max_tri": round(max((float(item.get("tri") or 0) for item in items), default=0.0), 2),
            },
            "errors": errors,
        }


async def lookup_patch(
    query: str,
    *,
    live: bool = True,
    settings: Settings | None = None,
    repository: Any | None = None,
    cache: IntelCache | None = None,
) -> dict[str, Any]:
    service = PatchLookupService(
        settings, repository=repository, cache=cache
    )
    try:
        return await service.lookup(query, live=live)
    finally:
        await service.close()


__all__ = ["PatchLookupService", "lookup_patch"]
