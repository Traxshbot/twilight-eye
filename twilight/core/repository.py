"""Persistence façade for Twilight Eye.

The repository is the only component that knows how to assemble ORM objects
into API/report-ready dictionaries.  Every method opens a short-lived async
session, commits atomically and returns plain Python values so callers never
hold a database session while performing network I/O.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from twilight.core.diff import ScanSnapshot
from twilight.core.models import (
    IP,
    AIReport,
    ChatMessage,
    CveTriage,
    DnsRecord,
    RiskForecast,
    Scan,
    Service,
    Subdomain,
    Technology,
    VexRule,
    Vulnerability,
    Watchlist,
    utcnow,
)
from twilight.core.risk import severity_for, severity_rank
from twilight.intel.vex import vex_status_for

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}
TRIAGE_STATUSES = ("open", "confirmed", "false_positive", "accepted_risk", "patched")
SUPPRESSED_TRIAGE_STATUSES = frozenset({"false_positive", "patched"})


def _scan_key(scan_id: Any) -> str | None:
    value = str(scan_id or "").strip()
    if not value or value.lower() in {"0", "global", "all", "none"}:
        return None
    return value


def _triage_key(value: Any) -> str:
    return str(value or "").strip().lower()


def _triage_lookup(rows: Iterable[CveTriage]) -> dict[tuple[str, str, str], CveTriage]:
    return {
        (
            _triage_key(row.target),
            str(row.cve_id).upper(),
            _triage_key(row.cpe_or_product),
        ): row
        for row in rows
    }


def _effective_triage(
    target: str,
    cve_id: str,
    cpe_or_product: str,
    lookup: Mapping[tuple[str, str, str], CveTriage] | None,
) -> CveTriage | None:
    if not lookup:
        return None
    target_key = _triage_key(target)
    cve = str(cve_id or "").upper()
    scope = str(cpe_or_product or "").strip()
    candidates = [scope]
    if scope.startswith("cpe:2.3:"):
        parts = scope.split(":")
        if len(parts) > 4:
            candidates.append(":".join(parts[3:5]))
            candidates.append(parts[4])
    candidates.append("")
    for candidate in candidates:
        row = lookup.get((target_key, cve, _triage_key(candidate)))
        if row is not None:
            return row
    return None


def _triage_payload(row: CveTriage | None) -> dict[str, Any]:
    if row is None:
        return {
            "triage_status": "open",
            "triage_note": "",
            "triage_updated_at": None,
            "triage_scope": "",
        }
    return {
        "triage_status": str(row.status or "open"),
        "triage_note": str(row.note or ""),
        "triage_updated_at": iso(row.updated_at),
        "triage_scope": str(row.cpe_or_product or ""),
    }


def _merge_osint(current: Any, patch: Any) -> Any:
    """Merge OSINT documents without discarding independently collected facts."""

    if isinstance(patch, dict):
        result = dict(current) if isinstance(current, dict) else {}
        for key, value in patch.items():
            result[key] = _merge_osint(result.get(key), value)
        return result
    if isinstance(patch, list):
        result = list(current) if isinstance(current, list) else []
        for item in patch:
            if item not in result:
                result.append(item)
        return result
    return patch


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.replace(tzinfo=None).isoformat(timespec="seconds") + "Z"


def scan_brief(scan: Scan) -> dict[str, Any]:
    stats = dict(scan.stats or {})
    return {
        "id": scan.id,
        "target": scan.target,
        "status": scan.status,
        "use_ai": scan.use_ai,
        "deep": scan.deep,
        "brute": scan.brute,
        "exposure": scan.exposure,
        "max_subdomains": int(scan.max_subdomains or 0),
        "created_at": iso(scan.created_at),
        "started_at": iso(scan.started_at),
        "finished_at": iso(scan.finished_at),
        "error": scan.error,
        "stats": stats,
    }


def _unique_cve_stats(rows: Iterable[Vulnerability]) -> dict[str, Any]:
    rows = list(rows)
    by_cve: dict[str, Vulnerability] = {}
    for row in rows:
        existing = by_cve.get(row.cve_id)
        if existing is None or (row.tri or 0) > (existing.tri or 0):
            by_cve[row.cve_id] = row
    severities = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0}
    for row in by_cve.values():
        severities[row.tri_severity or "none"] = severities.get(row.tri_severity or "none", 0) + 1
    tri_values = [float(row.tri or 0) for row in by_cve.values()]
    return {
        "vulnerabilities": len(by_cve),
        "cve_records": len(rows),
        "kev": sum(1 for row in by_cve.values() if row.kev),
        "critical": severities["critical"],
        "high": severities["high"],
        "medium": severities["medium"],
        "low": severities["low"],
        "public_poc": sum(1 for row in by_cve.values() if row.has_public_poc_ref),
        "max_tri": round(max(tri_values), 2) if tri_values else 0.0,
        "avg_tri": round(sum(tri_values) / len(tri_values), 2) if tri_values else 0.0,
    }


def compute_vulnerability_stats(items: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    severities = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0}
    active: list[Mapping[str, Any]] = []
    unversioned = 0
    suppressed = 0
    for item in items:
        triage_suppressed = (
            str(item.get("triage_status") or "open").lower()
            in SUPPRESSED_TRIAGE_STATUSES
        )
        vex_suppressed = str(item.get("vex_status") or "").lower() == "not_affected"
        is_unversioned = str(item.get("match_confidence") or "confirmed").lower() == "unversioned"
        if is_unversioned:
            unversioned += 1
        if triage_suppressed or vex_suppressed or is_unversioned:
            suppressed += 1
            continue
        active.append(item)
    for item in active:
        severity = str(item.get("severity") or "none")
        severities[severity] = severities.get(severity, 0) + 1
    tri_values = [float(item.get("tri") or 0) for item in active]
    return {
        "total": len(items),
        "active_total": len(active),
        "suppressed": suppressed,
        "unversioned": unversioned,
        "critical": severities["critical"],
        "high": severities["high"],
        "medium": severities["medium"],
        "low": severities["low"],
        "none": severities["none"],
        "kev": sum(1 for item in active if item.get("kev")),
        "public_poc": sum(1 for item in active if item.get("has_public_poc_ref")),
        "max_tri": round(max(tri_values), 2) if tri_values else 0.0,
        "avg_tri": round(sum(tri_values) / len(tri_values), 2) if tri_values else 0.0,
        "epss_spikes": sum(1 for item in active if item.get("epss_spike")),
        "score_conflicts": sum(
            1 for item in active if (item.get("score_conflict") or {}).get("has_conflict")
        ),
    }


def filter_vulnerabilities(
    items: Sequence[Mapping[str, Any]],
    *,
    query: str | None = None,
    severities: Sequence[str] | None = None,
    kev_only: bool = False,
    min_tri: float | None = None,
    min_epss: float | None = None,
    only_applicable: bool = False,
    ai_confirmed: bool = False,
    include_unversioned: bool = False,
    include_not_affected: bool = False,
) -> list[dict[str, Any]]:
    normalized_query = (query or "").strip().lower()
    severity_set = {item.lower() for item in (severities or []) if item}
    filtered: list[dict[str, Any]] = []
    for item in items:
        if (
            not include_unversioned
            and str(item.get("match_confidence") or "confirmed").lower()
            == "unversioned"
        ):
            continue
        if (
            not include_not_affected
            and str(item.get("vex_status") or "").lower() == "not_affected"
        ):
            continue
        if normalized_query:
            haystack = " ".join(
                [
                    str(item.get("cve_id", "")),
                    str(item.get("description", "")),
                    " ".join(str(value) for value in item.get("cwe") or []),
                    " ".join(str(value) for value in item.get("aliases") or []),
                    " ".join(str(value) for value in item.get("references") or []),
                    " ".join(
                        " ".join(
                            str(affected.get(field, ""))
                            for field in (
                                "technology",
                                "vendor",
                                "product",
                                "version",
                                "cpe",
                                "subdomain",
                                "url",
                            )
                        )
                        for affected in item.get("affected", [])
                    ),
                ]
            ).lower()
            if normalized_query not in haystack:
                continue
        if severity_set and str(item.get("severity", "")).lower() not in severity_set:
            continue
        if kev_only and not item.get("kev"):
            continue
        if min_tri is not None and float(item.get("tri") or 0) < min_tri:
            continue
        if min_epss is not None and float(item.get("epss") or 0) < min_epss:
            continue
        if only_applicable and item.get("ai_applicable") is False:
            continue
        if ai_confirmed and item.get("ai_applicable") is not True:
            continue
        filtered.append(dict(item))
    filtered.sort(
        key=lambda item: (
            bool(item.get("kev")),
            float(item.get("tri") or 0),
            float(item.get("epss") or 0),
            item.get("cve_id", ""),
        ),
        reverse=True,
    )
    return filtered


class Repository:
    """Async persistence API shared by the CLI, pipeline and FastAPI."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    @asynccontextmanager
    async def _session(self):  # type: ignore[no-untyped-def]
        async with self._session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    # ── Scans ────────────────────────────────────────────────────────────────
    async def create_scan(
        self,
        target: str,
        *,
        use_ai: bool = False,
        deep: bool = False,
        brute: bool = False,
        exposure: str = "external",
        max_subdomains: int = 0,
        status: str = "pending",
    ) -> dict[str, Any]:
        async with self._session() as session:
            scan = Scan(
                target=target,
                use_ai=use_ai,
                deep=deep,
                brute=brute,
                exposure=exposure,
                max_subdomains=max(0, int(max_subdomains or 0)),
                status=status,
                stats={},
            )
            session.add(scan)
            await session.flush()
            return scan_brief(scan)

    async def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        async with self._session() as session:
            scan = await session.get(Scan, scan_id)
            return scan_brief(scan) if scan else None

    async def get_scan_model(self, scan_id: str) -> Scan | None:
        async with self._session() as session:
            return await session.get(Scan, scan_id)

    async def list_scans(self, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        async with self._session() as session:
            rows = (
                await session.execute(
                    select(Scan).order_by(Scan.created_at.desc()).offset(offset).limit(limit)
                )
            ).scalars()
            return [scan_brief(scan) for scan in rows]

    async def set_scan_status(
        self,
        scan_id: str,
        status: str,
        *,
        error: str | None = None,
        started: bool = False,
        finished: bool = False,
        stats: dict[str, Any] | None = None,
    ) -> None:
        async with self._session() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                return
            scan.status = status
            if started and scan.started_at is None:
                scan.started_at = utcnow()
            if finished:
                scan.finished_at = utcnow()
            if error is not None:
                scan.error = error[:20_000]
            if stats is not None:
                scan.stats = dict(stats)
            await session.flush()

    async def update_scan_stats(self, scan_id: str, **counters: Any) -> dict[str, Any]:
        async with self._session() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                return {}
            stats = dict(scan.stats or {})
            stats.update(counters)
            scan.stats = stats
            await session.flush()
            return stats

    async def merge_scan_osint(self, scan_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        async with self._session() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                return {}
            scan.osint = _merge_osint(scan.osint or {}, patch)
            await session.flush()
            return dict(scan.osint)

    async def merge_subdomain_osint(
        self, subdomain_id: int, patch: dict[str, Any]
    ) -> dict[str, Any]:
        async with self._session() as session:
            subdomain = await session.get(Subdomain, subdomain_id)
            if subdomain is None:
                return {}
            subdomain.osint = _merge_osint(subdomain.osint or {}, patch)
            await session.flush()
            return dict(subdomain.osint)

    async def merge_ip_osint(self, ip_id: int, patch: dict[str, Any]) -> dict[str, Any]:
        async with self._session() as session:
            record = await session.get(IP, ip_id)
            if record is None:
                return {}
            record.osint = _merge_osint(record.osint or {}, patch)
            await session.flush()
            return dict(record.osint)

    async def get_scan_osint(self, scan_id: str) -> dict[str, Any] | None:
        async with self._session() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                return None
            subdomains = list(
                (
                    await session.execute(
                        select(Subdomain)
                        .where(Subdomain.scan_id == scan_id)
                        .order_by(Subdomain.name)
                    )
                ).scalars()
            )
            ips = list(
                (
                    await session.execute(
                        select(IP).where(IP.scan_id == scan_id).order_by(IP.address)
                    )
                ).scalars()
            )
            osint = dict(scan.osint or {})
            saas_by_key: dict[str, dict[str, Any]] = {}
            candidates = list(osint.get("saas") or [])
            for subdomain in subdomains:
                candidates.extend((subdomain.osint or {}).get("saas") or [])
            for provider in candidates:
                if not isinstance(provider, Mapping):
                    continue
                key = str(
                    provider.get("id") or provider.get("name") or ""
                ).strip().lower()
                if not key:
                    key = json.dumps(provider, sort_keys=True, default=str)
                existing = saas_by_key.get(key)
                if existing is None:
                    saas_by_key[key] = dict(provider)
                    continue
                for field in ("evidence", "domains", "hostnames"):
                    values = list(existing.get(field) or [])
                    for value in provider.get(field) or []:
                        if value not in values:
                            values.append(value)
                    if values:
                        existing[field] = values
            saas = list(saas_by_key.values())
            return {
                "scan_id": scan.id,
                "target": scan.target,
                "rdap": osint.get("rdap") or {},
                "saas": saas,
                "wayback_urls": osint.get("wayback_urls") or [],
                "passive_sources": osint.get("passive_sources") or {},
                "posture": osint.get("posture") or {},
                "enrichment": osint.get("enrichment") or {},
                "generated_at": osint.get("generated_at"),
                "subdomains": [
                    {
                        "id": subdomain.id,
                        "name": subdomain.name,
                        "sources": list(subdomain.sources or []),
                        "osint": dict(subdomain.osint or {}),
                    }
                    for subdomain in subdomains
                ],
                "ips": [
                    {
                        "id": record.id,
                        "address": record.address,
                        "version": record.version,
                        "osint": dict(record.osint or {}),
                    }
                    for record in ips
                ],
            }

    async def set_cve_triage(
        self,
        target: str,
        cve_id: str,
        status: str,
        *,
        note: str = "",
        cpe_or_product: str = "",
    ) -> dict[str, Any]:
        normalized_status = str(status or "").strip().lower()
        if normalized_status not in TRIAGE_STATUSES:
            raise ValueError(f"unsupported triage status: {status}")
        cve = str(cve_id or "").strip().upper()
        if not cve:
            raise ValueError("cve_id is required")
        scope = str(cpe_or_product or "").strip()
        async with self._session() as session:
            row = await session.scalar(
                select(CveTriage).where(
                    CveTriage.target == target,
                    CveTriage.cpe_or_product == scope,
                    CveTriage.cve_id == cve,
                )
            )
            if row is None:
                row = CveTriage(
                    target=target,
                    cpe_or_product=scope,
                    cve_id=cve,
                    status=normalized_status,
                    note=str(note or "")[:20_000],
                )
                session.add(row)
            else:
                row.status = normalized_status
                row.note = str(note or "")[:20_000]
                row.updated_at = utcnow()
            await session.flush()
            return {
                "target": row.target,
                "cve_id": row.cve_id,
                "cpe_or_product": row.cpe_or_product,
                "status": row.status,
                "note": row.note,
                "updated_at": iso(row.updated_at),
            }

    async def get_cve_triage(self, target: str) -> list[dict[str, Any]]:
        async with self._session() as session:
            rows = list(
                (
                    await session.execute(
                        select(CveTriage)
                        .where(CveTriage.target == target)
                        .order_by(CveTriage.updated_at.desc(), CveTriage.cve_id)
                    )
                ).scalars()
            )
            return [
                {
                    "target": row.target,
                    "cve_id": row.cve_id,
                    "cpe_or_product": row.cpe_or_product,
                    "status": row.status,
                    "note": row.note,
                    "updated_at": iso(row.updated_at),
                }
                for row in rows
            ]

    async def get_vex_rules(self) -> list[dict[str, Any]]:
        async with self._session() as session:
            rows = list(
                (
                    await session.execute(
                        select(VexRule).order_by(VexRule.imported_at.desc(), VexRule.id)
                    )
                ).scalars()
            )
            return [
                {
                    "id": row.id,
                    "document_id": row.document_id,
                    "document_name": row.document_name,
                    "format": row.format,
                    "source": row.source,
                    "cve_id": row.cve_id,
                    "product_key": row.product_key,
                    "product_name": row.product_name,
                    "status": row.status,
                    "justification": row.justification,
                    "status_notes": row.status_notes,
                    "imported_at": iso(row.imported_at),
                }
                for row in rows
            ]

    async def replace_vex_document(
        self,
        document_id: str,
        document_name: str,
        format: str,
        statements: Sequence[Mapping[str, Any]],
        *,
        source: str = "upload",
    ) -> int:
        async with self._session() as session:
            await session.execute(
                delete(VexRule).where(VexRule.document_id == document_id)
            )
            count = 0
            for statement in statements:
                session.add(
                    VexRule(
                        document_id=document_id,
                        document_name=document_name,
                        format=format,
                        source=source,
                        cve_id=str(statement.get("cve_id") or "").upper(),
                        product_key=str(statement.get("product_key") or "")[:512],
                        product_name=str(statement.get("product_name") or "")[:512],
                        status=str(statement.get("status") or "under_investigation"),
                        justification=str(statement.get("justification") or "")[:512],
                        status_notes=str(statement.get("status_notes") or "")[:20_000],
                    )
                )
                count += 1
            await session.flush()
            return count

    async def list_watchlists(self) -> list[dict[str, Any]]:
        async with self._session() as session:
            rows = list(
                (
                    await session.execute(
                        select(Watchlist).order_by(Watchlist.created_at.desc(), Watchlist.id)
                    )
                ).scalars()
            )
            return [
                {
                    "id": row.id,
                    "name": row.name,
                    "query_type": row.query_type,
                    "query_value": row.query_value,
                    "min_tri": row.min_tri,
                    "created_at": iso(row.created_at),
                }
                for row in rows
            ]

    async def create_watchlist(
        self,
        name: str,
        query_type: str,
        query_value: str,
        *,
        min_tri: float = 0.0,
    ) -> dict[str, Any]:
        async with self._session() as session:
            existing = await session.scalar(
                select(Watchlist).where(Watchlist.name == name)
            )
            row = existing or Watchlist(name=name)
            row.query_type = query_type
            row.query_value = query_value
            row.min_tri = float(min_tri)
            if existing is None:
                session.add(row)
            await session.flush()
            return {
                "id": row.id,
                "name": row.name,
                "query_type": row.query_type,
                "query_value": row.query_value,
                "min_tri": row.min_tri,
                "created_at": iso(row.created_at),
            }

    async def delete_watchlist(self, watchlist_id: int) -> bool:
        async with self._session() as session:
            row = await session.get(Watchlist, watchlist_id)
            if row is None:
                return False
            await session.delete(row)
            return True

    async def list_cve_ids(self, *, limit: int = 20_000) -> list[str]:
        async with self._session() as session:
            rows = await session.execute(
                select(Vulnerability.cve_id)
                .where(Vulnerability.cve_id.like("CVE-%"))
                .distinct()
                .limit(limit)
            )
            return sorted({str(row[0]).upper() for row in rows if row[0]})

    async def finalize_scan(self, scan_id: str, status: str = "completed", error: str | None = None) -> dict[str, Any]:
        async with self._session() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                return {}
            counts = await self._stats_for_scan(session, scan_id)
            scan.status = status
            scan.finished_at = utcnow()
            scan.error = error[:20_000] if error else None
            merged = dict(scan.stats or {})
            merged.update(counts)
            scan.stats = merged
            await session.flush()
            return merged

    async def _stats_for_scan(self, session: AsyncSession, scan_id: str) -> dict[str, Any]:
        last_error: BaseException | None = None
        for _ in range(3):
            try:
                subdomains = await session.scalar(
                    select(func.count()).select_from(Subdomain).where(Subdomain.scan_id == scan_id)
                )
                resolved = await session.scalar(
                    select(func.count())
                    .select_from(Subdomain)
                    .where(Subdomain.scan_id == scan_id, Subdomain.resolved.is_(True))
                )
                ips = await session.scalar(
                    select(func.count()).select_from(IP).where(IP.scan_id == scan_id)
                )
                services = await session.scalar(
                    select(func.count()).select_from(Service).where(Service.scan_id == scan_id)
                )
                technologies = await session.scalar(
                    select(func.count())
                    .select_from(Technology)
                    .where(Technology.scan_id == scan_id)
                )
                vuln_rows = list(
                    (
                        await session.execute(
                            select(Vulnerability)
                            .where(Vulnerability.scan_id == scan_id)
                            .options(selectinload(Vulnerability.technology))
                        )
                    ).scalars()
                )
                scan = await session.get(Scan, scan_id)
                triage_rows = (
                    list(
                        (
                            await session.execute(
                                select(CveTriage).where(
                                    CveTriage.target == (scan.target if scan else "")
                                )
                            )
                        ).scalars()
                    )
                    if scan is not None
                    else []
                )
                triage_lookup = _triage_lookup(triage_rows)
                vex_rows = list(
                    (await session.execute(select(VexRule))).scalars()
                )
                vex_rules = [
                    {
                        "cve_id": row.cve_id,
                        "product_key": row.product_key,
                        "product_name": row.product_name,
                        "status": row.status,
                        "justification": row.justification,
                        "document_id": row.document_id,
                        "document_name": row.document_name,
                    }
                    for row in vex_rows
                ]
                active_rows: list[Vulnerability] = []
                suppressed_cves: set[str] = set()
                unversioned_cves: set[str] = set()
                for row in vuln_rows:
                    tech = row.technology
                    entry = _effective_triage(
                        scan.target if scan else "",
                        row.cve_id,
                        (tech.cpe if tech else "") or (tech.product if tech else ""),
                        triage_lookup,
                    )
                    vex = vex_status_for(
                        {
                            "cve_id": row.cve_id,
                            "affected": [
                                {
                                    "cpe": tech.cpe if tech else "",
                                    "product": tech.product if tech else "",
                                }
                            ],
                        },
                        vex_rules,
                    )
                    if row.match_confidence == "unversioned":
                        unversioned_cves.add(row.cve_id)
                    if (
                        entry is not None
                        and entry.status in SUPPRESSED_TRIAGE_STATUSES
                    ) or vex.get("vex_status") == "not_affected":
                        suppressed_cves.add(row.cve_id)
                    elif row.match_confidence != "unversioned":
                        active_rows.append(row)
                stats = _unique_cve_stats(active_rows)
                stats["suppressed"] = len(suppressed_cves)
                stats["unversioned"] = len(unversioned_cves)
                stats.update(
                    {
                        "subdomains": int(subdomains or 0),
                        "resolved_subdomains": int(resolved or 0),
                        "ips": int(ips or 0),
                        "services": int(services or 0),
                        "technologies": int(technologies or 0),
                    }
                )
                return stats
            except Exception as exc:  # pragma: no cover - SQLite busy retry
                last_error = exc
                await session.rollback()
        raise last_error or RuntimeError("unable to compute scan statistics")

    async def previous_completed_scan(self, target: str, before_scan_id: str) -> str | None:
        async with self._session() as session:
            current = await session.get(Scan, before_scan_id)
            if current is None:
                return None
            stmt = (
                select(Scan.id)
                .where(
                    Scan.target == target,
                    Scan.status == "completed",
                    Scan.id != before_scan_id,
                    Scan.created_at <= current.created_at,
                )
                .order_by(Scan.created_at.desc())
                .limit(1)
            )
            return await session.scalar(stmt)

    async def delete_scan(self, scan_id: str) -> bool:
        async with self._session() as session:
            await session.execute(
                delete(ChatMessage).where(ChatMessage.scan_id == scan_id)
            )
            result = await session.execute(delete(Scan).where(Scan.id == scan_id))
            return bool(result.rowcount)

    # ── Assets ───────────────────────────────────────────────────────────────
    async def add_subdomain(
        self,
        scan_id: str,
        name: str,
        source: str = "crt.sh",
        *,
        resolved: bool = False,
        wildcard: bool = False,
    ) -> int:
        async with self._session() as session:
            existing = await session.scalar(
                select(Subdomain).where(Subdomain.scan_id == scan_id, Subdomain.name == name)
            )
            if existing is not None:
                sources = list(existing.sources or [])
                if source not in sources:
                    sources.append(source)
                existing.sources = sources
                existing.resolved = existing.resolved or resolved
                existing.wildcard = existing.wildcard or wildcard
                return existing.id
            subdomain = Subdomain(
                scan_id=scan_id,
                name=name,
                sources=[source] if source else [],
                resolved=resolved,
                wildcard=wildcard,
            )
            session.add(subdomain)
            await session.flush()
            return subdomain.id

    async def mark_subdomain_resolved(self, subdomain_id: int, resolved: bool, wildcard: bool) -> None:
        async with self._session() as session:
            subdomain = await session.get(Subdomain, subdomain_id)
            if subdomain is None:
                return
            subdomain.resolved = resolved
            subdomain.wildcard = wildcard

    async def add_dns_record(
        self,
        scan_id: str,
        subdomain_id: int,
        record_type: str,
        value: str,
        *,
        priority: int | None = None,
        ttl: int | None = None,
    ) -> None:
        async with self._session() as session:
            existing = await session.scalar(
                select(DnsRecord).where(
                    DnsRecord.subdomain_id == subdomain_id,
                    DnsRecord.record_type == record_type,
                    DnsRecord.value == value,
                )
            )
            if existing is not None:
                return
            session.add(
                DnsRecord(
                    scan_id=scan_id,
                    subdomain_id=subdomain_id,
                    record_type=record_type,
                    value=value[:1024],
                    priority=priority,
                    ttl=ttl,
                )
            )

    async def add_ip(self, scan_id: str, address: str) -> int:
        import ipaddress

        async with self._session() as session:
            existing = await session.scalar(
                select(IP).where(IP.scan_id == scan_id, IP.address == address)
            )
            if existing is not None:
                return existing.id
            try:
                version = ipaddress.ip_address(address).version
            except ValueError:
                version = 6 if ":" in address else 4
            row = IP(scan_id=scan_id, address=address, version=version)
            session.add(row)
            await session.flush()
            return row.id

    async def add_service(
        self,
        scan_id: str,
        subdomain_id: int,
        *,
        port: int,
        scheme: str,
        url: str,
        open: bool = False,
        status_code: int | None = None,
        title: str | None = None,
        server: str | None = None,
        headers: Mapping[str, Any] | None = None,
        tls: Mapping[str, Any] | None = None,
        favicon_hash: int | None = None,
        error: str | None = None,
        ip_id: int | None = None,
    ) -> int:
        async with self._session() as session:
            existing = await session.scalar(
                select(Service).where(
                    Service.scan_id == scan_id,
                    Service.subdomain_id == subdomain_id,
                    Service.port == port,
                )
            )
            if existing is None:
                existing = Service(
                    scan_id=scan_id,
                    subdomain_id=subdomain_id,
                    port=port,
                    scheme=scheme,
                    url=url,
                )
                session.add(existing)
            existing.scheme = scheme
            existing.url = url[:1024]
            existing.open = open
            existing.status_code = status_code
            existing.title = (title or None) and title[:512]
            existing.server = (server or None) and server[:256]
            existing.headers = dict(headers or {})
            existing.tls = dict(tls or {})
            existing.favicon_hash = favicon_hash
            existing.error = (error or None) and error[:512]
            existing.ip_id = ip_id
            existing.probed_at = utcnow()
            await session.flush()
            return existing.id

    async def add_technology(
        self,
        scan_id: str,
        service_id: int,
        *,
        name: str,
        vendor: str,
        product: str,
        version: str | None,
        cpe: str,
        confidence: float,
        evidence: Sequence[str],
    ) -> int:
        async with self._session() as session:
            existing = await session.scalar(
                select(Technology).where(
                    Technology.service_id == service_id, Technology.cpe == cpe
                )
            )
            if existing is not None:
                merged = list(dict.fromkeys([*(existing.evidence or []), *evidence]))
                existing.evidence = merged
                existing.confidence = max(existing.confidence or 0, confidence)
                return existing.id
            row = Technology(
                scan_id=scan_id,
                service_id=service_id,
                name=name,
                vendor=vendor,
                product=product,
                version=version,
                cpe=cpe,
                confidence=confidence,
                evidence=list(evidence),
            )
            session.add(row)
            await session.flush()
            return row.id

    async def add_vulnerabilities(
        self,
        scan_id: str,
        items: Sequence[Mapping[str, Any]],
        *,
        exposure: str = "external",
    ) -> int:
        if not items:
            return 0
        async with self._session() as session:
            created = 0
            for item in items:
                cve_id = str(item["cve_id"])
                technology_id = int(item["technology_id"])
                existing = await session.scalar(
                    select(Vulnerability).where(
                        Vulnerability.scan_id == scan_id,
                        Vulnerability.technology_id == technology_id,
                        Vulnerability.cve_id == cve_id,
                    )
                )
                row = existing or Vulnerability(
                    scan_id=scan_id, technology_id=technology_id, cve_id=cve_id
                )
                row.description = str(item.get("description") or "")
                row.cvss_score = item.get("cvss_score")
                row.cvss_vector = item.get("cvss_vector")
                row.cvss_severity = str(item.get("cvss_severity") or "none")
                row.cwe = list(item.get("cwe") or [])
                row.published = item.get("published")
                row.modified = item.get("modified")
                row.epss_score = item.get("epss")
                row.epss_percentile = item.get("epss_percentile")
                row.kev = bool(item.get("kev"))
                row.kev_due_date = item.get("kev_due_date")
                row.kev_required_action = item.get("kev_required_action")
                row.tri = float(item.get("tri") or 0.0)
                row.tri_severity = str(item.get("tri_severity") or "none")
                row.references = list(item.get("references") or [])
                row.reference_tags = list(item.get("reference_tags") or [])
                row.has_public_poc_ref = bool(item.get("has_public_poc_ref"))
                row.match_evidence = list(item.get("match_evidence") or [])
                row.match_confidence = str(item.get("match_confidence") or "confirmed")
                row.aliases = list(item.get("aliases") or [])
                row.sources = list(item.get("sources") or [])
                row.exploit_refs = list(item.get("exploit_refs") or [])
                row.regional_refs = list(item.get("regional_refs") or [])
                row.score_conflict = dict(item.get("score_conflict") or {})
                row.mitre_attack = list(item.get("mitre_attack") or [])
                row.capec = list(item.get("capec") or [])
                row.epss_delta = item.get("epss_delta")
                row.epss_spike = bool(item.get("epss_spike"))
                row.vex_status = str(item.get("vex_status") or "")
                row.vex_justification = str(item.get("vex_justification") or "")
                row.vex_document = str(item.get("vex_document") or "")
                if existing is None:
                    session.add(row)
                    created += 1
            await session.flush()
            return created

    # ── Read models ──────────────────────────────────────────────────────────
    async def get_scan_assets(self, scan_id: str) -> dict[str, Any] | None:
        async with self._session() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                return None
            subdomains = list(
                (
                    await session.execute(
                        select(Subdomain)
                        .where(Subdomain.scan_id == scan_id)
                        .options(
                            selectinload(Subdomain.dns_records),
                            selectinload(Subdomain.services).selectinload(Service.technologies),
                            selectinload(Subdomain.services).selectinload(Service.ip),
                        )
                        .order_by(Subdomain.name)
                    )
                ).scalars()
            )
            ips = list(
                (
                    await session.execute(
                        select(IP).where(IP.scan_id == scan_id).order_by(IP.address)
                    )
                ).scalars()
            )
            services_by_ip: dict[int, list[str]] = {}
            for subdomain in subdomains:
                for service in subdomain.services:
                    if service.ip_id:
                        services_by_ip.setdefault(service.ip_id, []).append(
                            f"{subdomain.name}:{service.port}"
                        )

            subdomain_payload: list[dict[str, Any]] = []
            for subdomain in subdomains:
                dns: dict[str, list[Any]] = {}
                for record in sorted(subdomain.dns_records, key=lambda r: (r.record_type, r.value)):
                    entry: Any = record.value
                    if record.record_type == "MX" and record.priority is not None:
                        entry = {"preference": record.priority, "exchange": record.value}
                    dns.setdefault(record.record_type, []).append(entry)
                services = [
                    {
                        "id": service.id,
                        "port": service.port,
                        "scheme": service.scheme,
                        "url": service.url,
                        "open": service.open,
                        "status_code": service.status_code,
                        "title": service.title,
                        "server": service.server,
                        "ip": service.ip.address if service.ip else None,
                        "favicon_hash": service.favicon_hash,
                        "tls": service.tls or {},
                        "headers": service.headers or {},
                        "error": service.error,
                        "technologies": [
                            {
                                "id": tech.id,
                                "name": tech.name,
                                "vendor": tech.vendor,
                                "product": tech.product,
                                "version": tech.version,
                                "cpe": tech.cpe,
                                "confidence": round(float(tech.confidence or 0), 2),
                                "evidence": tech.evidence or [],
                            }
                            for tech in sorted(service.technologies, key=lambda t: t.name.lower())
                        ],
                    }
                    for service in sorted(subdomain.services, key=lambda s: s.port)
                ]
                subdomain_payload.append(
                    {
                        "id": subdomain.id,
                        "name": subdomain.name,
                        "sources": subdomain.sources or [],
                        "resolved": subdomain.resolved,
                        "wildcard": subdomain.wildcard,
                        "osint": dict(subdomain.osint or {}),
                        "dns": dns,
                        "services": services,
                    }
                )
            ip_payload = [
                {
                    "id": ip.id,
                    "address": ip.address,
                    "version": ip.version,
                    "osint": dict(ip.osint or {}),
                    "services": services_by_ip.get(ip.id, []),
                }
                for ip in ips
            ]
            return {
                "scan": scan_brief(scan),
                "subdomains": subdomain_payload,
                "ips": ip_payload,
                "counts": dict(scan.stats or {}),
                "osint": dict(scan.osint or {}),
            }

    async def get_compact_scan_summary(self, scan_id: str | None = None) -> dict[str, Any] | None:
        key = _scan_key(scan_id)
        async with self._session() as session:
            scan = await session.get(Scan, key) if key else None
            if key and scan is None:
                return None
            target = scan.target if scan else None
            scan_filter = (Subdomain.scan_id == key) if key else None
            service_filter = (Service.scan_id == key) if key else None
            tech_filter = (Technology.scan_id == key) if key else None
            vuln_filter = (Vulnerability.scan_id == key) if key else None

            async def count(column: Any, *filters: Any) -> int:
                stmt = select(func.count(column))
                if filters:
                    stmt = stmt.where(*[item for item in filters if item is not None])
                return int(await session.scalar(stmt) or 0)

            subdomains = await count(Subdomain.id, scan_filter)
            ips = await count(IP.id, (IP.scan_id == key) if key else None)
            services = await count(Service.id, service_filter)
            technologies = await count(Technology.id, tech_filter)
            scans_total = 1 if key else await count(Scan.id)
            cve_count = await count(func.distinct(Vulnerability.cve_id), vuln_filter)
            kev_count = await count(
                func.distinct(Vulnerability.cve_id),
                vuln_filter,
                Vulnerability.kev.is_(True),
            )

            port_stmt = select(Service.port).distinct().order_by(Service.port)
            if service_filter is not None:
                port_stmt = port_stmt.where(service_filter)
            ports = [int(value) for value in (await session.execute(port_stmt)).scalars()]

            tech_stmt = (
                select(Technology.name, Technology.vendor, Technology.product)
                .distinct()
                .order_by(Technology.vendor, Technology.product, Technology.name)
                .limit(80)
            )
            if tech_filter is not None:
                tech_stmt = tech_stmt.where(tech_filter)
            technology_rows = [
                {"name": name, "vendor": vendor, "product": product}
                for name, vendor, product in (await session.execute(tech_stmt)).all()
            ]

            cve_stmt = select(
                Vulnerability.cve_id,
                func.max(Vulnerability.tri).label("tri"),
                func.max(Vulnerability.kev).label("kev"),
                func.max(Vulnerability.epss_score).label("epss"),
                func.max(Vulnerability.cvss_score).label("cvss"),
            ).group_by(Vulnerability.cve_id)
            if vuln_filter is not None:
                cve_stmt = cve_stmt.where(vuln_filter)
            cve_rows = (await session.execute(cve_stmt)).all()
            severities = {name: 0 for name in ("critical", "high", "medium", "low", "none")}
            for _cve, tri, _kev, _epss, _cvss in cve_rows:
                severities[severity_for(float(tri or 0))] = (
                    severities.get(severity_for(float(tri or 0)), 0) + 1
                )
            top_cves = [
                {
                    "cve_id": cve_id,
                    "tri": round(float(tri or 0), 2),
                    "severity": severity_for(float(tri or 0)),
                    "kev": bool(kev),
                    "epss": epss,
                    "cvss": cvss,
                }
                for cve_id, tri, kev, epss, cvss in sorted(
                    cve_rows,
                    key=lambda row: (float(row[1] or 0), bool(row[2])),
                    reverse=True,
                )[:10]
            ]

            ip_stmt = select(IP.address, IP.osint)
            if key:
                ip_stmt = ip_stmt.where(IP.scan_id == key)
            asn_map: dict[str, dict[str, Any]] = {}
            for _address, osint in (await session.execute(ip_stmt)).all():
                osint = osint if isinstance(osint, dict) else {}
                asn = str(osint.get("asn") or "").strip()
                if not asn:
                    continue
                asn_map[asn] = {
                    "asn": asn,
                    "provider": str(
                        osint.get("asn_name") or osint.get("org") or f"AS{asn}"
                    ),
                    "prefix": str(osint.get("prefix") or ""),
                }

            saas_map: dict[str, dict[str, Any]] = {}
            scan_osint = dict(scan.osint or {}) if scan else {}
            for provider in scan_osint.get("saas") or []:
                if isinstance(provider, dict) and provider.get("id"):
                    saas_map[str(provider["id"])] = {
                        "id": str(provider["id"]),
                        "name": str(provider.get("name") or provider["id"]),
                        "category": str(provider.get("category") or "SaaS"),
                    }
            sub_osint_stmt = select(Subdomain.osint)
            if scan_filter is not None:
                sub_osint_stmt = sub_osint_stmt.where(scan_filter)
            for (osint,) in (await session.execute(sub_osint_stmt.limit(500))).all():
                if not isinstance(osint, dict):
                    continue
                for provider in osint.get("saas") or []:
                    if isinstance(provider, dict) and provider.get("id"):
                        saas_map[str(provider["id"])] = {
                            "id": str(provider["id"]),
                            "name": str(provider.get("name") or provider["id"]),
                            "category": str(provider.get("category") or "SaaS"),
                        }

            posture = scan_osint.get("posture") if isinstance(scan_osint.get("posture"), dict) else {}
            return {
                "scan_id": key or "0",
                "target": target,
                "global": key is None,
                "counts": {
                    "scans": scans_total,
                    "subdomains": subdomains,
                    "ips": ips,
                    "services": services,
                    "technologies": technologies,
                    "cves": cve_count,
                    "kev_cves": kev_count,
                },
                "asns": sorted(asn_map.values(), key=lambda item: item["asn"])[:50],
                "saas": sorted(saas_map.values(), key=lambda item: item["name"])[:50],
                "technologies": technology_rows,
                "ports": ports,
                "severities": severities,
                "posture": {
                    "score": posture.get("score"),
                    "stats": posture.get("stats") or {},
                    "issues": len(posture.get("findings") or []),
                },
                "top_cves": top_cves,
            }

    async def filter_perimeter(
        self, scan_id: str | None, criteria: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        raw = dict(criteria or {})
        reset = bool(raw.get("reset_all"))
        if reset:
            raw = {}
        key = _scan_key(scan_id)
        severity_values = [
            str(item).lower()
            for item in raw.get("severities") or []
            if str(item).lower() in {"critical", "high", "medium", "low", "none"}
        ]
        ports = []
        for item in raw.get("ports") or []:
            try:
                ports.append(int(item))
            except (TypeError, ValueError):
                continue
        technologies = [
            str(item).strip()
            for item in raw.get("technologies") or []
            if str(item).strip()
        ]
        cve_id = str(raw.get("cve_id") or "").strip()
        domain_pattern = str(raw.get("domain_pattern") or "").strip().lower()
        provider_query = str(raw.get("asn_or_provider") or "").strip().lower()
        confirmed_only = bool(raw.get("confirmed_only"))
        kev_only = bool(raw.get("kev_only"))
        has_posture = bool(raw.get("has_posture_issues"))
        try:
            min_tri = float(raw["min_tri"]) if raw.get("min_tri") is not None else None
        except (TypeError, ValueError):
            min_tri = None
        try:
            min_epss = float(raw["min_epss"]) if raw.get("min_epss") is not None else None
        except (TypeError, ValueError):
            min_epss = None

        async with self._session() as session:
            conditions: list[Any] = []
            if key:
                conditions.append(Subdomain.scan_id == key)
            if domain_pattern:
                conditions.append(func.lower(Subdomain.name).like(f"%{domain_pattern}%"))
            if ports:
                service_ids = select(Service.subdomain_id).where(Service.port.in_(ports))
                if key:
                    service_ids = service_ids.where(Service.scan_id == key)
                conditions.append(Subdomain.id.in_(service_ids))
            if technologies:
                tech_conditions = [
                    or_(
                        func.lower(Technology.name).like(f"%{item.lower()}%"),
                        func.lower(Technology.vendor).like(f"%{item.lower()}%"),
                        func.lower(Technology.product).like(f"%{item.lower()}%"),
                        func.lower(Technology.cpe).like(f"%{item.lower()}%"),
                    )
                    for item in technologies
                ]
                tech_ids = (
                    select(Service.subdomain_id)
                    .join(Technology, Technology.service_id == Service.id)
                    .where(or_(*tech_conditions))
                )
                if key:
                    tech_ids = tech_ids.where(Technology.scan_id == key)
                conditions.append(Subdomain.id.in_(tech_ids))

            cve_conditions: list[Any] = []
            if cve_id:
                cve_conditions.append(
                    func.lower(Vulnerability.cve_id).like(f"%{cve_id.lower()}%")
                )
            if severity_values:
                cve_conditions.append(
                    func.lower(Vulnerability.tri_severity).in_(severity_values)
                )
            if kev_only:
                cve_conditions.append(Vulnerability.kev.is_(True))
            if confirmed_only:
                cve_conditions.append(
                    func.coalesce(func.lower(Vulnerability.match_confidence), "confirmed")
                    != "unversioned"
                )
            if min_tri is not None:
                cve_conditions.append(Vulnerability.tri >= min_tri)
            if min_epss is not None:
                cve_conditions.append(Vulnerability.epss_score >= min_epss)
            if cve_conditions:
                cve_ids = (
                    select(Service.subdomain_id)
                    .join(Technology, Technology.service_id == Service.id)
                    .join(Vulnerability, Vulnerability.technology_id == Technology.id)
                    .where(*cve_conditions)
                )
                if key:
                    cve_ids = cve_ids.where(Vulnerability.scan_id == key)
                conditions.append(Subdomain.id.in_(cve_ids))

            sub_stmt = select(Subdomain.id, Subdomain.name, Subdomain.scan_id, Subdomain.osint)
            if key:
                sub_stmt = sub_stmt.where(Subdomain.scan_id == key)
            sub_rows = (await session.execute(sub_stmt)).all()
            name_by_id = {int(row[0]): str(row[1]) for row in sub_rows}
            osint_by_id = {
                int(row[0]): row[3] if isinstance(row[3], dict) else {} for row in sub_rows
            }
            if provider_query:
                matching_addresses: set[str] = set()
                ip_stmt = select(IP.address, IP.osint)
                if key:
                    ip_stmt = ip_stmt.where(IP.scan_id == key)
                for address, osint in (await session.execute(ip_stmt)).all():
                    osint = osint if isinstance(osint, dict) else {}
                    haystack = " ".join(
                        str(osint.get(key_name) or "")
                        for key_name in ("asn", "asn_name", "org", "prefix")
                    ).lower()
                    if provider_query in haystack:
                        matching_addresses.add(str(address))
                dns_stmt = select(DnsRecord.subdomain_id, DnsRecord.value).where(
                    DnsRecord.record_type.in_(("A", "AAAA"))
                )
                if key:
                    dns_stmt = dns_stmt.where(DnsRecord.scan_id == key)
                provider_ids = {
                    int(row[0])
                    for row in (await session.execute(dns_stmt)).all()
                    if str(row[1]) in matching_addresses
                }
                for sub_id, osint in osint_by_id.items():
                    for provider in osint.get("saas") or []:
                        if not isinstance(provider, dict):
                            continue
                        haystack = " ".join(
                            str(provider.get(key_name) or "")
                            for key_name in ("id", "name", "category")
                        ).lower()
                        if provider_query in haystack:
                            provider_ids.add(sub_id)
                conditions.append(Subdomain.id.in_(provider_ids))
            if has_posture:
                posture_ids: set[int] = set()
                scan_stmt = select(Scan.osint)
                if key:
                    scan_stmt = scan_stmt.where(Scan.id == key)
                for (scan_osint,) in (await session.execute(scan_stmt)).all():
                    posture = (
                        (scan_osint or {}).get("posture")
                        if isinstance(scan_osint, dict)
                        else {}
                    )
                    per_sub = (
                        posture.get("per_subdomain")
                        if isinstance(posture, dict)
                        and isinstance(posture.get("per_subdomain"), dict)
                        else {}
                    )
                    for name, payload in per_sub.items():
                        if not isinstance(payload, dict):
                            continue
                        if (
                            payload.get("dangling_cnames")
                            or payload.get("headers_missing")
                            or (payload.get("tls") or {}).get("expired")
                            or (payload.get("tls") or {}).get("expiring_soon")
                            or (payload.get("tls") or {}).get("weak_protocol")
                        ):
                            posture_ids.update(
                                sub_id
                                for sub_id, sub_name in name_by_id.items()
                                if sub_name == str(name)
                            )
                for sub_id, osint in osint_by_id.items():
                    posture = osint.get("posture") if isinstance(osint.get("posture"), dict) else {}
                    if (
                        posture.get("dangling_cnames")
                        or posture.get("headers_missing")
                        or (posture.get("tls") or {}).get("expired")
                        or (posture.get("tls") or {}).get("expiring_soon")
                    ):
                        posture_ids.add(sub_id)
                conditions.append(Subdomain.id.in_(posture_ids))

            id_stmt = select(Subdomain.id)
            if conditions:
                id_stmt = id_stmt.where(*conditions)
            matched_ids = {int(value) for value in (await session.execute(id_stmt)).scalars()}
            if not matched_ids:
                return {
                    "scan_id": key or "0",
                    "counts": {
                        "matched_subdomains": 0,
                        "matched_ips": 0,
                        "matched_cves": 0,
                        "matched_nodes": 0,
                    },
                    "matched_node_ids": [],
                    "matched_subdomains": [],
                    "subdomains": [],
                    "cves": [],
                    "ips": [],
                    "filters": raw,
                }

            dns_stmt = select(DnsRecord.value).where(
                DnsRecord.subdomain_id.in_(matched_ids),
                DnsRecord.record_type.in_(("A", "AAAA")),
            )
            addresses = {str(value) for value in (await session.execute(dns_stmt)).scalars()}
            service_ip_stmt = (
                select(IP.address)
                .join(Service, Service.ip_id == IP.id)
                .where(Service.subdomain_id.in_(matched_ids))
            )
            addresses.update(
                str(value) for value in (await session.execute(service_ip_stmt)).scalars()
            )
            target_stmt = (
                select(Scan.target)
                .join(Subdomain, Subdomain.scan_id == Scan.id)
                .where(Subdomain.id.in_(matched_ids))
                .distinct()
            )
            targets = {str(value) for value in (await session.execute(target_stmt)).scalars()}

            cve_base = (
                select(
                    Vulnerability.cve_id,
                    func.max(Vulnerability.tri).label("tri"),
                    func.max(Vulnerability.kev).label("kev"),
                    func.max(Vulnerability.epss_score).label("epss"),
                    func.max(Vulnerability.cvss_score).label("cvss"),
                    func.max(Vulnerability.tri_severity).label("severity"),
                )
                .join(Technology, Vulnerability.technology_id == Technology.id)
                .join(Service, Technology.service_id == Service.id)
                .where(Service.subdomain_id.in_(matched_ids))
            )
            if cve_conditions:
                cve_base = cve_base.where(*cve_conditions)
            cve_rows = (
                await session.execute(
                    cve_base.group_by(Vulnerability.cve_id)
                    .order_by(func.max(Vulnerability.tri).desc())
                    .limit(15)
                )
            ).all()
            cve_count_stmt = (
                select(func.count(func.distinct(Vulnerability.cve_id)))
                .join(Technology, Vulnerability.technology_id == Technology.id)
                .join(Service, Technology.service_id == Service.id)
                .where(Service.subdomain_id.in_(matched_ids))
            )
            if cve_conditions:
                cve_count_stmt = cve_count_stmt.where(*cve_conditions)
            matched_cves_count = int(await session.scalar(cve_count_stmt) or 0)
            all_cve_stmt = (
                select(Vulnerability.cve_id)
                .join(Technology, Vulnerability.technology_id == Technology.id)
                .join(Service, Technology.service_id == Service.id)
                .where(Service.subdomain_id.in_(matched_ids))
                .distinct()
            )
            if cve_conditions:
                all_cve_stmt = all_cve_stmt.where(*cve_conditions)
            all_cve_ids = [
                str(value)
                for value in (await session.execute(all_cve_stmt)).scalars()
            ]

            cve_by_subdomain: dict[int, list[str]] = {}
            if matched_ids:
                cve_link_stmt = (
                    select(Service.subdomain_id, Vulnerability.cve_id)
                    .join(Technology, Vulnerability.technology_id == Technology.id)
                    .join(Service, Technology.service_id == Service.id)
                    .where(Service.subdomain_id.in_(matched_ids))
                    .distinct()
                )
                if cve_conditions:
                    cve_link_stmt = cve_link_stmt.where(*cve_conditions)
                for sub_id, cve in (await session.execute(cve_link_stmt)).all():
                    cve_by_subdomain.setdefault(int(sub_id), []).append(str(cve))

            top_sub_stmt = (
                select(Service.subdomain_id, func.max(Vulnerability.tri).label("tri"))
                .join(Technology, Vulnerability.technology_id == Technology.id)
                .join(Service, Technology.service_id == Service.id)
                .where(Service.subdomain_id.in_(matched_ids))
            )
            if cve_conditions:
                top_sub_stmt = top_sub_stmt.where(*cve_conditions)
            top_sub_rows = (
                await session.execute(
                    top_sub_stmt.group_by(Service.subdomain_id)
                    .order_by(func.max(Vulnerability.tri).desc())
                    .limit(15)
                )
            ).all()
            top_sub_ids = [int(row[0]) for row in top_sub_rows]
            ports_by_subdomain: dict[int, list[int]] = {}
            for sub_id, port in (
                await session.execute(
                    select(Service.subdomain_id, Service.port).where(
                        Service.subdomain_id.in_(top_sub_ids)
                    )
                )
            ).all():
                ports_by_subdomain.setdefault(int(sub_id), []).append(int(port))
            tech_by_subdomain: dict[int, list[str]] = {}
            for sub_id, product, version in (
                await session.execute(
                    select(Service.subdomain_id, Technology.product, Technology.version)
                    .join(Technology, Technology.service_id == Service.id)
                    .where(Service.subdomain_id.in_(top_sub_ids))
                    .distinct()
                )
            ).all():
                label = f"{product} {version or ''}".strip()
                tech_by_subdomain.setdefault(int(sub_id), []).append(label)
            tri_by_sub = {int(row[0]): round(float(row[1] or 0), 2) for row in top_sub_rows}
            top_subdomains = []
            for sub_id in top_sub_ids:
                name = name_by_id.get(sub_id, "")
                if not name:
                    continue
                top_subdomains.append(
                    {
                        "id": sub_id,
                        "node_id": f"subdomain:{name}",
                        "name": name,
                        "tri": tri_by_sub.get(sub_id, 0.0),
                        "cve_count": len(cve_by_subdomain.get(sub_id, [])),
                        "cves": cve_by_subdomain.get(sub_id, [])[:8],
                        "ports": sorted(set(ports_by_subdomain.get(sub_id, [])))[:12],
                        "technologies": sorted(set(tech_by_subdomain.get(sub_id, [])))[:12],
                    }
                )
            top_cves = [
                {
                    "cve_id": str(row[0]),
                    "tri": round(float(row[1] or 0), 2),
                    "kev": bool(row[2]),
                    "epss": row[3],
                    "cvss": row[4],
                    "severity": str(row[5] or severity_for(float(row[1] or 0))),
                }
                for row in cve_rows
            ]
            node_ids = [f"domain:{target}" for target in sorted(targets)]
            node_ids.extend(f"subdomain:{name}" for name in sorted(set(name_by_id.values())))
            node_ids.extend(f"ip:{address}" for address in sorted(addresses))
            node_ids.extend(f"cve:{cve}" for cve in sorted(set(all_cve_ids)))
            return {
                "scan_id": key or "0",
                "counts": {
                    "matched_subdomains": len(matched_ids),
                    "matched_ips": len(addresses),
                    "matched_cves": matched_cves_count,
                    "matched_nodes": len(node_ids),
                },
                "matched_node_ids": node_ids,
                "matched_subdomains": sorted(set(name_by_id.values())),
                "subdomains": top_subdomains,
                "cves": top_cves,
                "ips": sorted(addresses)[:15],
                "filters": raw,
            }

    async def add_chat_message(
        self,
        scan_id: str | None,
        role: str,
        content: str,
        ui_action: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        key = _scan_key(scan_id) or "0"
        async with self._session() as session:
            row = ChatMessage(
                scan_id=key,
                role=str(role or "assistant"),
                content=str(content or "")[:20_000],
                ui_action=dict(ui_action or {}),
            )
            session.add(row)
            await session.flush()
            stale_ids = list(
                (
                    await session.execute(
                        select(ChatMessage.id)
                        .where(ChatMessage.scan_id == key)
                        .order_by(ChatMessage.created_at.desc(), ChatMessage.id.desc())
                        .offset(200)
                    )
                ).scalars()
            )
            if stale_ids:
                await session.execute(
                    delete(ChatMessage).where(ChatMessage.id.in_(stale_ids))
                )
            return {
                "id": row.id,
                "scan_id": row.scan_id,
                "role": row.role,
                "content": row.content,
                "ui_action": row.ui_action or {},
                "created_at": iso(row.created_at),
            }

    async def get_chat_messages(
        self, scan_id: str | None, limit: int = 200
    ) -> list[dict[str, Any]]:
        key = _scan_key(scan_id) or "0"
        async with self._session() as session:
            rows = list(
                (
                    await session.execute(
                        select(ChatMessage)
                        .where(ChatMessage.scan_id == key)
                        .order_by(ChatMessage.created_at.desc(), ChatMessage.id.desc())
                        .limit(max(1, min(limit, 500)))
                    )
                ).scalars()
            )
            rows.reverse()
            return [
                {
                    "id": row.id,
                    "scan_id": row.scan_id,
                    "role": row.role,
                    "content": row.content,
                    "ui_action": row.ui_action or {},
                    "created_at": iso(row.created_at),
                }
                for row in rows
            ]

    async def clear_chat_messages(self, scan_id: str | None) -> int:
        key = _scan_key(scan_id) or "0"
        async with self._session() as session:
            result = await session.execute(
                delete(ChatMessage).where(ChatMessage.scan_id == key)
            )
            return int(result.rowcount or 0)

    async def _load_scan_vulnerability_rows(self, session: AsyncSession, scan_id: str) -> list[Vulnerability]:
        stmt = (
            select(Vulnerability)
            .where(Vulnerability.scan_id == scan_id)
            .options(
                selectinload(Vulnerability.technology)
                .selectinload(Technology.service)
                .selectinload(Service.subdomain)
            )
            .order_by(Vulnerability.tri.desc(), Vulnerability.cve_id)
        )
        return list((await session.execute(stmt)).scalars())

    def _aggregate_rows(
        self,
        rows: Sequence[Vulnerability],
        triage_lookup: Mapping[tuple[str, str, str], CveTriage] | None = None,
        *,
        target: str = "",
        vex_rules: Sequence[Mapping[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        aggregated: dict[str, dict[str, Any]] = {}
        for row in rows:
            tech = row.technology
            service = tech.service if tech else None
            subdomain = service.subdomain if service else None
            affected = {
                "technology_id": tech.id if tech else None,
                "technology": tech.name if tech else "",
                "vendor": tech.vendor if tech else "",
                "product": tech.product if tech else "",
                "version": tech.version if tech else None,
                "cpe": tech.cpe if tech else None,
                "subdomain": subdomain.name if subdomain else "",
                "service_id": service.id if service else None,
                "port": service.port if service else None,
                "url": service.url if service else None,
            }
            item = aggregated.get(row.cve_id)
            if item is None:
                item = {
                    "cve_id": row.cve_id,
                    "description": row.description,
                    "cvss_score": row.cvss_score,
                    "cvss_vector": row.cvss_vector,
                    "cvss_severity": row.cvss_severity,
                    "severity": row.tri_severity,
                    "epss": row.epss_score,
                    "epss_percentile": row.epss_percentile,
                    "kev": row.kev,
                    "kev_due_date": row.kev_due_date,
                    "kev_required_action": row.kev_required_action,
                    "tri": row.tri,
                    "published": row.published,
                    "modified": row.modified,
                    "cwe": row.cwe or [],
                    "references": row.references or [],
                    "reference_tags": row.reference_tags or [],
                    "has_public_poc_ref": bool(row.has_public_poc_ref),
                    "match_evidence": row.match_evidence or [],
                    "match_confidence": row.match_confidence or "confirmed",
                    "aliases": row.aliases or [],
                    "sources": row.sources or [],
                    "exploit_refs": row.exploit_refs or [],
                    "regional_refs": row.regional_refs or [],
                    "score_conflict": row.score_conflict or {},
                    "nvd_cvss": (row.score_conflict or {}).get("nvd"),
                    "cna_cvss": (row.score_conflict or {}).get("cna"),
                    "mitre_attack": row.mitre_attack or [],
                    "capec": row.capec or [],
                    "epss_delta": row.epss_delta,
                    "epss_spike": bool(row.epss_spike),
                    "vex_status": row.vex_status or "",
                    "vex_justification": row.vex_justification or "",
                    "vex_document": row.vex_document or "",
                    "ai_applicable": None,
                    "ai_confidence": None,
                    "ai_verdict": None,
                    "ai_reasoning": None,
                    "ai_recommendation": None,
                    "affected": [],
                    "technology_ids": [],
                    "records": 0,
                }
                aggregated[row.cve_id] = item
            item["records"] += 1
            if affected["technology_id"] not in item["technology_ids"]:
                item["technology_ids"].append(affected["technology_id"])
                item["affected"].append(affected)
            if (row.tri or 0) > float(item.get("tri") or 0):
                item.update(
                    {
                        "description": row.description,
                        "cvss_score": row.cvss_score,
                        "cvss_vector": row.cvss_vector,
                        "cvss_severity": row.cvss_severity,
                        "severity": row.tri_severity,
                        "epss": row.epss_score,
                        "epss_percentile": row.epss_percentile,
                        "kev": row.kev,
                        "kev_due_date": row.kev_due_date,
                        "kev_required_action": row.kev_required_action,
                        "tri": row.tri,
                        "published": row.published,
                        "modified": row.modified,
                        "cwe": row.cwe or [],
                        "references": row.references or [],
                        "reference_tags": row.reference_tags or [],
                        "has_public_poc_ref": bool(row.has_public_poc_ref),
                        "match_evidence": row.match_evidence or [],
                        "match_confidence": row.match_confidence or "confirmed",
                        "aliases": row.aliases or [],
                        "sources": row.sources or [],
                        "exploit_refs": row.exploit_refs or [],
                        "regional_refs": row.regional_refs or [],
                        "score_conflict": row.score_conflict or {},
                        "mitre_attack": row.mitre_attack or [],
                        "capec": row.capec or [],
                        "epss_delta": row.epss_delta,
                        "epss_spike": bool(row.epss_spike),
                    }
                )
            item["has_public_poc_ref"] = bool(
                item.get("has_public_poc_ref") or row.has_public_poc_ref
            )
            if row.ai_applicable is not None and item["ai_applicable"] is None:
                item.update(
                    {
                        "ai_applicable": row.ai_applicable,
                        "ai_confidence": row.ai_confidence,
                        "ai_verdict": row.ai_verdict,
                        "ai_reasoning": row.ai_reasoning,
                        "ai_recommendation": row.ai_recommendation,
                    }
                )
        items = list(aggregated.values())
        for item in items:
            entry: CveTriage | None = None
            for affected in item.get("affected") or []:
                candidate = _effective_triage(
                    target,
                    item.get("cve_id", ""),
                    affected.get("cpe") or affected.get("product") or "",
                    triage_lookup,
                )
                if candidate is None:
                    continue
                if entry is None or candidate.status in SUPPRESSED_TRIAGE_STATUSES:
                    entry = candidate
                if candidate.status in SUPPRESSED_TRIAGE_STATUSES:
                    break
            item.update(_triage_payload(entry))
            item.update(vex_status_for(item, vex_rules or []))
        items.sort(
            key=lambda item: (
                bool(item.get("kev")),
                float(item.get("tri") or 0),
                float(item.get("epss") or 0),
                item.get("cve_id", ""),
            ),
            reverse=True,
        )
        return items

    async def fresh_vulnerabilities(
        self, *, since: str, limit: int = 200
    ) -> list[dict[str, Any]]:
        async with self._session() as session:
            triage_rows = list((await session.execute(select(CveTriage))).scalars())
            vex_rows = list((await session.execute(select(VexRule))).scalars())
            rows = list(
                (
                    await session.execute(
                        select(Vulnerability)
                        .options(
                            selectinload(Vulnerability.technology)
                            .selectinload(Technology.service)
                            .selectinload(Service.subdomain)
                        )
                        .where(Vulnerability.published >= since)
                        .order_by(Vulnerability.published.desc())
                        .limit(max(1, min(limit * 5, 5000)))
                    )
                ).scalars()
            )
            items = self._aggregate_rows(
                rows,
                _triage_lookup(triage_rows),
                target="",
                vex_rules=[
                    {
                        "cve_id": row.cve_id,
                        "product_key": row.product_key,
                        "product_name": row.product_name,
                        "status": row.status,
                        "justification": row.justification,
                        "document_id": row.document_id,
                        "document_name": row.document_name,
                    }
                    for row in vex_rows
                ],
            )
            return items[:limit]

    async def get_scan_vulnerabilities(self, scan_id: str) -> dict[str, Any] | None:
        async with self._session() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                return None
            triage_rows = list(
                (
                    await session.execute(
                        select(CveTriage).where(CveTriage.target == scan.target)
                    )
                ).scalars()
            )
            vex_rows = list(
                (await session.execute(select(VexRule))).scalars()
            )
            vex_rules = [
                {
                    "cve_id": row.cve_id,
                    "product_key": row.product_key,
                    "product_name": row.product_name,
                    "status": row.status,
                    "justification": row.justification,
                    "document_id": row.document_id,
                    "document_name": row.document_name,
                }
                for row in vex_rows
            ]
            rows = await self._load_scan_vulnerability_rows(session, scan_id)
            items = self._aggregate_rows(
                rows,
                _triage_lookup(triage_rows),
                target=scan.target,
                vex_rules=vex_rules,
            )
            return {
                "scan": scan_brief(scan),
                "items": items,
                "stats": compute_vulnerability_stats(items),
                "total": len(items),
            }

    async def get_snapshot(self, scan_id: str) -> ScanSnapshot | None:
        async with self._session() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                return None
            subdomains = list(
                (
                    await session.execute(
                        select(Subdomain)
                        .where(Subdomain.scan_id == scan_id)
                        .options(
                            selectinload(Subdomain.services).selectinload(Service.technologies)
                        )
                    )
                ).scalars()
            )
            ips = list(
                (await session.execute(select(IP).where(IP.scan_id == scan_id))).scalars()
            )
            vulns = list(
                (
                    await session.execute(
                        select(Vulnerability).where(Vulnerability.scan_id == scan_id)
                    )
                ).scalars()
            )
            snapshot = ScanSnapshot(scan_id=scan_id, target=scan.target)
            for subdomain in subdomains:
                snapshot.subdomains.add(subdomain.name)
                for service in subdomain.services:
                    if service.open:
                        snapshot.ports.add(f"{subdomain.name}:{service.port}")
                    for tech in service.technologies:
                        snapshot.technologies.add(
                            f"{subdomain.name}|{tech.vendor}:{tech.product}|{tech.version or '*'}"
                        )
            for ip in ips:
                snapshot.ips.add(ip.address)
            for vuln in vulns:
                snapshot.cves.add(vuln.cve_id)
                snapshot.cve_severity[vuln.cve_id] = vuln.tri_severity
            return snapshot

    async def scan_diff(self, scan_id: str) -> dict[str, Any] | None:
        from twilight.core.diff import compute_diff

        async with self._session() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                return None
            target = scan.target
        current = await self.get_snapshot(scan_id)
        if current is None:
            return None
        previous_id = await self.previous_completed_scan(target, scan_id)
        previous = await self.get_snapshot(previous_id) if previous_id else None
        return compute_diff(current, previous).as_dict()

    # ── AI reports ───────────────────────────────────────────────────────────
    async def create_ai_report(self, scan_id: str, *, model: str, language: str) -> int:
        async with self._session() as session:
            report = AIReport(
                scan_id=scan_id,
                status="running",
                model=model,
                language=language,
            )
            session.add(report)
            await session.flush()
            return report.id

    async def complete_ai_report(
        self,
        report_id: int,
        *,
        executive_summary: str,
        triage: Sequence[Mapping[str, Any]],
        remediation_plan: str,
        raw_response: str,
    ) -> None:
        async with self._session() as session:
            report = await session.get(AIReport, report_id)
            if report is None:
                return
            report.status = "completed"
            report.executive_summary = executive_summary
            report.triage = [dict(item) for item in triage]
            report.remediation_plan = remediation_plan
            report.raw_response = raw_response
            report.completed_at = utcnow()

    async def fail_ai_report(self, report_id: int, error: str) -> None:
        async with self._session() as session:
            report = await session.get(AIReport, report_id)
            if report is None:
                return
            report.status = "failed"
            report.error = error[:20_000]
            report.completed_at = utcnow()

    async def get_latest_ai_report(self, scan_id: str) -> dict[str, Any] | None:
        async with self._session() as session:
            report = await session.scalar(
                select(AIReport)
                .where(AIReport.scan_id == scan_id)
                .order_by(AIReport.created_at.desc())
                .limit(1)
            )
            if report is None:
                return None
            return {
                "id": report.id,
                "scan_id": report.scan_id,
                "status": report.status,
                "model": report.model,
                "language": report.language,
                "executive_summary": report.executive_summary,
                "triage": report.triage or [],
                "remediation_plan": report.remediation_plan,
                "error": report.error,
                "created_at": iso(report.created_at),
                "completed_at": iso(report.completed_at),
            }

    async def create_risk_forecast(
        self,
        scan_id: str,
        *,
        model: str,
        language: str,
        dependencies: Mapping[str, Any],
        snapshot: Mapping[str, Any],
    ) -> int:
        async with self._session() as session:
            forecast = RiskForecast(
                scan_id=scan_id,
                status="running",
                model=model,
                language=language,
                overall_forecast={},
                attack_paths=[],
                choke_points_analysis=[],
                dependencies=dict(dependencies),
                snapshot=dict(snapshot),
            )
            session.add(forecast)
            await session.flush()
            return forecast.id

    async def complete_risk_forecast(
        self,
        forecast_id: int,
        *,
        overall_forecast: Mapping[str, Any],
        attack_paths: Sequence[Mapping[str, Any]],
        choke_points_analysis: Sequence[Mapping[str, Any]],
        raw_response: str,
        model: str | None = None,
    ) -> None:
        async with self._session() as session:
            forecast = await session.get(RiskForecast, forecast_id)
            if forecast is None:
                return
            forecast.status = "completed"
            forecast.overall_forecast = dict(overall_forecast)
            forecast.attack_paths = [dict(item) for item in attack_paths]
            forecast.choke_points_analysis = [
                dict(item) for item in choke_points_analysis
            ]
            forecast.raw_response = raw_response[:200_000]
            forecast.error = None
            if model:
                forecast.model = model
            forecast.completed_at = utcnow()
            await session.flush()

    async def fail_risk_forecast(self, forecast_id: int, error: str) -> None:
        async with self._session() as session:
            forecast = await session.get(RiskForecast, forecast_id)
            if forecast is None:
                return
            forecast.status = "failed"
            forecast.error = error[:20_000]
            forecast.completed_at = utcnow()
            await session.flush()

    async def get_latest_risk_forecast(self, scan_id: str) -> dict[str, Any] | None:
        async with self._session() as session:
            forecast = await session.scalar(
                select(RiskForecast)
                .where(RiskForecast.scan_id == scan_id)
                .order_by(RiskForecast.created_at.desc(), RiskForecast.id.desc())
                .limit(1)
            )
            if forecast is None:
                return None
            return {
                "id": forecast.id,
                "scan_id": forecast.scan_id,
                "status": forecast.status,
                "model": forecast.model,
                "language": forecast.language,
                "overall_forecast": forecast.overall_forecast or {},
                "attack_paths": forecast.attack_paths or [],
                "choke_points_analysis": forecast.choke_points_analysis or [],
                "dependencies": forecast.dependencies or {},
                "snapshot": forecast.snapshot or {},
                "raw_response": forecast.raw_response,
                "error": forecast.error,
                "created_at": iso(forecast.created_at),
                "completed_at": iso(forecast.completed_at),
            }

    async def apply_ai_verdicts(
        self,
        scan_id: str,
        verdicts: Sequence[Mapping[str, Any]],
    ) -> int:
        by_cve: dict[str, Mapping[str, Any]] = {}
        for verdict in verdicts:
            cve_id = str(verdict.get("cve_id") or "").upper()
            if cve_id.startswith("CVE-"):
                by_cve[cve_id] = verdict
        if not by_cve:
            return 0
        async with self._session() as session:
            rows = list(
                (
                    await session.execute(
                        select(Vulnerability).where(Vulnerability.scan_id == scan_id)
                    )
                ).scalars()
            )
            updated = 0
            for row in rows:
                verdict = by_cve.get(row.cve_id)
                if verdict is None:
                    continue
                applicable = verdict.get("applicable")
                row.ai_applicable = applicable if isinstance(applicable, bool) else None
                confidence = verdict.get("confidence")
                try:
                    row.ai_confidence = float(confidence) if confidence is not None else None
                except (TypeError, ValueError):
                    row.ai_confidence = None
                row.ai_verdict = str(verdict.get("verdict") or "")[:32] or None
                row.ai_reasoning = (str(verdict.get("reasoning") or "") or None)
                row.ai_recommendation = (str(verdict.get("recommendation") or "") or None)
                updated += 1
            return updated

    # ── Global CVE catalogue ─────────────────────────────────────────────────
    async def search_cve_catalog(
        self,
        *,
        scan_id: str | None = None,
        query: str | None = None,
        severities: Sequence[str] | None = None,
        kev_only: bool = False,
        min_tri: float | None = None,
        min_epss: float | None = None,
        only_applicable: bool = False,
        ai_confirmed: bool = False,
        include_unversioned: bool = False,
        include_not_affected: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        async with self._session() as session:
            stmt = (
                select(
                    Vulnerability,
                    Scan.target,
                    Scan.id,
                    Technology.id,
                    Technology.name,
                    Technology.vendor,
                    Technology.product,
                    Technology.version,
                    Technology.cpe,
                    Service.id,
                    Service.port,
                    Service.url,
                    Subdomain.name,
                )
                .join(Scan, Vulnerability.scan_id == Scan.id)
                .join(Technology, Vulnerability.technology_id == Technology.id)
                .join(Service, Technology.service_id == Service.id)
                .join(Subdomain, Service.subdomain_id == Subdomain.id)
            )
            if scan_id:
                stmt = stmt.where(Vulnerability.scan_id == scan_id)
            rows = (await session.execute(stmt)).all()
            targets = sorted({str(row[1]) for row in rows})
            triage_rows = (
                list(
                    (
                        await session.execute(
                            select(CveTriage).where(CveTriage.target.in_(targets))
                        )
                    ).scalars()
                )
                if targets
                else []
            )
            vex_rows = list((await session.execute(select(VexRule))).scalars())
            vex_rules = [
                {
                    "cve_id": row.cve_id,
                    "product_key": row.product_key,
                    "product_name": row.product_name,
                    "status": row.status,
                    "justification": row.justification,
                    "document_id": row.document_id,
                    "document_name": row.document_name,
                }
                for row in vex_rows
            ]

        triage_lookup = _triage_lookup(triage_rows)
        aggregated: dict[str, dict[str, Any]] = {}
        for row in rows:
            (
                vuln,
                target,
                row_scan_id,
                tech_id,
                tech_name,
                vendor,
                product,
                version,
                cpe,
                service_id,
                port,
                url,
                subdomain_name,
            ) = row
            item = aggregated.get(vuln.cve_id)
            if item is None:
                item = {
                    "cve_id": vuln.cve_id,
                    "description": vuln.description,
                    "cvss_score": vuln.cvss_score,
                    "cvss_vector": vuln.cvss_vector,
                    "cvss_severity": vuln.cvss_severity,
                    "severity": vuln.tri_severity,
                    "epss": vuln.epss_score,
                    "epss_percentile": vuln.epss_percentile,
                    "kev": vuln.kev,
                    "kev_due_date": vuln.kev_due_date,
                    "kev_required_action": vuln.kev_required_action,
                    "tri": vuln.tri,
                    "published": vuln.published,
                    "modified": vuln.modified,
                    "cwe": vuln.cwe or [],
                    "references": vuln.references or [],
                    "reference_tags": vuln.reference_tags or [],
                    "has_public_poc_ref": bool(vuln.has_public_poc_ref),
                    "match_evidence": vuln.match_evidence or [],
                    "match_confidence": vuln.match_confidence or "confirmed",
                    "aliases": vuln.aliases or [],
                    "sources": vuln.sources or [],
                    "exploit_refs": vuln.exploit_refs or [],
                    "regional_refs": vuln.regional_refs or [],
                    "score_conflict": vuln.score_conflict or {},
                    "nvd_cvss": (vuln.score_conflict or {}).get("nvd"),
                    "cna_cvss": (vuln.score_conflict or {}).get("cna"),
                    "mitre_attack": vuln.mitre_attack or [],
                    "capec": vuln.capec or [],
                    "epss_delta": vuln.epss_delta,
                    "epss_spike": bool(vuln.epss_spike),
                    "vex_status": vuln.vex_status or "",
                    "vex_justification": vuln.vex_justification or "",
                    "vex_document": vuln.vex_document or "",
                    "ai_applicable": vuln.ai_applicable,
                    "ai_verdict": vuln.ai_verdict,
                    "scans": [],
                    "affected": [],
                }
                aggregated[vuln.cve_id] = item
            if float(vuln.tri or 0) > float(item.get("tri") or 0):
                item.update(
                    {
                        "description": vuln.description,
                        "cvss_score": vuln.cvss_score,
                        "cvss_vector": vuln.cvss_vector,
                        "cvss_severity": vuln.cvss_severity,
                        "severity": vuln.tri_severity,
                        "tri": vuln.tri,
                        "epss": vuln.epss_score,
                        "epss_percentile": vuln.epss_percentile,
                        "published": vuln.published,
                        "modified": vuln.modified,
                        "cwe": vuln.cwe or [],
                        "references": vuln.references or [],
                        "reference_tags": vuln.reference_tags or [],
                        "has_public_poc_ref": bool(vuln.has_public_poc_ref),
                        "match_evidence": vuln.match_evidence or [],
                        "match_confidence": vuln.match_confidence or "confirmed",
                        "aliases": vuln.aliases or [],
                        "sources": vuln.sources or [],
                        "exploit_refs": vuln.exploit_refs or [],
                        "regional_refs": vuln.regional_refs or [],
                        "score_conflict": vuln.score_conflict or {},
                        "nvd_cvss": (vuln.score_conflict or {}).get("nvd"),
                        "cna_cvss": (vuln.score_conflict or {}).get("cna"),
                        "mitre_attack": vuln.mitre_attack or [],
                        "capec": vuln.capec or [],
                        "epss_delta": vuln.epss_delta,
                        "epss_spike": bool(vuln.epss_spike),
                        "kev_due_date": vuln.kev_due_date,
                        "kev_required_action": vuln.kev_required_action,
                    }
                )
            item["kev"] = bool(item.get("kev") or vuln.kev)
            item["has_public_poc_ref"] = bool(
                item.get("has_public_poc_ref") or vuln.has_public_poc_ref
            )
            item["epss"] = max(float(item.get("epss") or 0), float(vuln.epss_score or 0))
            scan_entry = {"scan_id": row_scan_id, "target": target}
            if scan_entry not in item["scans"]:
                item["scans"].append(scan_entry)
            affected = {
                "technology_id": tech_id,
                "technology": tech_name,
                "vendor": vendor,
                "product": product,
                "version": version,
                "cpe": cpe,
                "subdomain": subdomain_name,
                "service_id": service_id,
                "port": port,
                "url": url,
                "scan_id": row_scan_id,
                "target": target,
            }
            if affected not in item["affected"]:
                item["affected"].append(affected)
            if vuln.ai_applicable is not None and item.get("ai_applicable") is None:
                item["ai_applicable"] = vuln.ai_applicable
                item["ai_verdict"] = vuln.ai_verdict

        items = list(aggregated.values())
        for item in items:
            entry: CveTriage | None = None
            for affected in item.get("affected") or []:
                candidate = _effective_triage(
                    str(affected.get("target") or ""),
                    item.get("cve_id", ""),
                    affected.get("cpe") or affected.get("product") or "",
                    triage_lookup,
                )
                if candidate is None:
                    continue
                if entry is None or candidate.status in SUPPRESSED_TRIAGE_STATUSES:
                    entry = candidate
                if candidate.status in SUPPRESSED_TRIAGE_STATUSES:
                    break
            item.update(_triage_payload(entry))
            item.update(vex_status_for(item, vex_rules))
        items = [
            item
            for item in items
            if not severities or str(item.get("severity", "")).lower() in set(severities)
        ]
        filtered = filter_vulnerabilities(
            items,
            query=query,
            kev_only=kev_only,
            min_tri=min_tri,
            min_epss=min_epss,
            only_applicable=only_applicable,
            ai_confirmed=ai_confirmed,
            include_unversioned=include_unversioned,
            include_not_affected=include_not_affected,
        )
        stats = compute_vulnerability_stats(items)
        page = filtered[offset : offset + limit]
        return {
            "items": page,
            "total": len(filtered),
            "offset": offset,
            "limit": limit,
            "stats": stats,
        }

    # ── AI context ───────────────────────────────────────────────────────────
    async def get_ai_context(self, scan_id: str) -> dict[str, Any] | None:
        scan = await self.get_scan(scan_id)
        if scan is None:
            return None
        assets = await self.get_scan_assets(scan_id)
        vulns = await self.get_scan_vulnerabilities(scan_id)
        if assets is None or vulns is None:
            return None
        ai_report = await self.get_latest_ai_report(scan_id)
        return {
            "scan": scan,
            "counts": assets["counts"],
            "subdomains": assets["subdomains"],
            "ips": assets["ips"],
            "vulnerabilities": vulns["items"],
            "stats": vulns["stats"],
            "existing_ai_report": ai_report,
        }

    # ── Reports helpers ──────────────────────────────────────────────────────
    async def get_report_context(self, scan_id: str) -> dict[str, Any] | None:
        assets = await self.get_scan_assets(scan_id)
        vulns = await self.get_scan_vulnerabilities(scan_id)
        if assets is None or vulns is None:
            return None
        diff = await self.scan_diff(scan_id)
        ai = await self.get_latest_ai_report(scan_id)
        posture = (assets.get("osint") or {}).get("posture") or {}
        from twilight.intel.cve_lookup import build_remediation_matrix

        return {
            "scan": assets["scan"],
            "assets": assets,
            "vulnerabilities": vulns,
            "remediation": build_remediation_matrix(vulns.get("items") or []),
            "posture": posture,
            "diff": diff,
            "ai": ai,
        }

    async def count_scans(self) -> int:
        async with self._session() as session:
            return int(await session.scalar(select(func.count()).select_from(Scan)) or 0)

    async def stats_overview(self) -> dict[str, Any]:
        async with self._session() as session:
            total_scans = int(await session.scalar(select(func.count()).select_from(Scan)) or 0)
            total_subdomains = int(
                await session.scalar(select(func.count()).select_from(Subdomain)) or 0
            )
            total_services = int(await session.scalar(select(func.count()).select_from(Service)) or 0)
            total_cves = int(
                await session.scalar(select(func.count(func.distinct(Vulnerability.cve_id)))) or 0
            )
            total_kev = int(
                await session.scalar(
                    select(func.count(func.distinct(Vulnerability.cve_id))).where(
                        Vulnerability.kev.is_(True)
                    )
                )
                or 0
            )
            return {
                "scans": total_scans,
                "subdomains": total_subdomains,
                "services": total_services,
                "unique_cves": total_cves,
                "kev_cves": total_kev,
            }

    async def global_search(self, query: str, *, limit: int = 12) -> dict[str, Any]:
        """Fast command-palette search across scans, hosts, IPs and CVEs."""

        normalized = (query or "").strip()
        if len(normalized) < 2:
            return {
                "query": normalized,
                "scans": [],
                "assets": [],
                "cves": [],
                "stats": compute_vulnerability_stats([]),
            }
        pattern = f"%{normalized}%"
        async with self._session() as session:
            scan_rows = list(
                (
                    await session.execute(
                        select(Scan)
                        .where(Scan.target.ilike(pattern))
                        .order_by(Scan.created_at.desc())
                        .limit(limit)
                    )
                ).scalars()
            )
            subdomain_rows = (
                await session.execute(
                    select(Subdomain.name, Scan.id, Scan.target, Scan.status)
                    .join(Scan, Subdomain.scan_id == Scan.id)
                    .where(Subdomain.name.ilike(pattern))
                    .order_by(Scan.created_at.desc(), Subdomain.name)
                    .limit(limit)
                )
            ).all()
            ip_rows = (
                await session.execute(
                    select(IP.address, Scan.id, Scan.target, Scan.status)
                    .join(Scan, IP.scan_id == Scan.id)
                    .where(IP.address.ilike(pattern))
                    .order_by(Scan.created_at.desc(), IP.address)
                    .limit(limit)
                )
            ).all()
        assets: list[dict[str, Any]] = []
        seen_assets: set[tuple[str, str, str]] = set()
        for name, scan_id, target, status in subdomain_rows:
            key = (scan_id, "subdomain", name)
            if key in seen_assets:
                continue
            seen_assets.add(key)
            assets.append(
                {
                    "kind": "subdomain",
                    "value": name,
                    "scan_id": scan_id,
                    "target": target,
                    "status": status,
                }
            )
        for address, scan_id, target, status in ip_rows:
            key = (scan_id, "ip", address)
            if key in seen_assets:
                continue
            seen_assets.add(key)
            assets.append(
                {
                    "kind": "ip",
                    "value": address,
                    "scan_id": scan_id,
                    "target": target,
                    "status": status,
                }
            )
        cve_result = await self.search_cve_catalog(query=normalized, limit=limit)
        return {
            "query": normalized,
            "scans": [scan_brief(scan) for scan in scan_rows],
            "assets": assets[: limit * 2],
            "cves": cve_result["items"],
            "stats": cve_result["stats"],
        }

    @staticmethod
    def severity_rank(value: str) -> int:
        return severity_rank(value)

    @staticmethod
    def json_dumps(data: Any) -> str:
        return json.dumps(data, ensure_ascii=False, indent=2, default=str)
