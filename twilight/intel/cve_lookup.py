"""CVE enrichment orchestrator: CPE → NVD → KEV → EPSS → TRI."""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping, Sequence

from twilight.core.config import Settings, get_settings
from twilight.core.risk import compute_tri, cvss_severity, severity_for
from twilight.intel.analytics import enrich_item
from twilight.intel.cache import IntelCache
from twilight.intel.circl import CIRCLClient, CIRCLVulnerability
from twilight.intel.cve_v5 import CVEV5Client, CVEV5Vulnerability
from twilight.intel.epss import EpssClient, EpssScore
from twilight.intel.ghsa import GHSAAVulnerability, GhsaClient
from twilight.intel.kev import KevClient
from twilight.intel.nvd import (
    NVDClient,
    NVDVulnerability,
    match_applies,
    parse_cpe,
)
from twilight.intel.osv import OsvClient, OSVVulnerability
from twilight.intel.regional_feeds import RegionalFeedService
from twilight.scanners.fingerprint import make_cpe

try:
    from packaging.version import InvalidVersion, Version
except ImportError:  # pragma: no cover - packaging is a project dependency
    InvalidVersion = ValueError  # type: ignore[assignment]
    Version = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)


def _is_recent(value: str | None, *, days: int = 730) -> bool:
    if not value:
        return False
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.strptime(text[:10], "%Y-%m-%d")
        except ValueError:
            return False
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed >= datetime.now(timezone.utc) - timedelta(days=days)


@dataclass(slots=True)
class TechnologyRef:
    id: int | None
    name: str
    vendor: str
    product: str
    version: str | None = None
    cpe: str | None = None

    def __post_init__(self) -> None:
        if not self.cpe:
            self.cpe = make_cpe(self.vendor, self.product, self.version)


@dataclass(slots=True)
class EnrichedVulnerability:
    cve_id: str
    technology_id: int | None
    technology_name: str
    vendor: str
    product: str
    version: str | None
    cpe: str
    description: str
    cvss_score: float | None
    cvss_vector: str | None
    cvss_severity: str
    published: str | None
    modified: str | None
    epss: float | None
    epss_percentile: float | None
    kev: bool
    kev_due_date: str | None
    kev_required_action: str | None
    tri: float
    tri_severity: str
    nvd_cvss: float | None = None
    cna_cvss: float | None = None
    cwe: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    reference_tags: list[dict[str, Any]] = field(default_factory=list)
    has_public_poc_ref: bool = False
    matched_criteria: list[dict[str, str]] = field(default_factory=list)
    match_confidence: str = "confirmed"
    aliases: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    exploit_refs: list[dict[str, Any]] = field(default_factory=list)
    regional_refs: list[dict[str, Any]] = field(default_factory=list)
    score_conflict: dict[str, Any] = field(default_factory=dict)
    mitre_attack: list[dict[str, Any]] = field(default_factory=list)
    capec: list[dict[str, Any]] = field(default_factory=list)
    epss_delta: float | None = None
    epss_spike: bool = False
    vex_status: str = ""
    vex_justification: str = ""
    vex_document: str = ""

    def as_db_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "technology_id": self.technology_id,
            "description": self.description,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "cvss_severity": self.cvss_severity,
            "epss": self.epss,
            "epss_percentile": self.epss_percentile,
            "kev": self.kev,
            "kev_due_date": self.kev_due_date,
            "kev_required_action": self.kev_required_action,
            "tri": self.tri,
            "tri_severity": self.tri_severity,
            "published": self.published,
            "modified": self.modified,
            "cwe": self.cwe,
            "references": self.references,
            "reference_tags": self.reference_tags,
            "has_public_poc_ref": self.has_public_poc_ref,
            "match_evidence": self.matched_criteria,
            "match_confidence": self.match_confidence,
            "aliases": self.aliases,
            "sources": self.sources,
            "exploit_refs": self.exploit_refs,
            "regional_refs": self.regional_refs,
            "score_conflict": self.score_conflict,
            "mitre_attack": self.mitre_attack,
            "capec": self.capec,
            "epss_delta": self.epss_delta,
            "epss_spike": self.epss_spike,
            "vex_status": self.vex_status,
            "vex_justification": self.vex_justification,
            "vex_document": self.vex_document,
        }

    def as_dict(self) -> dict[str, Any]:
        payload = self.as_db_dict()
        payload.update(
            {
                "technology": self.technology_name,
                "vendor": self.vendor,
                "product": self.product,
                "version": self.version,
                "cpe": self.cpe,
                "nvd_cvss": self.nvd_cvss,
                "cna_cvss": self.cna_cvss,
            }
        )
        return payload


class CveLookupService:
    """Correlate fingerprint technologies with authoritative vulnerability data."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        cache: IntelCache | None = None,
        nvd: NVDClient | None = None,
        kev: KevClient | None = None,
        epss: EpssClient | None = None,
        regional: RegionalFeedService | None = None,
        cve_v5: CVEV5Client | None = None,
        circl: CIRCLClient | None = None,
        max_concurrency: int = 3,
    ) -> None:
        self.settings = settings or get_settings()
        self.cache = cache
        self.nvd = nvd or NVDClient(self.settings, cache=cache)
        self.kev = kev or KevClient(self.settings, cache=cache)
        self.epss = epss or EpssClient(
            self.settings,
            cache=cache,
            session_factory=cache.session_factory if cache is not None else None,
        )
        self.regional = regional or (
            RegionalFeedService(self.settings, cache=cache)
            if self.settings.regional_feeds_enabled
            else None
        )
        self.cve_v5 = cve_v5 or (
            CVEV5Client(self.settings, cache=cache)
            if self.settings.cve_services_enabled
            else None
        )
        self.circl = circl or (
            CIRCLClient(self.settings, cache=cache)
            if self.settings.circl_vulnerability_enabled
            else None
        )
        self._semaphore = asyncio.Semaphore(max_concurrency)

    async def close(self) -> None:
        await self.nvd.close()
        await self.kev.close()
        await self.epss.close()
        if self.regional is not None:
            await self.regional.close()
        if self.cve_v5 is not None:
            await self.cve_v5.close()
        if self.circl is not None:
            await self.circl.close()

    async def _registry_records(
        self, cve_ids: Sequence[str]
    ) -> tuple[dict[str, CVEV5Vulnerability], dict[str, CIRCLVulnerability]]:
        if not cve_ids:
            return {}, {}
        tasks: list[Any] = []
        if self.cve_v5 is not None:
            tasks.append(self.cve_v5.fetch_many(cve_ids))
        if self.circl is not None:
            tasks.append(self.circl.fetch_many(cve_ids))
        if not tasks:
            return {}, {}
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
        cve_v5_map: dict[str, CVEV5Vulnerability] = {}
        circl_map: dict[str, CIRCLVulnerability] = {}
        index = 0
        if self.cve_v5 is not None:
            result = outcomes[index]
            index += 1
            if isinstance(result, BaseException):
                logger.warning("CVE Services enrichment failed: %s", result)
            elif isinstance(result, dict):
                cve_v5_map = result
        if self.circl is not None:
            result = outcomes[index]
            if isinstance(result, BaseException):
                logger.warning("CIRCL EUVD enrichment failed: %s", result)
            elif isinstance(result, dict):
                circl_map = result
        return cve_v5_map, circl_map

    async def _lookup_tech(
        self,
        tech: TechnologyRef,
        *,
        limit: int | None = None,
    ) -> list[NVDVulnerability]:
        async with self._semaphore:
            try:
                limit_value = limit or self.settings.intel_max_cves_per_tech
                if not tech.version:
                    limit_value = min(
                        limit_value, self.settings.unversioned_nvd_limit
                    )
                return await self.nvd.find_vulnerabilities(
                    tech.vendor,
                    tech.product,
                    tech.version,
                    limit=limit_value,
                )
            except Exception as exc:  # noqa: BLE001 - one product must not abort the scan
                logger.warning(
                    "NVD lookup failed for %s/%s: %s", tech.vendor, tech.product, exc
                )
                return []

    async def enrich_technologies(
        self,
        technologies: Sequence[TechnologyRef],
        *,
        exposure: str | None = None,
    ) -> list[EnrichedVulnerability]:
        if not technologies:
            return []
        exposure = exposure or self.settings.exposure
        # Every service gets its own CVE association, even when it runs the same
        # vendor/product/version as another host.  NVD fetches are deduplicated
        # by the product-level cache/lock inside NVDClient.
        lookups = await asyncio.gather(
            *(self._lookup_tech(tech) for tech in technologies), return_exceptions=True
        )
        pairs: list[tuple[TechnologyRef, NVDVulnerability]] = []
        for tech, result in zip(technologies, lookups, strict=True):
            if isinstance(result, BaseException):
                logger.warning("NVD lookup error: %s", result)
                continue
            for vulnerability in result:
                pairs.append((tech, vulnerability))
        if not pairs:
            return []

        cve_ids = sorted({vulnerability.cve_id for _, vulnerability in pairs})
        registry_result, kev_result, epss_result = await asyncio.gather(
            self._registry_records(cve_ids),
            self.kev.sync(),
            self.epss.fetch_scores(cve_ids),
            return_exceptions=True,
        )
        if isinstance(registry_result, BaseException):
            logger.warning("CVE registry enrichment failed: %s", registry_result)
            cve_v5_map: dict[str, CVEV5Vulnerability] = {}
            circl_map: dict[str, CIRCLVulnerability] = {}
        else:
            cve_v5_map, circl_map = registry_result
        if isinstance(kev_result, BaseException):
            logger.warning("KEV sync failed; continuing without KEV flags: %s", kev_result)
        if isinstance(epss_result, BaseException):
            logger.warning("EPSS lookup failed; continuing without EPSS: %s", epss_result)
            epss_scores: dict[str, EpssScore] = {}
        else:
            epss_scores = epss_result

        enriched: list[EnrichedVulnerability] = []
        deduped: set[tuple[int | None, str]] = set()
        for tech, vulnerability in pairs:
            key = (tech.id, vulnerability.cve_id)
            if key in deduped:
                continue
            deduped.add(key)
            epss = epss_scores.get(vulnerability.cve_id)
            kev_entry = self.kev.get_entry(vulnerability.cve_id)
            is_kev = kev_entry is not None
            unversioned = not bool(tech.version)
            if unversioned and not (
                _is_recent(vulnerability.published)
                or (kev_entry is not None and _is_recent(kev_entry.date_added))
            ):
                continue
            epss_value = epss.epss if epss else None
            cve_v5_record = cve_v5_map.get(vulnerability.cve_id)
            circl_record = circl_map.get(vulnerability.cve_id)
            description = (
                (cve_v5_record.description if cve_v5_record else "")
                or vulnerability.description
            )
            cvss_score = (
                vulnerability.cvss_score
                if vulnerability.cvss_score is not None
                else (cve_v5_record.cvss_score if cve_v5_record else None)
            )
            cvss_vector = vulnerability.cvss_vector or (
                cve_v5_record.cvss_vector if cve_v5_record else None
            )
            cna_cvss = (
                cve_v5_record.cvss_score
                if cve_v5_record is not None and cve_v5_record.cvss_score is not None
                else vulnerability.cna_cvss
            )
            cwe = list(
                dict.fromkeys(
                    [
                        *vulnerability.cwe,
                        *(cve_v5_record.cwe if cve_v5_record else []),
                        *(circl_record.cwe if circl_record else []),
                    ]
                )
            )
            references = list(
                dict.fromkeys(
                    [
                        *vulnerability.references,
                        *(cve_v5_record.references if cve_v5_record else []),
                        *(circl_record.references if circl_record else []),
                    ]
                )
            )
            aliases = list(
                dict.fromkeys(
                    [
                        vulnerability.cve_id,
                        *(cve_v5_record.aliases if cve_v5_record else []),
                        *(circl_record.aliases if circl_record else []),
                    ]
                )
            )
            sources = list(
                dict.fromkeys(
                    [
                        "NVD",
                        *(cve_v5_record.sources if cve_v5_record else []),
                        *(circl_record.sources if circl_record else []),
                    ]
                )
            )
            tri = compute_tri(
                cvss_score,
                epss_value,
                is_kev,
                exposure=exposure if exposure in {"external", "internal"} else "external",
                epss_spike=bool(epss and epss.spike),
            )
            if unversioned:
                tri = round(
                    min(tri * self.settings.unversioned_risk_multiplier, 10.0), 2
                )
            severity = cvss_severity(cvss_score)
            if severity == "none" and vulnerability.cvss_severity not in {"", "none"}:
                severity = vulnerability.cvss_severity
            matched_criteria = [
                match.as_dict()
                for match in vulnerability.cpe_matches
                if match_applies(
                    match,
                    tech.version,
                    vendor=tech.vendor,
                    product=tech.product,
                )
            ][:5]
            enriched.append(
                EnrichedVulnerability(
                    cve_id=vulnerability.cve_id,
                    technology_id=tech.id,
                    technology_name=tech.name,
                    vendor=tech.vendor,
                    product=tech.product,
                    version=tech.version,
                    cpe=tech.cpe or make_cpe(tech.vendor, tech.product, tech.version),
                    description=description,
                    cvss_score=cvss_score,
                    cvss_vector=cvss_vector,
                    cvss_severity=severity,
                    nvd_cvss=vulnerability.nvd_cvss,
                    cna_cvss=cna_cvss,
                    published=vulnerability.published
                    or (cve_v5_record.published if cve_v5_record else None),
                    modified=vulnerability.last_modified
                    or (cve_v5_record.modified if cve_v5_record else None),
                    epss=epss_value,
                    epss_percentile=epss.percentile if epss else None,
                    epss_delta=epss.delta if epss else None,
                    epss_spike=bool(epss and epss.spike),
                    kev=is_kev,
                    kev_due_date=kev_entry.due_date if kev_entry else None,
                    kev_required_action=kev_entry.required_action if kev_entry else None,
                    tri=tri,
                    tri_severity=severity_for(tri),
                    cwe=cwe,
                    references=references,
                    reference_tags=vulnerability.reference_tags,
                    has_public_poc_ref=vulnerability.has_public_poc_ref,
                    matched_criteria=matched_criteria,
                    match_confidence="unversioned" if unversioned else "confirmed",
                    aliases=aliases,
                    sources=sources,
                )
            )
        if enriched:
            regional_map = (
                await self.regional.enrich_many(
                    [item.cve_id for item in enriched],
                    {item.cve_id: item.references for item in enriched},
                )
                if self.regional is not None
                else {}
            )
            for item in enriched:
                regional = regional_map.get(item.cve_id, {})
                payload = enrich_item(
                    item.as_dict(),
                    regional_refs=regional.get("regional_refs") or [],
                    exploit_refs=regional.get("exploit_refs") or [],
                )
                item.regional_refs = payload.get("regional_refs") or []
                item.exploit_refs = payload.get("exploit_refs") or []
                item.aliases = payload.get("aliases") or []
                item.sources = payload.get("sources") or item.sources
                item.score_conflict = payload.get("score_conflict") or {}
                item.mitre_attack = payload.get("mitre_attack") or []
                item.capec = payload.get("capec") or []
                item.nvd_cvss = payload.get("nvd_cvss", item.nvd_cvss)
                item.cna_cvss = payload.get("cna_cvss", item.cna_cvss)
                if item.cna_cvss is None and regional.get("cna_cvss") is not None:
                    item.cna_cvss = regional["cna_cvss"]
        enriched.sort(key=lambda item: (item.kev, item.tri, item.cve_id), reverse=True)
        return enriched

    async def lookup_technologies(
        self,
        technologies: Sequence[TechnologyRef],
        *,
        exposure: str | None = None,
    ) -> list[EnrichedVulnerability]:
        return await self.enrich_technologies(technologies, exposure=exposure)

    async def lookup_cpe(
        self,
        cpe: str,
        *,
        technology_id: int | None = None,
        name: str = "",
        version: str | None = None,
        exposure: str | None = None,
    ) -> list[EnrichedVulnerability]:
        from twilight.intel.nvd import parse_cpe

        parsed = parse_cpe(cpe)
        if parsed is None:
            raise ValueError(f"invalid CPE 2.3 name: {cpe}")
        cpe_version = version or parsed["version"]
        if cpe_version in {"*", "-"}:
            cpe_version = None
        tech = TechnologyRef(
            id=technology_id,
            name=name or parsed["product"],
            vendor=parsed["vendor"],
            product=parsed["product"],
            version=cpe_version,
            cpe=cpe,
        )
        return await self.enrich_technologies([tech], exposure=exposure)


CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
GHSA_PATTERN = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$", re.IGNORECASE)
CWE_PATTERN = re.compile(r"^CWE-\d+$", re.IGNORECASE)
PRODUCT_VERSION_PATTERN = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._+-]*)\s+(?:v)?(?P<version>\d[\w.+-]*)\s*$"
)


def _stats_for_items(items: Sequence[dict[str, Any]]) -> dict[str, Any]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0}
    for item in items:
        severity = str(item.get("severity") or "none").lower()
        counts[severity] = counts.get(severity, 0) + 1
    return {
        "total": len(items),
        **counts,
        "kev": sum(1 for item in items if item.get("kev")),
        "public_poc": sum(1 for item in items if item.get("has_public_poc_ref")),
        "max_tri": round(max((float(item.get("tri") or 0) for item in items), default=0.0), 2),
    }


def _version_key(value: str) -> tuple[int, Any]:
    text = str(value or "").strip()
    if text[:1].isdigit() or (text[:1] in {"v", "V"} and text[1:2].isdigit()):
        try:
            if Version is not None:
                return (1, Version(text.lstrip("vV")))
        except (InvalidVersion, ValueError):
            pass
    return (0, text.lower())


def _recommended_version(versions: Sequence[str]) -> str:
    unique = [str(item).strip() for item in versions if str(item).strip()]
    if not unique:
        return ""
    return sorted(dict.fromkeys(unique), key=_version_key)[-1]


def build_remediation_matrix(
    items: Sequence[Mapping[str, Any]],
    *,
    limit: int = 8,
) -> list[dict[str, Any]]:
    """Group findings by CPE/package and estimate TRI removed by patching.

    ``patched_versions`` comes from OSV/GHSA records.  A group can include a
    CVE without a known fix; those CVEs remain in ``advisory_required`` and are
    not counted in the estimated reduction.
    """

    groups: dict[str, dict[str, Any]] = {}
    for item in items:
        cve_id = str(item.get("cve_id") or item.get("id") or "").upper()
        if not cve_id:
            continue
        tri = float(item.get("tri") or 0)
        patched = [
            str(value)
            for value in (item.get("patched_versions") or item.get("fixed_versions") or [])
            if str(value).strip()
        ]
        candidates: list[dict[str, Any]] = []
        for affected in item.get("affected") or []:
            if not isinstance(affected, Mapping):
                continue
            package = str(affected.get("package") or "").strip()
            ecosystem = str(affected.get("ecosystem") or "").strip()
            cpe = str(affected.get("cpe") or affected.get("criteria") or "").strip()
            if package:
                candidates.append(
                    {
                        "key": f"pkg:{ecosystem.lower()}:{package.lower()}",
                        "product": package,
                        "cpe": "",
                        "ecosystem": ecosystem,
                    }
                )
                continue
            parsed = parse_cpe(cpe) if cpe else None
            if parsed:
                product_key = f"cpe:{parsed['vendor'].lower()}:{parsed['product'].lower()}"
                candidates.append(
                    {
                        "key": product_key,
                        "product": f"{parsed['vendor']}:{parsed['product']}",
                        "cpe": cpe,
                        "ecosystem": "",
                    }
                )
        if not candidates:
            package = str(item.get("package") or "").strip()
            ecosystem = str(item.get("ecosystem") or "").strip()
            if package:
                candidates.append(
                    {
                        "key": f"pkg:{ecosystem.lower()}:{package.lower()}",
                        "product": package,
                        "cpe": "",
                        "ecosystem": ecosystem,
                    }
                )
        if not candidates:
            vendor = str(item.get("vendor") or "").strip()
            product = str(item.get("product") or "").strip()
            cpe = str(item.get("cpe") or "").strip()
            parsed = parse_cpe(cpe) if cpe else None
            if parsed:
                vendor = vendor or parsed["vendor"]
                product = product or parsed["product"]
            if product:
                candidates.append(
                    {
                        "key": f"product:{vendor.lower()}:{product.lower()}",
                        "product": f"{vendor}:{product}" if vendor else product,
                        "cpe": cpe,
                        "ecosystem": "",
                    }
                )
        for candidate in candidates:
            group = groups.setdefault(
                candidate["key"],
                {
                    "product": candidate["product"],
                    "cpe": candidate["cpe"],
                    "ecosystem": candidate["ecosystem"],
                    "cves": {},
                    "patched_versions": [],
                    "kev": False,
                },
            )
            if not group.get("cpe") and candidate.get("cpe"):
                group["cpe"] = candidate["cpe"]
            if not group.get("ecosystem") and candidate.get("ecosystem"):
                group["ecosystem"] = candidate["ecosystem"]
            group["cves"].setdefault(
                cve_id,
                {"tri": tri, "patched": bool(patched), "kev": bool(item.get("kev"))},
            )
            group["kev"] = bool(group["kev"] or item.get("kev"))
            for version in patched:
                if version not in group["patched_versions"]:
                    group["patched_versions"].append(version)

    actions: list[dict[str, Any]] = []
    for group in groups.values():
        cves = group["cves"]
        patched_cves = [cve for cve, data in cves.items() if data["patched"]]
        unpatched_cves = [cve for cve, data in cves.items() if not data["patched"]]
        tri_reduction = sum(cves[cve]["tri"] for cve in patched_cves)
        unpatched_tri = sum(cves[cve]["tri"] for cve in unpatched_cves)
        if not patched_cves and not unpatched_cves:
            continue
        actions.append(
            {
                "product": group["product"],
                "cpe": group["cpe"],
                "ecosystem": group["ecosystem"],
                "cve_ids": sorted(cves),
                "cve_count": len(cves),
                "kev_count": sum(1 for data in cves.values() if data["kev"]),
                "max_tri": round(
                    max((float(data["tri"]) for data in cves.values()), default=0.0), 2
                ),
                "tri_reduction": round(tri_reduction, 2),
                "unpatched_tri": round(unpatched_tri, 2),
                "patched_cve_ids": sorted(patched_cves),
                "unpatched_cve_ids": sorted(unpatched_cves),
                "patched_versions": group["patched_versions"],
                "recommended_version": _recommended_version(group["patched_versions"]),
                "advisory_required": bool(unpatched_cves),
            }
        )
    actions.sort(
        key=lambda item: (
            float(item["tri_reduction"]),
            float(item["max_tri"]),
            -int(item["cve_count"]),
        ),
        reverse=True,
    )
    return actions[: max(1, limit)]


def _nvd_item(vulnerability: NVDVulnerability) -> dict[str, Any]:
    return {
        "id": vulnerability.cve_id,
        "cve_id": vulnerability.cve_id,
        "aliases": [vulnerability.cve_id],
        "description": vulnerability.description,
        "cvss_score": vulnerability.cvss_score,
        "cvss_vector": vulnerability.cvss_vector,
        "nvd_cvss": vulnerability.nvd_cvss,
        "cna_cvss": vulnerability.cna_cvss,
        "match_confidence": vulnerability.match_confidence,
        "severity": vulnerability.cvss_severity or "none",
        "cwe": vulnerability.cwe,
        "references": vulnerability.references,
        "reference_tags": vulnerability.reference_tags,
        "has_public_poc_ref": vulnerability.has_public_poc_ref,
        "affected": [
            {"cpe": match.criteria, **match.as_dict()}
            for match in vulnerability.cpe_matches[:10]
        ],
        "published": vulnerability.published,
        "modified": vulnerability.last_modified,
        "source": "NVD",
        "sources": ["NVD"],
        "patched_versions": [],
    }


def _osv_item(vulnerability: OSVVulnerability) -> dict[str, Any]:
    return {
        **vulnerability.as_dict(),
        "description": vulnerability.details or vulnerability.summary,
        "aliases": list(dict.fromkeys(vulnerability.aliases)),
        "severity": vulnerability.severity,
        "affected": [
            {
                "package": entry.get("package", ""),
                "ecosystem": entry.get("ecosystem", ""),
                "version": "",
                "cpe": "",
            }
            for entry in vulnerability.affected
        ],
        "patched_versions": vulnerability.fixed_versions,
        "source": "OSV",
        "sources": ["OSV"],
    }


def _ghsa_item(vulnerability: GHSAAVulnerability) -> dict[str, Any]:
    return {
        **vulnerability.as_dict(),
        "severity": vulnerability.severity,
        "affected": vulnerability.affected,
        "patched_versions": vulnerability.patched_versions,
        "source": "GHSA",
        "sources": ["GHSA"],
    }


def _cve_v5_item(vulnerability: CVEV5Vulnerability) -> dict[str, Any]:
    payload = vulnerability.as_dict()
    payload["source"] = "CVE Services"
    return payload


def _circl_item(vulnerability: CIRCLVulnerability) -> dict[str, Any]:
    payload = vulnerability.as_dict()
    payload["source"] = "CIRCL EUVD"
    return payload


def _merge_finding(target: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    if not target:
        return dict(incoming)
    target["sources"] = sorted(
        set(target.get("sources") or []) | set(incoming.get("sources") or [])
    )
    target["aliases"] = sorted(
        set(target.get("aliases") or []) | set(incoming.get("aliases") or [])
    )
    if not target.get("description") and incoming.get("description"):
        target["description"] = incoming["description"]
    if not target.get("summary") and incoming.get("summary"):
        target["summary"] = incoming["summary"]
    for key in ("cwe", "references", "patched_versions", "fixed_versions"):
        merged = list(dict.fromkeys([*(target.get(key) or []), *(incoming.get(key) or [])]))
        target[key] = merged
    for key in ("euvd_ids", "gcve_ids"):
        target[key] = sorted(
            set(target.get(key) or []) | set(incoming.get(key) or [])
        )
    bulletins = {
        str(entry.get("id") or entry.get("url") or ""): dict(entry)
        for entry in [*(target.get("bulletins") or []), *(incoming.get("bulletins") or [])]
        if isinstance(entry, Mapping)
    }
    target["bulletins"] = list(bulletins.values())
    target["has_public_poc_ref"] = bool(
        target.get("has_public_poc_ref") or incoming.get("has_public_poc_ref")
    )
    target["kev"] = bool(target.get("kev") or incoming.get("kev"))
    target["epss_spike"] = bool(
        target.get("epss_spike") or incoming.get("epss_spike")
    )
    for key in ("nvd_cvss", "cna_cvss"):
        if target.get(key) is None and incoming.get(key) is not None:
            target[key] = incoming[key]
    if incoming.get("epss") is not None:
        target["epss"] = max(float(target.get("epss") or 0), float(incoming["epss"]))
    if incoming.get("epss_delta") is not None:
        target["epss_delta"] = max(
            float(target.get("epss_delta") or 0), float(incoming["epss_delta"])
        )
    if incoming.get("cvss_score") is not None:
        target["cvss_score"] = max(
            float(target.get("cvss_score") or 0), float(incoming["cvss_score"])
        )
    if incoming.get("tri") is not None:
        target["tri"] = max(float(target.get("tri") or 0), float(incoming["tri"]))
    if target.get("severity") in {None, "", "none"}:
        target["severity"] = incoming.get("severity") or "none"
    if not target.get("affected") and incoming.get("affected"):
        target["affected"] = incoming["affected"]
    if not target.get("reference_tags") and incoming.get("reference_tags"):
        target["reference_tags"] = incoming["reference_tags"]
    return target


class GlobalSearchService:
    """Merge local scan findings with live NVD, OSV, GHSA, KEV and EPSS."""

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
        regional: RegionalFeedService | None = None,
        cve_v5: CVEV5Client | None = None,
        circl: CIRCLClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.repository = repository
        self.cache = cache
        self.nvd = nvd or NVDClient(self.settings, cache=cache)
        self.osv = osv or OsvClient(self.settings, cache=cache)
        self.ghsa = ghsa or GhsaClient(self.settings, cache=cache)
        self.kev = kev or KevClient(self.settings, cache=cache)
        self.epss = epss or EpssClient(
            self.settings,
            cache=cache,
            session_factory=cache.session_factory if cache is not None else None,
        )
        self.regional = regional or (
            RegionalFeedService(self.settings, cache=cache)
            if self.settings.regional_feeds_enabled
            else None
        )
        self.cve_v5 = cve_v5 or (
            CVEV5Client(self.settings, cache=cache)
            if self.settings.cve_services_enabled
            else None
        )
        self.circl = circl or (
            CIRCLClient(self.settings, cache=cache)
            if self.settings.circl_vulnerability_enabled
            else None
        )

    async def close(self) -> None:
        await self.nvd.close()
        await self.osv.close()
        await self.ghsa.close()
        await self.kev.close()
        await self.epss.close()
        if self.regional is not None:
            await self.regional.close()
        if self.cve_v5 is not None:
            await self.cve_v5.close()
        if self.circl is not None:
            await self.circl.close()

    async def _local(
        self,
        query: str,
        severity: str | None,
        kev_only: bool,
        min_epss: float | None,
        limit: int,
    ) -> list[dict[str, Any]]:
        if self.repository is None:
            return []
        try:
            payload = await self.repository.search_cve_catalog(
                query=query or None,
                severities=[part.strip().lower() for part in (severity or "").split(",") if part.strip()],
                kev_only=kev_only,
                min_epss=min_epss,
                limit=min(max(limit, 1), 500),
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("local global-search failed: %s", exc)
            return []
        items = []
        for item in payload.get("items") or []:
            row = dict(item)
            row.setdefault("id", row.get("cve_id"))
            row.setdefault("aliases", [row.get("cve_id")])
            row.setdefault("sources", ["LOCAL DB"])
            row.setdefault("source", "LOCAL DB")
            items.append(row)
        return items

    async def _collect_live(
        self, query: str, *, limit: int
    ) -> tuple[list[dict[str, Any]], list[str]]:
        errors: list[str] = []
        value = str(query or "").strip()
        if not value:
            return [], errors
        product_match = PRODUCT_VERSION_PATTERN.match(value)
        product_name = product_match.group("name") if product_match else ""
        product_version = product_match.group("version") if product_match else None
        cpe = value if value.startswith("cpe:2.3:") else ""

        nvd_task: Any = None
        osv_task: Any = None
        ghsa_task: Any = None
        cve_v5_task: Any = None
        circl_task: Any = None
        if CVE_PATTERN.match(value):
            nvd_task = self.nvd.fetch_cve(value)
            ghsa_task = self.ghsa.search_cve(value)
            osv_task = self.osv.get_vulnerability(value)
            if self.cve_v5 is not None:
                cve_v5_task = self.cve_v5.fetch(value)
            if self.circl is not None:
                circl_task = self.circl.fetch(value)
        elif GHSA_PATTERN.match(value):
            ghsa_task = self.ghsa.get_advisory(value)
            osv_task = self.osv.get_vulnerability(value)
        elif CWE_PATTERN.match(value):
            nvd_task = self.nvd.search_cwe(value, limit=limit)
        elif cpe:
            parsed = parse_cpe(cpe)
            if parsed:
                cpe_version = parsed["version"]
                if cpe_version in {"*", "-"}:
                    cpe_version = None
                nvd_task = self.nvd.lookup_cpe(cpe, version=cpe_version, limit=limit)
                osv_task = self.osv.query_package(
                    parsed["product"], cpe_version
                )
        elif product_name:
            nvd_task = self.nvd.search_keyword(value)
            osv_task = self.osv.query_package(product_name, product_version)
            ghsa_task = self.ghsa.search(value)
        else:
            nvd_task = self.nvd.search_keyword(value)
            osv_task = self.osv.query_package(value.split()[0])
            ghsa_task = self.ghsa.search(value)

        tasks = [
            task
            for task in (nvd_task, osv_task, ghsa_task, cve_v5_task, circl_task)
            if task is not None
        ]
        if not tasks:
            return [], errors
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
        nvd_rows: list[NVDVulnerability] = []
        osv_rows: list[OSVVulnerability] = []
        ghsa_rows: list[GHSAAVulnerability] = []
        cve_v5_rows: list[CVEV5Vulnerability] = []
        circl_rows: list[CIRCLVulnerability] = []
        for outcome in outcomes:
            if isinstance(outcome, BaseException):
                errors.append(f"{type(outcome).__name__}: {outcome}")
            elif isinstance(outcome, list):
                if outcome and isinstance(outcome[0], NVDVulnerability):
                    nvd_rows.extend(outcome)
                elif outcome and isinstance(outcome[0], OSVVulnerability):
                    osv_rows.extend(outcome)
                elif outcome and isinstance(outcome[0], GHSAAVulnerability):
                    ghsa_rows.extend(outcome)
            elif isinstance(outcome, NVDVulnerability):
                nvd_rows.append(outcome)
            elif isinstance(outcome, OSVVulnerability):
                osv_rows.append(outcome)
            elif isinstance(outcome, GHSAAVulnerability):
                ghsa_rows.append(outcome)
            elif isinstance(outcome, CVEV5Vulnerability):
                cve_v5_rows.append(outcome)
            elif isinstance(outcome, CIRCLVulnerability):
                circl_rows.append(outcome)

        cve_ids = sorted(
            {
                *(row.cve_id for row in nvd_rows),
                *(row.cve_id for row in osv_rows if row.cve_id),
                *(row.cve_id for row in ghsa_rows if row.cve_id),
                *(row.cve_id for row in cve_v5_rows),
                *(row.cve_id for row in circl_rows if row.cve_id),
            }
        )
        kev_scores: dict[str, Any] = {}
        epss_scores: dict[str, EpssScore] = {}
        if cve_ids:
            try:
                await self.kev.sync()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"KEV: {type(exc).__name__}: {exc}")
            try:
                epss_scores = await self.epss.fetch_scores(cve_ids)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"EPSS: {type(exc).__name__}: {exc}")
            kev_scores = {
                cve_id: self.kev.get_entry(cve_id)
                for cve_id in cve_ids
                if self.kev.get_entry(cve_id) is not None
            }

        items: list[dict[str, Any]] = []
        for row in nvd_rows:
            items.append(_nvd_item(row))
        for row in osv_rows:
            items.append(_osv_item(row))
        for row in ghsa_rows:
            items.append(_ghsa_item(row))
        for row in cve_v5_rows:
            items.append(_cve_v5_item(row))
        for row in circl_rows:
            items.append(_circl_item(row))
        for item in items:
            cve_id = str(item.get("cve_id") or "").upper()
            kev_entry = kev_scores.get(cve_id)
            epss = epss_scores.get(cve_id)
            item["kev"] = kev_entry is not None
            item["kev_due_date"] = kev_entry.due_date if kev_entry else None
            item["kev_required_action"] = kev_entry.required_action if kev_entry else None
            item["epss"] = epss.epss if epss else None
            item["epss_percentile"] = epss.percentile if epss else None
            item["epss_delta"] = epss.delta if epss else None
            item["epss_spike"] = bool(epss and epss.spike)
            item["tri"] = compute_tri(
                item.get("cvss_score"),
                item.get("epss"),
                bool(item.get("kev")),
                exposure=self.settings.exposure,
                epss_spike=bool(epss and epss.spike),
            )
            item["severity"] = severity_for(float(item["tri"])) if item.get("tri") else item.get("severity", "none")
        return items[: limit * 3], errors

    async def _enrich_with_registries(
        self, items: list[dict[str, Any]], *, limit: int = 20
    ) -> list[dict[str, Any]]:
        if not items or (self.cve_v5 is None and self.circl is None):
            return items
        cve_ids = sorted(
            {
                str(item.get("cve_id") or "").upper()
                for item in items[:limit]
                if str(item.get("cve_id") or "").upper().startswith("CVE-")
            }
        )
        if not cve_ids:
            return items
        tasks: list[Any] = []
        if self.cve_v5 is not None:
            tasks.append(self.cve_v5.fetch_many(cve_ids))
        if self.circl is not None:
            tasks.append(self.circl.fetch_many(cve_ids))
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)
        cve_v5_map: dict[str, CVEV5Vulnerability] = {}
        circl_map: dict[str, CIRCLVulnerability] = {}
        index = 0
        if self.cve_v5 is not None:
            result = outcomes[index]
            index += 1
            if isinstance(result, dict):
                cve_v5_map = result
        if self.circl is not None:
            result = outcomes[index]
            if isinstance(result, dict):
                circl_map = result
        for index, item in enumerate(items[:limit]):
            cve_id = str(item.get("cve_id") or "").upper()
            if cve_id in cve_v5_map:
                item = _merge_finding(item, _cve_v5_item(cve_v5_map[cve_id]))
            if cve_id in circl_map:
                item = _merge_finding(item, _circl_item(circl_map[cve_id]))
            item["tri"] = compute_tri(
                item.get("cvss_score"),
                item.get("epss"),
                bool(item.get("kev")),
                exposure=(
                    self.settings.exposure
                    if self.settings.exposure in {"external", "internal"}
                    else "external"
                ),
                epss_spike=bool(item.get("epss_spike")),
            )
            item["severity"] = severity_for(float(item["tri"]))
            items[index] = item
        return items

    async def search(
        self,
        query: str,
        *,
        severity: str | None = None,
        kev_only: bool = False,
        min_epss: float | None = None,
        live: bool = True,
        limit: int = 50,
    ) -> dict[str, Any]:
        value = str(query or "").strip()
        errors: list[str] = []
        local_items = await self._local(value, severity, kev_only, min_epss, limit)
        live_items: list[dict[str, Any]] = []
        if live and value:
            live_items, errors = await self._collect_live(value, limit=limit)
        merged: dict[str, dict[str, Any]] = {}
        for item in [*live_items, *local_items]:
            key = str(
                item.get("cve_id")
                or item.get("id")
                or item.get("ghsa_id")
                or item.get("cve")
                or ""
            ).upper()
            if not key:
                continue
            merged[key] = _merge_finding(merged.get(key, {}), item)
        severity_set = {part.strip().lower() for part in (severity or "").split(",") if part.strip()}
        items = []
        for item in merged.values():
            severity_value = str(item.get("severity") or "none").lower()
            if severity_set and severity_value not in severity_set:
                continue
            if kev_only and not item.get("kev"):
                continue
            if min_epss is not None and float(item.get("epss") or 0) < min_epss:
                continue
            items.append(item)
        items.sort(
            key=lambda item: (
                bool(item.get("kev")),
                float(item.get("tri") or 0),
                float(item.get("epss") or 0),
                str(item.get("cve_id") or item.get("id") or ""),
            ),
            reverse=True,
        )
        items = items[:limit]
        if not CVE_PATTERN.match(value):
            items = await self._enrich_with_registries(items, limit=20)
        if self.regional is not None and items:
            regional_map = await self.regional.enrich_many(
                [str(item.get("cve_id") or "") for item in items],
                {
                    str(item.get("cve_id") or ""): item.get("references") or []
                    for item in items
                },
            )
            enriched_items: list[dict[str, Any]] = []
            for item in items:
                regional = regional_map.get(str(item.get("cve_id") or "").upper(), {})
                payload = enrich_item(
                    item,
                    regional_refs=regional.get("regional_refs") or [],
                    exploit_refs=regional.get("exploit_refs") or [],
                )
                if payload.get("cna_cvss") is None and regional.get("cna_cvss") is not None:
                    payload["cna_cvss"] = regional["cna_cvss"]
                enriched_items.append(payload)
            items = enriched_items
        elif items:
            items = [enrich_item(item) for item in items]
        sources: dict[str, int] = {}
        for item in items:
            for source in item.get("sources") or [item.get("source") or "unknown"]:
                sources[str(source)] = sources.get(str(source), 0) + 1
        return {
            "query": value,
            "items": items,
            "total": len(items),
            "stats": _stats_for_items(items),
            "remediation": build_remediation_matrix(items),
            "sources": sources,
            "live": bool(live),
            "errors": errors,
        }


async def global_search(
    query: str,
    *,
    severity: str | None = None,
    kev_only: bool = False,
    min_epss: float | None = None,
    live: bool = True,
    limit: int = 50,
    settings: Settings | None = None,
    repository: Any | None = None,
    service: GlobalSearchService | None = None,
) -> dict[str, Any]:
    """Convenience function used by the REST API and the CLI."""

    owned = service is None
    service = service or GlobalSearchService(
        settings,
        repository=repository,
        cache=None,
    )
    try:
        return await service.search(
            query,
            severity=severity,
            kev_only=kev_only,
            min_epss=min_epss,
            live=live,
            limit=limit,
        )
    finally:
        if owned:
            await service.close()


def summarize(enriched: Iterable[EnrichedVulnerability]) -> dict[str, Any]:
    items = list(enriched)
    return {
        "total": len({item.cve_id for item in items}),
        "records": len(items),
        "kev": len({item.cve_id for item in items if item.kev}),
        "max_tri": round(max((item.tri for item in items), default=0.0), 2),
        "critical": len(
            {item.cve_id for item in items if item.tri_severity == "critical"}
        ),
        "high": len({item.cve_id for item in items if item.tri_severity == "high"}),
    }


__all__ = [
    "CveLookupService",
    "EnrichedVulnerability",
    "TechnologyRef",
    "build_remediation_matrix",
    "summarize",
]
