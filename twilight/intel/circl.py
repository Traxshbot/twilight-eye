"""CIRCL Vulnerability-Lookup client (GCVE / EUVD).

The European aggregator exposes CVE records enriched with EUVD/GCVE
identifiers and related bulletins, plus a ``last`` feed of recently published
vulnerabilities.  Records are read-only metadata and never contain exploit code.
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

import httpx

from twilight.core.config import Settings, get_settings
from twilight.core.risk import cvss_severity
from twilight.intel.cache import IntelCache
from twilight.intel.cve_v5 import CVEV5Vulnerability, extract_metrics, parse_cve_v5

logger = logging.getLogger(__name__)

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
CVE_SEARCH_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
EUVD_RE = re.compile(r"\bEUVD-\d{4}-\d{4,7}\b", re.IGNORECASE)
GCVE_RE = re.compile(r"\bGCVE-[0-9A-Za-z]+(?:-[0-9A-Za-z]+)*\b", re.IGNORECASE)


class CIRCLError(RuntimeError):
    """Raised when the CIRCL Vulnerability-Lookup API is unusable."""


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _as_float(value: Any) -> float | None:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _dedupe(values: Iterable[Any]) -> list[str]:
    return list(dict.fromkeys(str(value).strip() for value in values if str(value).strip()))


@dataclass(slots=True)
class CIRCLVulnerability:
    cve_id: str = ""
    euvd_ids: list[str] = field(default_factory=list)
    gcve_ids: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    title: str = ""
    description: str = ""
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None
    cvss_severity: str = "none"
    published: str | None = None
    modified: str | None = None
    cwe: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    bulletins: list[dict[str, Any]] = field(default_factory=list)
    affected: list[dict[str, Any]] = field(default_factory=list)
    source: str = "CIRCL Vulnerability-Lookup"
    sources: list[str] = field(default_factory=lambda: ["CIRCL Vulnerability-Lookup"])

    @property
    def id(self) -> str:
        return self.cve_id or (self.euvd_ids[0] if self.euvd_ids else "")

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "cve_id": self.cve_id,
            "euvd_id": self.euvd_ids[0] if self.euvd_ids else None,
            "euvd_ids": self.euvd_ids,
            "gcve_ids": self.gcve_ids,
            "aliases": self.aliases,
            "title": self.title,
            "summary": self.title,
            "description": self.description,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "cvss_version": self.cvss_version,
            "cvss_severity": self.cvss_severity,
            "severity": self.cvss_severity,
            "nvd_cvss": None,
            "cna_cvss": self.cvss_score,
            "published": self.published,
            "modified": self.modified,
            "cwe": self.cwe,
            "references": self.references,
            "reference_tags": [],
            "bulletins": self.bulletins,
            "affected": self.affected,
            "source": self.source,
            "sources": self.sources,
            "patched_versions": [],
            "has_public_poc_ref": False,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CIRCLVulnerability:
        return cls(
            cve_id=str(data.get("cve_id") or "").upper(),
            euvd_ids=[str(item) for item in _as_list(data.get("euvd_ids"))],
            gcve_ids=[str(item) for item in _as_list(data.get("gcve_ids"))],
            aliases=[str(item) for item in _as_list(data.get("aliases"))],
            title=str(data.get("title") or data.get("summary") or ""),
            description=str(data.get("description") or ""),
            cvss_score=_as_float(data.get("cvss_score") or data.get("cna_cvss")),
            cvss_vector=str(data.get("cvss_vector") or "") or None,
            cvss_version=str(data.get("cvss_version") or "") or None,
            cvss_severity=str(data.get("cvss_severity") or data.get("severity") or "none"),
            published=str(data.get("published") or "") or None,
            modified=str(data.get("modified") or "") or None,
            cwe=[str(item) for item in _as_list(data.get("cwe"))],
            references=[str(item) for item in _as_list(data.get("references"))],
            bulletins=[
                dict(item)
                for item in _as_list(data.get("bulletins"))
                if isinstance(item, Mapping)
            ],
            affected=[
                dict(item)
                for item in _as_list(data.get("affected"))
                if isinstance(item, Mapping)
            ],
            sources=[str(item) for item in _as_list(data.get("sources"))]
            or ["CIRCL Vulnerability-Lookup"],
        )


def _payload(data: Mapping[str, Any]) -> Mapping[str, Any]:
    if "cveMetadata" not in data and "containers" not in data:
        nested = data.get("data")
        if isinstance(nested, Mapping):
            return nested
    return data


def _base_record(data: Mapping[str, Any]) -> CVEV5Vulnerability | None:
    if "cveMetadata" not in data and "containers" not in data:
        return None
    try:
        return parse_cve_v5(data)
    except Exception:  # noqa: BLE001 - CIRCL may return partial records
        return None


def _reference_urls(values: Any) -> list[str]:
    urls: list[str] = []
    for entry in _as_list(values):
        if isinstance(entry, Mapping):
            value = entry.get("url") or entry.get("link") or entry.get("href")
        else:
            value = entry
        if value:
            urls.append(str(value))
    return urls


def _bulletin_entries(values: Any) -> list[dict[str, Any]]:
    bulletins: list[dict[str, Any]] = []
    for entry in _as_list(values):
        if isinstance(entry, str):
            value = entry.strip()
            if not value:
                continue
            bulletin = {"id": "", "url": "", "title": "", "source": ""}
            if EUVD_RE.fullmatch(value) or GCVE_RE.fullmatch(value):
                bulletin["id"] = value.upper()
            elif value.startswith("http"):
                bulletin["url"] = value
            else:
                bulletin["id"] = value
            bulletins.append(bulletin)
            continue
        if not isinstance(entry, Mapping):
            continue
        identifier = (
            entry.get("id")
            or entry.get("advisory_id")
            or entry.get("identifier")
            or entry.get("reference")
            or entry.get("euvd")
            or entry.get("gcve")
            or ""
        )
        if isinstance(identifier, Mapping):
            identifier = identifier.get("id") or identifier.get("value") or ""
        bulletin = {
            "id": str(identifier or ""),
            "url": str(entry.get("url") or entry.get("link") or entry.get("href") or ""),
            "title": str(entry.get("title") or entry.get("name") or ""),
            "source": str(entry.get("source") or entry.get("vendor") or ""),
        }
        if any(bulletin.values()):
            bulletins.append(bulletin)
    return bulletins


def _metric_from_value(value: Any) -> tuple[float | None, str | None, str | None]:
    if isinstance(value, Mapping):
        nested = value.get("cvssData")
        if isinstance(nested, Mapping):
            value = nested
        score = _as_float(value.get("baseScore") or value.get("score"))
        vector = str(value.get("vectorString") or value.get("vector") or "") or None
        version = str(value.get("version") or "") or None
        return score, vector, version
    return _as_float(value), None, None


def _score_from_payload(data: Mapping[str, Any]) -> tuple[float | None, str | None, str | None]:
    for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvss", "cvss_score"):
        if key in data:
            score, vector, version = _metric_from_value(data[key])
            if score is not None:
                return score, vector, version
    score, vector, version, _severity = extract_metrics(_as_list(data.get("metrics")))
    return score, vector, version


def _generic_affected(data: Mapping[str, Any]) -> list[dict[str, Any]]:
    affected: list[dict[str, Any]] = []
    for entry in _as_list(data.get("affected")):
        if not isinstance(entry, Mapping):
            continue
        package = entry.get("package")
        package = package if isinstance(package, Mapping) else {}
        product = str(
            package.get("name")
            or entry.get("product")
            or entry.get("package")
            or ""
        )
        cpes: list[str] = []
        for cpe in _as_list(entry.get("cpes")):
            if isinstance(cpe, Mapping):
                value = cpe.get("cpe") or cpe.get("criteria")
            else:
                value = cpe
            if value:
                cpes.append(str(value))
        ranges: list[dict[str, Any]] = []
        for version_range in _as_list(entry.get("ranges")):
            if not isinstance(version_range, Mapping):
                continue
            for event in _as_list(version_range.get("events")):
                if isinstance(event, Mapping):
                    ranges.append(dict(event))
        versions = [
            {"version": str(version), "status": "affected"}
            for version in _as_list(entry.get("versions"))
            if str(version).strip()
        ]
        affected.append(
            {
                "vendor": str(entry.get("vendor") or ""),
                "product": product,
                "technology": product,
                "package": product,
                "package_name": product,
                "ecosystem": str(package.get("ecosystem") or ""),
                "cpe": cpes[0] if cpes else "",
                "cpes": cpes,
                "version": versions[0]["version"] if versions else "",
                "versions": versions,
                "version_ranges": ranges,
            }
        )
    return affected


def parse_circl(payload: Mapping[str, Any]) -> CIRCLVulnerability:
    data = _payload(payload)
    base = _base_record(data)
    excluded = {
        "related",
        "bulletins",
        "references",
        "advisories",
        "related_advisories",
        "affected",
        "containers",
    }
    direct = {
        key: value
        for key, value in data.items()
        if str(key).lower() not in excluded
    }
    serialized = repr(direct)
    euvd_ids = sorted(
        {match.upper() for match in EUVD_RE.findall(serialized)}
        | {
            str(data.get("euvd_id") or "").upper()
            for _ in [0]
            if str(data.get("euvd_id") or "").upper().startswith("EUVD-")
        }
    )
    gcve_ids = sorted(
        {match.upper() for match in GCVE_RE.findall(serialized)}
        | {
            str(item).upper()
            for item in _as_list(data.get("gcve_ids"))
            if str(item).upper().startswith("GCVE-")
        }
    )
    metadata = data.get("cveMetadata")
    metadata = metadata if isinstance(metadata, Mapping) else {}
    cve_id = str(
        (base.cve_id if base else "")
        or metadata.get("cveId")
        or data.get("cve_id")
        or data.get("cve")
        or data.get("id")
        or ""
    ).upper()
    aliases = _dedupe(
        [
            *(str(item) for item in _as_list(data.get("aliases"))),
            *([str(data.get("id"))] if data.get("id") else []),
            *(base.aliases if base else []),
        ]
    )
    if not CVE_RE.match(cve_id):
        cve_id = next(
            (alias for alias in aliases if CVE_RE.match(alias)),
            "",
        )
    if not cve_id:
        cve_candidates = sorted(
            {match.upper() for match in CVE_SEARCH_RE.findall(repr(data))}
        )
        cve_id = cve_candidates[0] if cve_candidates else ""
        aliases = _dedupe([*cve_candidates, *aliases])
    if cve_id:
        aliases = _dedupe([cve_id, *aliases])

    document = data.get("document")
    document = document if isinstance(document, Mapping) else {}
    notes = _as_list(document.get("notes"))
    note_text = " ".join(
        str(note.get("text") or "").strip()
        for note in notes
        if isinstance(note, Mapping)
        and str(note.get("category") or "") in {"summary", "details", "description"}
        and str(note.get("text") or "").strip()
    ).strip()
    title = str(
        (base.title if base else "")
        or data.get("title")
        or data.get("summary")
        or document.get("title")
        or ""
    ).strip()
    description = str(
        (base.description if base else "")
        or data.get("description")
        or data.get("details")
        or data.get("summary")
        or note_text
        or title
    ).strip()
    score, vector, version = _score_from_payload(data)
    if score is None and base is not None:
        score, vector, version = base.cvss_score, base.cvss_vector, base.cvss_version
    database_specific = data.get("database_specific")
    database_specific = (
        database_specific if isinstance(database_specific, Mapping) else {}
    )
    severity = str(
        data.get("severity")
        or database_specific.get("severity")
        or (base.cvss_severity if base else "")
        or cvss_severity(score)
    ).lower()
    if severity not in {"critical", "high", "medium", "low", "none"}:
        severity = cvss_severity(score)
    cwe = _dedupe(
        [
            *(base.cwe if base else []),
            *(str(item) for item in _as_list(data.get("cwe"))),
            *(str(item) for item in _as_list(data.get("cwes"))),
            *(str(item) for item in _as_list(database_specific.get("cwe_ids"))),
        ]
    )
    references = _dedupe(
        [
            *_reference_urls(data.get("references")),
            *_reference_urls(document.get("references")),
            *(base.references if base else []),
        ]
    )
    bulletin_values = [
        *_as_list(data.get("bulletins")),
        *_as_list(data.get("related")),
        *_as_list(data.get("advisories")),
        *_as_list(data.get("related_advisories")),
    ]
    tracking = document.get("tracking")
    if isinstance(tracking, Mapping) and tracking.get("id"):
        bulletin_values.append(
            {
                "id": str(tracking["id"]),
                "title": str(document.get("title") or ""),
                "source": "CIRCL CSAF",
            }
        )
    bulletins = _bulletin_entries(bulletin_values)
    known_bulletins = {str(item.get("id") or "").upper() for item in bulletins}
    for euvd_id in euvd_ids:
        if euvd_id not in known_bulletins:
            bulletins.append(
                {
                    "id": euvd_id,
                    "url": f"https://euvd.enisa.europa.eu/vulnerability/{euvd_id}",
                    "title": "EUVD vulnerability record",
                    "source": "EUVD",
                }
            )
    for gcve_id in gcve_ids:
        if gcve_id not in known_bulletins:
            bulletins.append(
                {
                    "id": gcve_id,
                    "url": "",
                    "title": "GCVE identifier",
                    "source": "GCVE",
                }
            )
    aliases = _dedupe(
        [
            cve_id,
            *euvd_ids,
            *gcve_ids,
            *aliases,
        ]
    )
    sources = ["CIRCL Vulnerability-Lookup"]
    if euvd_ids:
        sources.append("EUVD")
    if gcve_ids:
        sources.append("GCVE")
    return CIRCLVulnerability(
        cve_id=cve_id,
        euvd_ids=euvd_ids,
        gcve_ids=gcve_ids,
        aliases=aliases,
        title=title,
        description=description,
        cvss_score=score,
        cvss_vector=vector,
        cvss_version=version,
        cvss_severity=severity,
        published=str(
            (base.published if base else "")
            or metadata.get("datePublished")
            or data.get("published")
            or ""
        ) or None,
        modified=str(
            (base.modified if base else "")
            or metadata.get("dateUpdated")
            or data.get("modified")
            or ""
        ) or None,
        cwe=cwe,
        references=references,
        bulletins=bulletins,
        affected=(
            [entry.as_dict() for entry in base.affected]
            if base is not None and base.affected
            else _generic_affected(data)
        ),
        sources=sources,
    )


def _last_rows(payload: Any) -> list[Mapping[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, Mapping)]
    if isinstance(payload, Mapping):
        for key in ("data", "items", "results", "vulnerabilities"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, Mapping)]
        if "cveMetadata" in payload or "id" in payload:
            return [payload]
    return []


class CIRCLClient:
    """Client for CIRCL Vulnerability-Lookup (EUVD / GCVE)."""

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

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.circl_vulnerability_timeout),
                headers={
                    "User-Agent": self.settings.user_agent,
                    "Accept": "application/json",
                },
                follow_redirects=True,
                trust_env=False,
            )
            self._owns_client = True
        return self._client

    async def close(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None

    async def fetch(self, cve_id: str) -> CIRCLVulnerability | None:
        value = str(cve_id or "").strip().upper()
        if not CVE_RE.match(value):
            return None
        cache_key = f"circl:vl:cve:{value}"
        if self.cache is not None:
            cached = await self.cache.get_json(cache_key)
            if isinstance(cached, Mapping):
                try:
                    return CIRCLVulnerability.from_dict(cached)
                except (TypeError, ValueError):
                    logger.debug("ignoring corrupt CIRCL cache record for %s", value)
        client = await self._get_client()
        try:
            response = await client.get(
                f"{self.settings.circl_vulnerability_base.rstrip('/')}/cve/{value}"
            )
        except httpx.HTTPError as exc:
            raise CIRCLError(f"CIRCL request failed for {value}: {exc}") from exc
        if response.status_code == 404:
            return None
        if response.status_code >= 400:
            raise CIRCLError(f"CIRCL HTTP {response.status_code} for {value}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise CIRCLError(f"CIRCL returned invalid JSON for {value}") from exc
        if not isinstance(payload, Mapping):
            raise CIRCLError(f"CIRCL returned non-object JSON for {value}")
        vulnerability = parse_circl(payload)
        if not vulnerability.cve_id:
            vulnerability.cve_id = value
            vulnerability.aliases = _dedupe([value, *vulnerability.aliases])
        if self.cache is not None:
            await self.cache.set_json(
                cache_key,
                vulnerability.as_dict(),
                self.settings.circl_vulnerability_cache_ttl,
            )
        return vulnerability

    async def fetch_many(
        self, cve_ids: Sequence[str]
    ) -> dict[str, CIRCLVulnerability]:
        unique = sorted({str(cve).upper() for cve in cve_ids if CVE_RE.match(str(cve))})
        if not unique:
            return {}
        results = await asyncio.gather(
            *(self.fetch(cve_id) for cve_id in unique), return_exceptions=True
        )
        output: dict[str, CIRCLVulnerability] = {}
        for cve_id, result in zip(unique, results, strict=True):
            if isinstance(result, BaseException):
                logger.debug("CIRCL lookup failed for %s: %s", cve_id, result)
                continue
            if result is not None:
                output[cve_id] = result
        return output

    async def last(self, limit: int = 50) -> list[CIRCLVulnerability]:
        size = max(1, min(int(limit or 50), 200))
        cache_key = f"circl:vl:last:{size}"
        if self.cache is not None:
            cached = await self.cache.get_json(cache_key)
            if isinstance(cached, list):
                return [
                    CIRCLVulnerability.from_dict(item)
                    for item in cached
                    if isinstance(item, Mapping)
                ]
        client = await self._get_client()
        try:
            response = await client.get(
                f"{self.settings.circl_vulnerability_base.rstrip('/')}/last/{size}"
            )
        except httpx.HTTPError as exc:
            raise CIRCLError(f"CIRCL last feed failed: {exc}") from exc
        if response.status_code >= 400:
            raise CIRCLError(f"CIRCL last feed HTTP {response.status_code}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise CIRCLError("CIRCL last feed returned invalid JSON") from exc
        records = [parse_circl(item) for item in _last_rows(payload)]
        records = [
            record
            for record in records
            if record.cve_id or record.euvd_ids or record.aliases
        ]
        if self.cache is not None:
            await self.cache.set_json(
                cache_key,
                [record.as_dict() for record in records],
                self.settings.circl_vulnerability_last_ttl,
            )
        return records


__all__ = ["CIRCLClient", "CIRCLError", "CIRCLVulnerability", "parse_circl"]
