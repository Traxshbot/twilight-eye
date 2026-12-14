"""CVE JSON 5.0 records from the official CVE Services API.

The CVE Program publishes CNA-authored records before NVD finishes its
enrichment.  This client captures the vendor description, CVSS metrics,
affected products with exact version ranges, weaknesses and references.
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

logger = logging.getLogger(__name__)

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
CVSS_KEYS = {
    "cvssv4_0": "4.0",
    "cvssv3_1": "3.1",
    "cvssv3_0": "3.0",
    "cvssv2_0": "2.0",
}
CVSS_RANK = {"4.0": 4, "3.1": 3, "3.0": 2, "2.0": 1}


class CVEV5Error(RuntimeError):
    """Raised when the CVE Services API returns an unusable response."""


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
class CVEV5Version:
    version: str = ""
    status: str = "affected"
    version_type: str | None = None
    less_than: str | None = None
    less_than_or_equal: str | None = None
    changes: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "status": self.status,
            "version_type": self.version_type,
            "less_than": self.less_than,
            "less_than_or_equal": self.less_than_or_equal,
            "changes": self.changes,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CVEV5Version:
        return cls(
            version=str(data.get("version") or ""),
            status=str(data.get("status") or "affected"),
            version_type=str(data.get("version_type") or "") or None,
            less_than=str(data.get("less_than") or "") or None,
            less_than_or_equal=str(data.get("less_than_or_equal") or "") or None,
            changes=[
                dict(item)
                for item in _as_list(data.get("changes"))
                if isinstance(item, Mapping)
            ],
        )


@dataclass(slots=True)
class CVEV5Affected:
    vendor: str = ""
    product: str = ""
    package_name: str = ""
    collection_url: str = ""
    default_status: str = ""
    cpes: list[str] = field(default_factory=list)
    versions: list[CVEV5Version] = field(default_factory=list)

    @property
    def cpe(self) -> str:
        return self.cpes[0] if self.cpes else ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "vendor": self.vendor,
            "product": self.product,
            "technology": self.product,
            "package": self.package_name or self.product,
            "package_name": self.package_name,
            "collection_url": self.collection_url,
            "ecosystem": self.collection_url,
            "default_status": self.default_status,
            "status": self.default_status,
            "cpe": self.cpe,
            "cpes": self.cpes,
            "version": (
                self.versions[0].version
                if self.versions and self.versions[0].status == "affected"
                else ""
            ),
            "versions": [version.as_dict() for version in self.versions],
            "version_ranges": [
                version.as_dict()
                for version in self.versions
                if version.less_than or version.less_than_or_equal
            ],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CVEV5Affected:
        return cls(
            vendor=str(data.get("vendor") or ""),
            product=str(data.get("product") or ""),
            package_name=str(data.get("package_name") or data.get("package") or ""),
            collection_url=str(data.get("collection_url") or data.get("ecosystem") or ""),
            default_status=str(data.get("default_status") or data.get("status") or ""),
            cpes=[str(item) for item in _as_list(data.get("cpes"))],
            versions=[
                CVEV5Version.from_dict(item)
                for item in _as_list(data.get("versions"))
                if isinstance(item, Mapping)
            ],
        )


@dataclass(slots=True)
class CVEV5Vulnerability:
    cve_id: str
    state: str = ""
    assigner: str = ""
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
    reference_tags: list[dict[str, Any]] = field(default_factory=list)
    affected: list[CVEV5Affected] = field(default_factory=list)
    source: str = "CVE Services"
    sources: list[str] = field(default_factory=lambda: ["CVE Services"])

    @property
    def aliases(self) -> list[str]:
        return [self.cve_id] if self.cve_id else []

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.cve_id,
            "cve_id": self.cve_id,
            "title": self.title,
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
            "reference_tags": self.reference_tags,
            "affected": [entry.as_dict() for entry in self.affected],
            "aliases": [self.cve_id],
            "state": self.state,
            "assigner": self.assigner,
            "source": self.source,
            "sources": self.sources,
            "patched_versions": [],
            "has_public_poc_ref": False,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CVEV5Vulnerability:
        return cls(
            cve_id=str(data.get("cve_id") or data.get("id") or "").upper(),
            state=str(data.get("state") or ""),
            assigner=str(data.get("assigner") or ""),
            title=str(data.get("title") or ""),
            description=str(data.get("description") or ""),
            cvss_score=_as_float(data.get("cvss_score") or data.get("cna_cvss")),
            cvss_vector=str(data.get("cvss_vector") or "") or None,
            cvss_version=str(data.get("cvss_version") or "") or None,
            cvss_severity=str(data.get("cvss_severity") or data.get("severity") or "none"),
            published=str(data.get("published") or "") or None,
            modified=str(data.get("modified") or "") or None,
            cwe=[str(item) for item in _as_list(data.get("cwe"))],
            references=[str(item) for item in _as_list(data.get("references"))],
            reference_tags=[
                dict(item)
                for item in _as_list(data.get("reference_tags"))
                if isinstance(item, Mapping)
            ],
            affected=[
                CVEV5Affected.from_dict(item)
                for item in _as_list(data.get("affected"))
                if isinstance(item, Mapping)
            ],
            sources=[str(item) for item in _as_list(data.get("sources"))] or ["CVE Services"],
        )


def extract_metrics(
    metrics: Sequence[Any] | None,
) -> tuple[float | None, str | None, str | None, str]:
    """Return the highest CVSS metric (v4.0 > v3.1) from a metrics array."""

    best: tuple[int, float, str | None, str | None, str] | None = None
    for entry in metrics or []:
        if not isinstance(entry, Mapping):
            continue
        for key, value in entry.items():
            if not isinstance(value, Mapping):
                continue
            normalized = str(key).lower()
            version = CVSS_KEYS.get(normalized)
            if version is None:
                continue
            score = _as_float(value.get("baseScore"))
            if score is None:
                continue
            vector = str(value.get("vectorString") or "") or None
            severity = str(value.get("baseSeverity") or "").lower()
            if not severity:
                severity = cvss_severity(score)
            rank = CVSS_RANK.get(version, 0)
            if best is None or rank > best[0]:
                best = (rank, score, vector, version, severity)
    if best is None:
        return None, None, None, "none"
    return best[1], best[2], best[3], best[4]


def _description(containers: Mapping[str, Any], cna: Mapping[str, Any]) -> str:
    descriptions = _as_list(cna.get("descriptions"))
    for entry in descriptions:
        if isinstance(entry, Mapping) and str(entry.get("lang") or "").lower().startswith("en"):
            value = str(entry.get("value") or "").strip()
            if value:
                return value
    for entry in descriptions:
        if isinstance(entry, Mapping) and str(entry.get("value") or "").strip():
            return str(entry["value"]).strip()
    for adp in _as_list(containers.get("adp")):
        if not isinstance(adp, Mapping):
            continue
        for entry in _as_list(adp.get("descriptions")):
            if isinstance(entry, Mapping) and str(entry.get("value") or "").strip():
                return str(entry["value"]).strip()
    return ""


def _cwe(cna: Mapping[str, Any]) -> list[str]:
    values: list[str] = []
    for problem in _as_list(cna.get("problemTypes")):
        if not isinstance(problem, Mapping):
            continue
        for description in _as_list(problem.get("descriptions")):
            if not isinstance(description, Mapping):
                continue
            candidate = description.get("cweId") or description.get("description")
            if candidate and str(candidate).upper().startswith("CWE-"):
                values.append(str(candidate).upper())
    values.extend(
        str(item).upper()
        for item in _as_list(cna.get("cwe"))
        if str(item).upper().startswith("CWE-")
    )
    return _dedupe(values)


def _references(cna: Mapping[str, Any]) -> tuple[list[str], list[dict[str, Any]]]:
    urls: list[str] = []
    tags: list[dict[str, Any]] = []
    for entry in _as_list(cna.get("references")):
        if not isinstance(entry, Mapping):
            continue
        url = str(entry.get("url") or "").strip()
        if not url:
            continue
        urls.append(url)
        tags.append(
            {
                "url": url,
                "name": str(entry.get("name") or ""),
                "tags": [str(item) for item in _as_list(entry.get("tags"))],
            }
        )
    return _dedupe(urls), tags


def _affected(cna: Mapping[str, Any]) -> list[CVEV5Affected]:
    affected: list[CVEV5Affected] = []
    for entry in _as_list(cna.get("affected")):
        if not isinstance(entry, Mapping):
            continue
        cpes: list[str] = []
        for cpe in _as_list(entry.get("cpes")):
            if isinstance(cpe, Mapping):
                value = cpe.get("cpe") or cpe.get("criteria")
            else:
                value = cpe
            if value:
                cpes.append(str(value))
        versions: list[CVEV5Version] = []
        for version in _as_list(entry.get("versions")):
            if not isinstance(version, Mapping):
                continue
            versions.append(
                CVEV5Version(
                    version=str(version.get("version") or ""),
                    status=str(version.get("status") or "affected"),
                    version_type=str(version.get("versionType") or "") or None,
                    less_than=str(version.get("lessThan") or "") or None,
                    less_than_or_equal=str(version.get("lessThanOrEqual") or "") or None,
                    changes=[
                        dict(change)
                        for change in _as_list(version.get("changes"))
                        if isinstance(change, Mapping)
                    ],
                )
            )
        affected.append(
            CVEV5Affected(
                vendor=str(entry.get("vendor") or ""),
                product=str(entry.get("product") or ""),
                package_name=str(entry.get("packageName") or ""),
                collection_url=str(entry.get("collectionURL") or ""),
                default_status=str(entry.get("defaultStatus") or ""),
                cpes=cpes,
                versions=versions,
            )
        )
    return affected


def parse_cve_v5(payload: Mapping[str, Any], *, requested_id: str | None = None) -> CVEV5Vulnerability:
    data = payload
    if "containers" not in data and isinstance(data.get("data"), Mapping):
        data = data["data"]
    metadata = data.get("cveMetadata")
    if not isinstance(metadata, Mapping):
        metadata = {}
    containers = data.get("containers")
    if not isinstance(containers, Mapping):
        containers = {}
    cna = containers.get("cna")
    if not isinstance(cna, Mapping):
        cna = {}

    cve_id = str(metadata.get("cveId") or requested_id or "").upper()
    if not cve_id:
        raise CVEV5Error("CVE record has no cveMetadata.cveId")

    score, vector, version, severity = extract_metrics(_as_list(cna.get("metrics")))
    if score is None:
        for adp in _as_list(containers.get("adp")):
            if not isinstance(adp, Mapping):
                continue
            score, vector, version, severity = extract_metrics(_as_list(adp.get("metrics")))
            if score is not None:
                break

    references, reference_tags = _references(cna)
    provider = cna.get("providerMetadata")
    assigner = (
        str(provider.get("shortName") or provider.get("orgId") or "")
        if isinstance(provider, Mapping)
        else ""
    )
    return CVEV5Vulnerability(
        cve_id=cve_id,
        state=str(metadata.get("state") or ""),
        assigner=assigner or str(metadata.get("assignerShortName") or ""),
        title=str(cna.get("title") or ""),
        description=_description(containers, cna),
        cvss_score=score,
        cvss_vector=vector,
        cvss_version=version,
        cvss_severity=severity,
        published=str(metadata.get("datePublished") or "") or None,
        modified=str(metadata.get("dateUpdated") or metadata.get("dateReserved") or "") or None,
        cwe=_cwe(cna),
        references=references,
        reference_tags=reference_tags,
        affected=_affected(cna),
    )


class CVEV5Client:
    """Read-through client for the official CVE Services API."""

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
        self._semaphore = asyncio.Semaphore(max(2, min(self.settings.concurrency, 16)))

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.cve_services_timeout),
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

    async def fetch(self, cve_id: str) -> CVEV5Vulnerability | None:
        value = str(cve_id or "").strip().upper()
        if not CVE_RE.match(value):
            return None
        cache_key = f"cve5:{value}"
        if self.cache is not None:
            cached = await self.cache.get_json(cache_key)
            if isinstance(cached, Mapping):
                try:
                    return CVEV5Vulnerability.from_dict(cached)
                except (TypeError, ValueError):
                    logger.debug("ignoring corrupt CVE v5 cache record for %s", value)
        async with self._semaphore:
            client = await self._get_client()
            try:
                response = await client.get(
                    f"{self.settings.cve_services_base.rstrip('/')}/{value}"
                )
            except httpx.HTTPError as exc:
                raise CVEV5Error(f"CVE Services request failed for {value}: {exc}") from exc
        if response.status_code == 404:
            return None
        if response.status_code >= 400:
            raise CVEV5Error(
                f"CVE Services HTTP {response.status_code} for {value}"
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise CVEV5Error(f"CVE Services returned invalid JSON for {value}") from exc
        if not isinstance(payload, Mapping):
            raise CVEV5Error(f"CVE Services returned non-object JSON for {value}")
        vulnerability = parse_cve_v5(payload, requested_id=value)
        if self.cache is not None:
            await self.cache.set_json(
                cache_key,
                vulnerability.as_dict(),
                self.settings.cve_services_cache_ttl,
            )
        return vulnerability

    async def fetch_many(
        self, cve_ids: Sequence[str]
    ) -> dict[str, CVEV5Vulnerability]:
        unique = sorted({str(cve).upper() for cve in cve_ids if CVE_RE.match(str(cve))})
        if not unique:
            return {}
        results = await asyncio.gather(
            *(self.fetch(cve_id) for cve_id in unique), return_exceptions=True
        )
        output: dict[str, CVEV5Vulnerability] = {}
        for cve_id, result in zip(unique, results, strict=True):
            if isinstance(result, BaseException):
                logger.debug("CVE v5 lookup failed for %s: %s", cve_id, result)
                continue
            if result is not None:
                output[cve_id] = result
        return output


__all__ = [
    "CVEV5Affected",
    "CVEV5Client",
    "CVEV5Error",
    "CVEV5Version",
    "CVEV5Vulnerability",
    "extract_metrics",
    "parse_cve_v5",
]
