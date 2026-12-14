"""OSV.dev client for open-source package vulnerability intelligence."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from dataclasses import dataclass, field
from typing import Any, Mapping

import httpx

from twilight.core.config import Settings, get_settings
from twilight.intel.cache import IntelCache

logger = logging.getLogger(__name__)

OSV_ECOSYSTEMS: tuple[str, ...] = (
    "PyPI",
    "npm",
    "Go",
    "Maven",
    "crates.io",
    "Debian",
    "Alpine",
    "Linux",
)


@dataclass(slots=True)
class OSVVulnerability:
    id: str
    aliases: list[str] = field(default_factory=list)
    summary: str = ""
    details: str = ""
    published: str | None = None
    modified: str | None = None
    severity: str = "none"
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cwe: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    affected: list[dict[str, Any]] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    ecosystems: list[str] = field(default_factory=list)
    packages: list[str] = field(default_factory=list)
    source: str = "OSV"

    @property
    def cve_id(self) -> str | None:
        for alias in self.aliases:
            if alias.upper().startswith("CVE-"):
                return alias.upper()
        return self.id if self.id.upper().startswith("CVE-") else None

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "cve_id": self.cve_id,
            "aliases": self.aliases,
            "summary": self.summary,
            "description": self.details or self.summary,
            "published": self.published,
            "modified": self.modified,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "cwe": self.cwe,
            "references": self.references,
            "affected": self.affected,
            "fixed_versions": self.fixed_versions,
            "ecosystems": self.ecosystems,
            "packages": self.packages,
            "source": self.source,
        }


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _severity_from_score(score: float | None) -> str:
    if score is None:
        return "none"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def _severity_from_text(value: str) -> str:
    normalized = value.lower()
    for severity in ("critical", "high", "medium", "low"):
        if severity in normalized:
            return severity
    return "none"


def normalize_osv(payload: Mapping[str, Any], *, source: str = "OSV") -> OSVVulnerability:
    aliases = [str(item) for item in _as_list(payload.get("aliases"))]
    summary = str(payload.get("summary") or "")
    details = str(payload.get("details") or "")
    database_specific = payload.get("database_specific") or {}
    if not isinstance(database_specific, Mapping):
        database_specific = {}
    cwe = [
        str(item)
        for item in _as_list(database_specific.get("cwe_ids"))
        if str(item).startswith("CWE-")
    ]
    cvss_score: float | None = None
    cvss_vector: str | None = None
    severity = _severity_from_text(str(database_specific.get("severity") or ""))
    for entry in _as_list(payload.get("severity")):
        if not isinstance(entry, Mapping):
            continue
        score_value = entry.get("score")
        if isinstance(score_value, (int, float)):
            cvss_score = float(score_value)
        elif isinstance(score_value, str):
            # OSV normally stores a CVSS vector in this field.  A bare number
            # is accepted when a provider supplies one.
            try:
                cvss_score = float(score_value)
            except ValueError:
                cvss_vector = score_value
        if cvss_score is not None:
            severity = _severity_from_score(cvss_score)
            break
    if severity == "none":
        for entry in _as_list(payload.get("affected")):
            if isinstance(entry, Mapping):
                affected_specific = entry.get("database_specific") or {}
                if isinstance(affected_specific, Mapping):
                    severity = _severity_from_text(
                        str(affected_specific.get("severity") or "")
                    )
                    if severity != "none":
                        break
    references = [
        str(item.get("url"))
        for item in _as_list(payload.get("references"))
        if isinstance(item, Mapping) and item.get("url")
    ]
    affected: list[dict[str, Any]] = []
    fixed_versions: list[str] = []
    ecosystems: list[str] = []
    packages: list[str] = []
    for entry in _as_list(payload.get("affected")):
        if not isinstance(entry, Mapping):
            continue
        package = entry.get("package") or {}
        package_name = str(package.get("name") or "") if isinstance(package, Mapping) else ""
        ecosystem = str(package.get("ecosystem") or "") if isinstance(package, Mapping) else ""
        if package_name and package_name not in packages:
            packages.append(package_name)
        if ecosystem and ecosystem not in ecosystems:
            ecosystems.append(ecosystem)
        ranges = []
        for range_entry in _as_list(entry.get("ranges")):
            if not isinstance(range_entry, Mapping):
                continue
            events = [
                dict(event)
                for event in _as_list(range_entry.get("events"))
                if isinstance(event, Mapping)
            ]
            for event in events:
                fixed = event.get("fixed")
                if fixed and str(fixed) not in fixed_versions:
                    fixed_versions.append(str(fixed))
            ranges.append(
                {
                    "type": str(range_entry.get("type") or ""),
                    "events": events,
                }
            )
        affected.append(
            {
                "package": package_name,
                "ecosystem": ecosystem,
                "ranges": ranges,
                "versions": [str(item) for item in _as_list(entry.get("versions"))][:100],
            }
        )
    return OSVVulnerability(
        id=str(payload.get("id") or ""),
        aliases=aliases,
        summary=summary,
        details=details,
        published=str(payload.get("published") or "") or None,
        modified=str(payload.get("modified") or "") or None,
        severity=severity,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        cwe=cwe,
        references=references[:20],
        affected=affected,
        fixed_versions=fixed_versions,
        ecosystems=ecosystems,
        packages=packages,
        source=source,
    )


class OsvClient:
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
                timeout=httpx.Timeout(self.settings.live_search_timeout),
                headers={
                    "User-Agent": self.settings.user_agent,
                    "Accept": "application/json",
                    "Content-Type": "application/json",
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

    @staticmethod
    def _key(kind: str, value: str) -> str:
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:32]
        return f"osv:{kind}:{digest}"

    async def get_vulnerability(self, vuln_id: str) -> OSVVulnerability | None:
        value = str(vuln_id or "").strip()
        if not value:
            return None
        cache_key = self._key("vuln", value)
        if self.cache is not None:
            cached = await self.cache.get_json(cache_key)
            if isinstance(cached, dict):
                return normalize_osv(cached)
        client = await self._get_client()
        response = await client.get(
            f"{self.settings.osv_api_base.rstrip('/')}/vulns/{value}"
        )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            return None
        if self.cache is not None:
            await self.cache.set_json(
                cache_key, payload, self.settings.osv_cache_ttl
            )
        return normalize_osv(payload)

    async def query_package(
        self,
        name: str,
        version: str | None = None,
        ecosystem: str | None = None,
    ) -> list[OSVVulnerability]:
        package_name = str(name or "").strip()
        if not package_name:
            return []
        ecosystems = [ecosystem] if ecosystem else list(OSV_ECOSYSTEMS)
        cache_key = self._key(
            "query", f"{package_name}:{version or ''}:{','.join(ecosystems)}"
        )
        if self.cache is not None:
            cached = await self.cache.get_json(cache_key)
            if isinstance(cached, list):
                return [
                    normalize_osv(item)
                    for item in cached
                    if isinstance(item, dict)
                ]
        client = await self._get_client()
        tasks = []
        for eco in ecosystems:
            package: dict[str, Any] = {"name": package_name, "ecosystem": eco}
            body: dict[str, Any] = {"package": package}
            if version:
                body["version"] = version
            tasks.append(
                client.post(
                    f"{self.settings.osv_api_base.rstrip('/')}/query",
                    json=body,
                )
            )
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        results: dict[str, OSVVulnerability] = {}
        for response in responses:
            if isinstance(response, BaseException):
                continue
            if response.status_code == 404:
                continue
            if response.status_code != 200:
                logger.warning("OSV query returned HTTP %s", response.status_code)
                continue
            try:
                payload = response.json()
            except ValueError:
                continue
            for entry in _as_list(payload.get("vulns")) if isinstance(payload, dict) else []:
                if not isinstance(entry, Mapping):
                    continue
                normalized = normalize_osv(entry)
                if normalized.id:
                    results[normalized.id] = normalized
        items = list(results.values())
        if self.cache is not None and items:
            await self.cache.set_json(
                cache_key,
                [
                    {
                        "id": item.id,
                        "aliases": item.aliases,
                        "summary": item.summary,
                        "details": item.details,
                        "modified": item.modified,
                        "database_specific": {
                            "severity": item.severity,
                            "cwe_ids": item.cwe,
                        },
                        "affected": item.affected,
                        "references": [{"url": url} for url in item.references],
                    }
                    for item in items
                ],
                self.settings.osv_cache_ttl,
            )
        return items


__all__ = [
    "OSV_ECOSYSTEMS",
    "OSVVulnerability",
    "OsvClient",
    "normalize_osv",
]
