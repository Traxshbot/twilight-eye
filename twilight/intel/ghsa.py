"""GitHub Advisory Database client (GHSA)."""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from typing import Any, Mapping

import httpx

from twilight.core.config import Settings, get_settings
from twilight.intel.cache import IntelCache

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class GHSAAVulnerability:
    ghsa_id: str
    cve_id: str | None = None
    summary: str = ""
    description: str = ""
    severity: str = "none"
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cwe: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    patched_versions: list[str] = field(default_factory=list)
    affected: list[dict[str, Any]] = field(default_factory=list)
    published: str | None = None
    updated: str | None = None
    source: str = "GHSA"

    @property
    def id(self) -> str:
        return self.ghsa_id

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.ghsa_id,
            "ghsa_id": self.ghsa_id,
            "cve_id": self.cve_id,
            "aliases": [item for item in (self.ghsa_id, self.cve_id) if item],
            "summary": self.summary,
            "description": self.description or self.summary,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "cwe": self.cwe,
            "references": self.references,
            "patched_versions": self.patched_versions,
            "affected": self.affected,
            "published": self.published,
            "modified": self.updated,
            "source": self.source,
        }


def normalize_ghsa(payload: Mapping[str, Any]) -> GHSAAVulnerability:
    cvss = payload.get("cvss") if isinstance(payload.get("cvss"), Mapping) else {}
    score = cvss.get("score") if isinstance(cvss, Mapping) else None
    try:
        cvss_score = float(score) if score is not None else None
    except (TypeError, ValueError):
        cvss_score = None
    cwe: list[str] = []
    for item in payload.get("cwes") or []:
        if isinstance(item, Mapping) and item.get("cwe_id"):
            cwe.append(str(item["cwe_id"]))
    references = [
        str(item.get("url"))
        for item in payload.get("references") or []
        if isinstance(item, Mapping) and item.get("url")
    ]
    patched: list[str] = []
    affected: list[dict[str, Any]] = []
    for item in payload.get("vulnerabilities") or []:
        if not isinstance(item, Mapping):
            continue
        package = item.get("package") if isinstance(item.get("package"), Mapping) else {}
        fixed = item.get("first_patched_version")
        fixed_value = (
            str(fixed.get("identifier"))
            if isinstance(fixed, Mapping) and fixed.get("identifier")
            else None
        )
        if fixed_value and fixed_value not in patched:
            patched.append(fixed_value)
        affected.append(
            {
                "package": str(package.get("name") or "") if isinstance(package, Mapping) else "",
                "ecosystem": str(package.get("ecosystem") or "") if isinstance(package, Mapping) else "",
                "vulnerable_range": str(item.get("vulnerable_version_range") or ""),
                "patched_version": fixed_value,
            }
        )
    return GHSAAVulnerability(
        ghsa_id=str(payload.get("ghsa_id") or ""),
        cve_id=str(payload.get("cve_id") or "") or None,
        summary=str(payload.get("summary") or ""),
        description=str(payload.get("description") or ""),
        severity=str(payload.get("severity") or "none").lower(),
        cvss_score=cvss_score,
        cvss_vector=str(cvss.get("vector_string") or "") or None,
        cwe=cwe,
        references=references[:20],
        patched_versions=patched,
        affected=affected,
        published=str(payload.get("published_at") or "") or None,
        updated=str(payload.get("updated_at") or "") or None,
    )


class GhsaClient:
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
            headers = {
                "User-Agent": self.settings.user_agent,
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            }
            if self.settings.github_token:
                headers["Authorization"] = f"Bearer {self.settings.github_token}"
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.live_search_timeout),
                headers=headers,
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
        return f"ghsa:{kind}:{digest}"

    async def _cached_get(self, path: str, *, params: dict[str, Any], cache_key: str) -> Any:
        if self.cache is not None:
            cached = await self.cache.get_json(cache_key)
            if cached is not None:
                return cached
        client = await self._get_client()
        response = await client.get(
            f"{self.settings.ghsa_api_base.rstrip('/')}{path}",
            params=params,
        )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        payload = response.json()
        if self.cache is not None:
            await self.cache.set_json(
                cache_key, payload, self.settings.ghsa_cache_ttl
            )
        return payload

    async def get_advisory(self, ghsa_id: str) -> GHSAAVulnerability | None:
        value = str(ghsa_id or "").strip().upper()
        if not value.startswith("GHSA-"):
            return None
        payload = await self._cached_get(
            f"/advisories/{value}",
            params={},
            cache_key=self._key("advisory", value),
        )
        if not isinstance(payload, Mapping):
            return None
        return normalize_ghsa(payload)

    async def search_cve(self, cve_id: str) -> list[GHSAAVulnerability]:
        value = str(cve_id or "").strip().upper()
        if not value.startswith("CVE-"):
            return []
        payload = await self._cached_get(
            "/advisories",
            params={"cve_id": value, "per_page": 20},
            cache_key=self._key("cve", value),
        )
        return self._normalize_list(payload)

    async def search_affects(self, package: str) -> list[GHSAAVulnerability]:
        value = str(package or "").strip()
        if not value:
            return []
        payload = await self._cached_get(
            "/advisories",
            params={"affects": value, "per_page": 50},
            cache_key=self._key("affects", value),
        )
        return self._normalize_list(payload)

    async def search(self, query: str, *, limit: int = 50) -> list[GHSAAVulnerability]:
        value = str(query or "").strip()
        if not value:
            return []
        upper = value.upper()
        if upper.startswith("GHSA-"):
            item = await self.get_advisory(upper)
            return [item] if item else []
        if upper.startswith("CVE-"):
            return await self.search_cve(upper)
        # The public endpoint supports package filtering.  Fall back to a
        # bounded text scan of the latest advisory page when the query is a
        # product name rather than a package identifier.
        try:
            items = await self.search_affects(value.split()[0])
            if items:
                return items[:limit]
        except Exception as exc:  # noqa: BLE001
            logger.debug("GHSA affects search failed: %s", exc)
        payload = await self._cached_get(
            "/advisories",
            params={"per_page": min(max(limit, 1), 100)},
            cache_key=self._key("recent", str(limit)),
        )
        normalized = self._normalize_list(payload)
        terms = [term.lower() for term in value.split() if term]
        matched = [
            item
            for item in normalized
            if all(
                term
                in " ".join(
                    [
                        item.summary,
                        item.description,
                        " ".join(item.cwe),
                        " ".join(affected.get("package", "") for affected in item.affected),
                    ]
                ).lower()
                for term in terms
            )
        ]
        return matched[:limit]

    @staticmethod
    def _normalize_list(payload: Any) -> list[GHSAAVulnerability]:
        if not isinstance(payload, list):
            return []
        items: list[GHSAAVulnerability] = []
        for entry in payload:
            if isinstance(entry, Mapping) and entry.get("ghsa_id"):
                items.append(normalize_ghsa(entry))
        return items


__all__ = ["GHSAAVulnerability", "GhsaClient", "normalize_ghsa"]
