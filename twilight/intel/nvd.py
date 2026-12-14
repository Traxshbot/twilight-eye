"""NVD REST API 2.0 client with strict CPE version-range matching.

The client never trusts a CVE merely because NVD returned it for a product: the
``configurations[].nodes[].cpeMatch[]`` block is parsed and compared against the
observed version using :mod:`packaging.version`.  Exact versions, wildcards and
``versionStartIncluding`` / ``versionEndExcluding`` families are supported.
Unparseable versions fail closed rather than producing false positives.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

import httpx
from packaging.version import InvalidVersion, Version

from twilight.core.config import Settings, get_settings
from twilight.intel.cache import IntelCache
from twilight.scanners.fingerprint import escape_cpe_component, is_valid_cpe

logger = logging.getLogger(__name__)


class NVDError(RuntimeError):
    """Raised when the NVD API cannot be queried."""


@dataclass(slots=True)
class CpeMatch:
    criteria: str
    vulnerable: bool = True
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    match_criteria_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "criteria": self.criteria,
            "vulnerable": self.vulnerable,
            "version_start_including": self.version_start_including,
            "version_start_excluding": self.version_start_excluding,
            "version_end_including": self.version_end_including,
            "version_end_excluding": self.version_end_excluding,
            "match_criteria_id": self.match_criteria_id,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CpeMatch:
        def pick(*keys: str) -> str | None:
            for key in keys:
                value = data.get(key)
                if value not in (None, ""):
                    return str(value)
            return None

        return cls(
            criteria=str(data.get("criteria") or ""),
            vulnerable=bool(data.get("vulnerable", True)),
            version_start_including=pick("version_start_including", "versionStartIncluding"),
            version_start_excluding=pick("version_start_excluding", "versionStartExcluding"),
            version_end_including=pick("version_end_including", "versionEndIncluding"),
            version_end_excluding=pick("version_end_excluding", "versionEndExcluding"),
            match_criteria_id=pick("match_criteria_id", "matchCriteriaId"),
        )


@dataclass(slots=True)
class NVDVulnerability:
    cve_id: str
    description: str = ""
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_severity: str = "none"
    cvss_version: str | None = None
    nvd_cvss: float | None = None
    cna_cvss: float | None = None
    match_confidence: str = "confirmed"
    published: str | None = None
    last_modified: str | None = None
    cwe: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    reference_tags: list[dict[str, Any]] = field(default_factory=list)
    has_public_poc_ref: bool = False
    cpe_matches: list[CpeMatch] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "description": self.description,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "cvss_severity": self.cvss_severity,
            "cvss_version": self.cvss_version,
            "nvd_cvss": self.nvd_cvss,
            "cna_cvss": self.cna_cvss,
            "match_confidence": self.match_confidence,
            "published": self.published,
            "last_modified": self.last_modified,
            "cwe": self.cwe,
            "references": self.references,
            "reference_tags": self.reference_tags,
            "has_public_poc_ref": self.has_public_poc_ref,
            "cpe_matches": [match.as_dict() for match in self.cpe_matches],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> NVDVulnerability:
        return cls(
            cve_id=str(data.get("cve_id") or ""),
            description=str(data.get("description") or ""),
            cvss_score=_as_float(data.get("cvss_score")),
            cvss_vector=_as_str(data.get("cvss_vector")),
            cvss_severity=str(data.get("cvss_severity") or "none"),
            cvss_version=_as_str(data.get("cvss_version")),
            nvd_cvss=_as_float(data.get("nvd_cvss")),
            cna_cvss=_as_float(data.get("cna_cvss")),
            match_confidence=str(data.get("match_confidence") or "confirmed"),
            published=_as_str(data.get("published")),
            last_modified=_as_str(data.get("last_modified")),
            cwe=[str(item) for item in data.get("cwe") or []],
            references=[str(item) for item in data.get("references") or []],
            reference_tags=[
                dict(item)
                for item in data.get("reference_tags") or []
                if isinstance(item, Mapping)
            ],
            has_public_poc_ref=bool(data.get("has_public_poc_ref")),
            cpe_matches=[CpeMatch.from_dict(item) for item in data.get("cpe_matches") or []],
        )


# ── CPE parsing / version comparison ────────────────────────────────────────
def split_cpe(cpe: str) -> list[str]:
    """Split a CPE 2.3 formatted string on unescaped colons."""

    parts: list[str] = []
    buffer: list[str] = []
    escaped = False
    for char in cpe:
        if escaped:
            buffer.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            parts.append("".join(buffer))
            buffer = []
        else:
            buffer.append(char)
    parts.append("".join(buffer))
    return parts


def unescape_cpe(value: str) -> str:
    result: list[str] = []
    escaped = False
    for char in value:
        if escaped:
            result.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        else:
            result.append(char)
    if escaped:
        result.append("\\")
    return "".join(result)


def parse_cpe(cpe: str) -> dict[str, str] | None:
    if not cpe.startswith("cpe:2.3:"):
        return None
    parts = split_cpe(cpe)
    if len(parts) != 13:
        return None
    return {
        "part": unescape_cpe(parts[2]),
        "vendor": unescape_cpe(parts[3]).lower(),
        "product": unescape_cpe(parts[4]).lower(),
        "version": unescape_cpe(parts[5]),
    }


def _parse_version(value: str | None) -> Version | None:
    if value is None:
        return None
    cleaned = str(value).strip().lstrip("vV")
    if not cleaned or cleaned in {"*", "-"}:
        return None
    try:
        return Version(cleaned)
    except InvalidVersion:
        # NVD occasionally lists vendor-prefixed or patched versions such as
        # ``1.2.3p1``; try the leading dotted numeric component, but only when
        # it is unambiguous.
        import re

        match = re.match(r"^(\d+(?:\.\d+){0,3})", cleaned)
        if match:
            try:
                return Version(match.group(1))
            except InvalidVersion:
                return None
    return None


def _compare_versions(left: str, right: str) -> int | None:
    left_version = _parse_version(left)
    right_version = _parse_version(right)
    if left_version is not None and right_version is not None:
        if left_version < right_version:
            return -1
        if left_version > right_version:
            return 1
        return 0
    left_clean = str(left).strip().lower().lstrip("v")
    right_clean = str(right).strip().lower().lstrip("v")
    if left_clean == right_clean:
        return 0
    return None


def version_in_range(
    version: str | None,
    *,
    start_including: str | None = None,
    start_excluding: str | None = None,
    end_including: str | None = None,
    end_excluding: str | None = None,
) -> bool:
    """Check version bounds, failing closed on an unparseable comparison."""

    if version is None:
        return False
    if start_including:
        comparison = _compare_versions(version, start_including)
        if comparison is None or comparison < 0:
            return False
    if start_excluding:
        comparison = _compare_versions(version, start_excluding)
        if comparison is None or comparison <= 0:
            return False
    if end_including:
        comparison = _compare_versions(version, end_including)
        if comparison is None or comparison > 0:
            return False
    if end_excluding:
        comparison = _compare_versions(version, end_excluding)
        if comparison is None or comparison >= 0:
            return False
    return True


def match_applies(
    match: CpeMatch,
    version: str | None,
    *,
    vendor: str | None = None,
    product: str | None = None,
) -> bool:
    """Return True only if this CPE match genuinely covers the observed version."""

    if not match.vulnerable:
        return False
    parsed = parse_cpe(match.criteria)
    if parsed is None:
        return False
    if parsed["part"] not in {"a", "*", "-"}:
        return False
    if vendor and parsed["vendor"] not in {"*", "-", vendor.strip().lower()}:
        return False
    if product and parsed["product"] not in {"*", "-", product.strip().lower()}:
        return False

    cpe_version = parsed["version"]
    has_range = any(
        (
            match.version_start_including,
            match.version_start_excluding,
            match.version_end_including,
            match.version_end_excluding,
        )
    )
    if version is None:
        # Unknown observed version: only a fully wildcard CPE is safe to claim.
        return not has_range and cpe_version in {"*", "-"}

    if cpe_version not in {"*", "-"}:
        comparison = _compare_versions(version, cpe_version)
        if comparison is None:
            return False
        if comparison != 0:
            return False
    if has_range and not version_in_range(
        version,
        start_including=match.version_start_including,
        start_excluding=match.version_start_excluding,
        end_including=match.version_end_including,
        end_excluding=match.version_end_excluding,
    ):
        return False
    return True


def cpe_match_applies(
    match: CpeMatch | Mapping[str, Any],
    version: str | None,
    vendor: str | None = None,
    product: str | None = None,
) -> bool:
    """Public, mapping-friendly alias used by unit tests and integrations."""

    if not isinstance(match, CpeMatch):
        match = CpeMatch.from_dict(match)
    return match_applies(match, version, vendor=vendor, product=product)


def vulnerability_applies(
    vulnerability: NVDVulnerability,
    version: str | None,
    *,
    vendor: str | None = None,
    product: str | None = None,
) -> bool:
    return any(
        match_applies(match, version, vendor=vendor, product=product)
        for match in vulnerability.cpe_matches
    )


class NVDClient:
    """Async NVD 2.0 client, optionally backed by the shared SQLite cache."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        cache: IntelCache | None = None,
        client: httpx.AsyncClient | None = None,
        min_interval: float | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.cache = cache
        self._client = client
        self._owns_client = client is None
        if min_interval is None:
            min_interval = 0.6 if self.settings.nvd_api_key else 6.0
        self.min_interval = max(0.0, min_interval)
        self._throttle_lock = asyncio.Lock()
        self._last_request = 0.0
        self._product_locks: dict[str, asyncio.Lock] = {}

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(45.0, connect=15.0),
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

    async def _throttle(self) -> None:
        if self.min_interval <= 0:
            return
        async with self._throttle_lock:
            elapsed = time.monotonic() - self._last_request
            wait_for = self.min_interval - elapsed
            if wait_for > 0:
                await asyncio.sleep(wait_for)
            self._last_request = time.monotonic()

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json", "User-Agent": self.settings.user_agent}
        if self.settings.nvd_api_key:
            headers["apiKey"] = self.settings.nvd_api_key
        return headers

    async def _fetch_product_pages(self, vendor: str, product: str) -> list[NVDVulnerability]:
        client = await self._get_client()
        virtual_match = (
            f"cpe:2.3:a:{escape_cpe_component(vendor)}:"
            f"{escape_cpe_component(product)}"
        )
        params_base = {
            "virtualMatchString": virtual_match,
            "resultsPerPage": str(self.settings.nvd_results_per_page),
        }
        results: list[NVDVulnerability] = []
        start_index = 0
        seen_ids: set[str] = set()
        for _page in range(self.settings.nvd_max_pages):
            params = {**params_base, "startIndex": str(start_index)}
            payload: dict[str, Any] | None = None
            last_error: Exception | None = None
            for attempt in range(3):
                await self._throttle()
                try:
                    response = await client.get(
                        self.settings.nvd_api_base,
                        params=params,
                        headers=self._headers(),
                    )
                except httpx.HTTPError as exc:
                    last_error = exc
                    if attempt >= 2:
                        break
                    await asyncio.sleep(2.0 * (attempt + 1))
                    continue
                if response.status_code in {403, 429, 500, 502, 503, 504}:
                    last_error = NVDError(f"NVD HTTP {response.status_code}")
                    if attempt >= 2:
                        break
                    retry_after = response.headers.get("retry-after")
                    try:
                        delay = float(retry_after) if retry_after else 2.0 * (attempt + 1)
                    except ValueError:
                        delay = 2.0 * (attempt + 1)
                    await asyncio.sleep(min(max(delay, 1.0), 30.0))
                    continue
                if response.status_code == 404:
                    return results
                try:
                    response.raise_for_status()
                    payload = response.json()
                except (httpx.HTTPError, ValueError) as exc:
                    last_error = exc
                    break
                break
            if payload is None:
                raise NVDError(f"NVD request failed for {vendor}/{product}: {last_error}")
            vulnerabilities = payload.get("vulnerabilities") or []
            if not isinstance(vulnerabilities, list):
                raise NVDError("unexpected NVD response: vulnerabilities is not a list")
            for entry in vulnerabilities:
                parsed = parse_nvd_entry(entry)
                if parsed is not None and parsed.cve_id not in seen_ids:
                    seen_ids.add(parsed.cve_id)
                    results.append(parsed)
            total = int(payload.get("totalResults") or 0)
            per_page = int(payload.get("resultsPerPage") or len(vulnerabilities) or 1)
            start_index += per_page
            if not vulnerabilities or start_index >= total:
                break
        return results

    async def _fetch_query(
        self,
        params: dict[str, Any],
        *,
        cache_key: str,
        ttl: int | None = None,
    ) -> list[NVDVulnerability]:
        if self.cache is not None:
            cached = await self.cache.get_json(cache_key)
            if isinstance(cached, list):
                return [
                    NVDVulnerability.from_dict(item)
                    for item in cached
                    if isinstance(item, dict)
                ]
        client = await self._get_client()
        payload: dict[str, Any] | None = None
        last_error: Exception | None = None
        for attempt in range(3):
            await self._throttle()
            try:
                response = await client.get(
                    self.settings.nvd_api_base,
                    params=params,
                    headers=self._headers(),
                )
            except httpx.HTTPError as exc:
                last_error = exc
                if attempt >= 2:
                    break
                await asyncio.sleep(2.0 * (attempt + 1))
                continue
            if response.status_code in {403, 429, 500, 502, 503, 504}:
                last_error = NVDError(f"NVD HTTP {response.status_code}")
                if attempt >= 2:
                    break
                retry_after = response.headers.get("retry-after")
                try:
                    delay = float(retry_after) if retry_after else 2.0 * (attempt + 1)
                except ValueError:
                    delay = 2.0 * (attempt + 1)
                await asyncio.sleep(min(max(delay, 1.0), 30.0))
                continue
            if response.status_code == 404:
                return []
            try:
                response.raise_for_status()
                payload = response.json()
            except (httpx.HTTPError, ValueError) as exc:
                last_error = exc
                break
            break
        if payload is None:
            raise NVDError(f"NVD query failed: {last_error}")
        items: list[NVDVulnerability] = []
        seen: set[str] = set()
        for entry in payload.get("vulnerabilities") or []:
            parsed = parse_nvd_entry(entry)
            if parsed is not None and parsed.cve_id not in seen:
                seen.add(parsed.cve_id)
                items.append(parsed)
        if self.cache is not None:
            await self.cache.set_json(
                cache_key,
                [item.as_dict() for item in items],
                ttl if ttl is not None else self.settings.nvd_cache_ttl,
            )
        return items

    @staticmethod
    def _cache_key(kind: str, value: str) -> str:
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:32]
        return f"nvd:{kind}:{digest}"

    async def recent(
        self, *, hours: int = 24, limit: int = 50
    ) -> list[NVDVulnerability]:
        now = datetime.now(timezone.utc)
        start = now - timedelta(hours=max(1, hours))
        fmt = "%Y-%m-%dT%H:%M:%S.000"
        rows = await self._fetch_query(
            {
                "pubStartDate": start.strftime(fmt),
                "pubEndDate": now.strftime(fmt),
                "resultsPerPage": str(min(max(limit, 1), 200)),
            },
            cache_key=self._cache_key("recent", f"{hours}:{limit}"),
            ttl=min(self.settings.nvd_cache_ttl, 900),
        )
        return rows[:limit]

    async def fetch_cve(self, cve_id: str) -> NVDVulnerability | None:
        normalized = str(cve_id or "").strip().upper()
        if not normalized.startswith("CVE-"):
            return None
        rows = await self._fetch_query(
            {"cveId": normalized, "resultsPerPage": "20"},
            cache_key=self._cache_key("cve", normalized),
        )
        for row in rows:
            if row.cve_id == normalized:
                return row
        return None

    async def search_keyword(
        self, query: str, *, limit: int = 50
    ) -> list[NVDVulnerability]:
        value = str(query or "").strip()
        if not value:
            return []
        rows = await self._fetch_query(
            {
                "keywordSearch": value,
                "resultsPerPage": str(min(max(limit, 1), 200)),
            },
            cache_key=self._cache_key("keyword", f"{value.lower()}:{limit}"),
        )
        return rows[:limit]

    async def search_cwe(self, cwe_id: str, *, limit: int = 50) -> list[NVDVulnerability]:
        value = str(cwe_id or "").strip().upper()
        if not value.startswith("CWE-"):
            return []
        rows = await self._fetch_query(
            {
                "cweId": value,
                "resultsPerPage": str(min(max(limit, 1), 200)),
            },
            cache_key=self._cache_key("cwe", f"{value}:{limit}"),
        )
        return rows[:limit]

    async def fetch_product(self, vendor: str, product: str) -> list[NVDVulnerability]:
        """Fetch (and cache) all CVEs whose configurations mention vendor/product."""

        vendor_key = vendor.strip().lower()
        product_key = product.strip().lower()
        if not vendor_key or not product_key:
            return []
        cache_key = f"nvd:product:{vendor_key}:{product_key}"
        lock = self._product_locks.setdefault(cache_key, asyncio.Lock())
        async with lock:
            if self.cache is not None:
                cached = await self.cache.get_json(cache_key)
                if isinstance(cached, list):
                    return [NVDVulnerability.from_dict(item) for item in cached if isinstance(item, dict)]
            rows = await self._fetch_product_pages(vendor_key, product_key)
            if self.cache is not None:
                await self.cache.set_json(
                    cache_key,
                    [row.as_dict() for row in rows],
                    self.settings.nvd_cache_ttl,
                )
            return rows

    async def find_vulnerabilities(
        self,
        vendor: str,
        product: str,
        version: str | None,
        *,
        limit: int | None = None,
    ) -> list[NVDVulnerability]:
        rows = await self.fetch_product(vendor, product)
        matched = [
            row
            for row in rows
            if vulnerability_applies(row, version, vendor=vendor, product=product)
        ]
        confidence = "confirmed" if version else "unversioned"
        for row in matched:
            row.match_confidence = confidence
        matched.sort(
            key=lambda row: (
                row.cvss_score is not None,
                row.cvss_score or 0.0,
                row.cve_id,
            ),
            reverse=True,
        )
        if version is None:
            effective_limit = min(
                limit or self.settings.intel_max_cves_per_tech,
                self.settings.unversioned_nvd_limit,
            )
        else:
            effective_limit = limit or self.settings.intel_max_cves_per_tech
        return matched[:effective_limit]

    async def lookup(
        self,
        vendor: str,
        product: str,
        version: str | None = None,
        *,
        limit: int | None = None,
    ) -> list[NVDVulnerability]:
        return await self.find_vulnerabilities(vendor, product, version, limit=limit)

    async def lookup_cpe(
        self,
        cpe: str,
        *,
        version: str | None = None,
        limit: int | None = None,
    ) -> list[NVDVulnerability]:
        if not is_valid_cpe(cpe):
            raise ValueError(f"invalid CPE 2.3 name: {cpe}")
        parsed = parse_cpe(cpe)
        if parsed is None:
            raise ValueError(f"invalid CPE 2.3 name: {cpe}")
        cpe_version = version or parsed["version"]
        if cpe_version in {"*", "-"}:
            cpe_version = None
        return await self.find_vulnerabilities(
            parsed["vendor"], parsed["product"], cpe_version, limit=limit
        )


def parse_nvd_entry(entry: Mapping[str, Any]) -> NVDVulnerability | None:
    cve = entry.get("cve") if isinstance(entry, Mapping) else None
    if not isinstance(cve, Mapping):
        cve = entry
    cve_id = str(cve.get("id") or "").upper()
    if not cve_id.startswith("CVE-"):
        return None
    description = ""
    descriptions = cve.get("descriptions") or []
    if isinstance(descriptions, list):
        english = [
            item
            for item in descriptions
            if isinstance(item, Mapping) and str(item.get("lang", "")).lower().startswith("en")
        ]
        chosen = english[0] if english else (descriptions[0] if descriptions else None)
        if isinstance(chosen, Mapping):
            description = str(chosen.get("value") or "")

    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_severity = "none"
    cvss_version: str | None = None
    nvd_cvss: float | None = None
    cna_cvss: float | None = None
    metrics = cve.get("metrics") or {}
    if isinstance(metrics, Mapping):
        parsed_metrics: list[tuple[str, str, Mapping[str, Any], Mapping[str, Any]]] = []
        for key, label in (
            ("cvssMetricV31", "3.1"),
            ("cvssMetricV30", "3.0"),
            ("cvssMetricV40", "4.0"),
            ("cvssMetricV2", "2.0"),
        ):
            entries = metrics.get(key)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, Mapping):
                    continue
                data = entry.get("cvssData") or {}
                if isinstance(data, Mapping):
                    parsed_metrics.append(
                        (label, str(entry.get("type") or "").lower(), entry, data)
                    )
        primary = next(
            (entry for entry in parsed_metrics if entry[1] == "primary"),
            parsed_metrics[0] if parsed_metrics else None,
        )
        if primary is not None:
            label, _kind, entry, data = primary
            cvss_score = _as_float(data.get("baseScore"))
            cvss_vector = _as_str(data.get("vectorString"))
            cvss_severity = str(
                data.get("baseSeverity") or entry.get("baseSeverity") or "none"
            ).lower()
            cvss_version = label
            nvd_cvss = cvss_score
        secondary = next(
            (entry for entry in parsed_metrics if entry[1] == "secondary"),
            None,
        )
        if secondary is not None:
            cna_cvss = _as_float(secondary[3].get("baseScore"))
        elif len(parsed_metrics) > 1:
            cna_cvss = _as_float(parsed_metrics[1][3].get("baseScore"))

    cwe: list[str] = []
    weaknesses = cve.get("weaknesses") or []
    if isinstance(weaknesses, list):
        for weakness in weaknesses:
            if not isinstance(weakness, Mapping):
                continue
            for item in weakness.get("description") or []:
                if isinstance(item, Mapping):
                    value = str(item.get("value") or "")
                    if value.startswith("CWE-") and value not in cwe:
                        cwe.append(value)

    references: list[str] = []
    reference_tags: list[dict[str, Any]] = []
    has_public_poc_ref = False
    for reference in cve.get("references") or []:
        if isinstance(reference, Mapping):
            url = reference.get("url")
            if url and len(references) < 10:
                references.append(str(url))
                tags = [str(item) for item in reference.get("tags") or []]
                reference_tags.append({"url": str(url), "tags": tags})
                if any("exploit" in tag.lower() for tag in tags):
                    has_public_poc_ref = True

    cpe_matches: list[CpeMatch] = []
    for configuration in cve.get("configurations") or []:
        if not isinstance(configuration, Mapping):
            continue
        for node in configuration.get("nodes") or []:
            if not isinstance(node, Mapping):
                continue
            for match in node.get("cpeMatch") or []:
                if not isinstance(match, Mapping):
                    continue
                criteria = str(match.get("criteria") or "")
                if not criteria.startswith("cpe:2.3:"):
                    continue
                cpe_matches.append(CpeMatch.from_dict(match))
    return NVDVulnerability(
        cve_id=cve_id,
        description=description,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        cvss_severity=cvss_severity,
        cvss_version=cvss_version,
        nvd_cvss=nvd_cvss,
        cna_cvss=cna_cvss,
        published=_as_str(cve.get("published")),
        last_modified=_as_str(cve.get("lastModified")),
        cwe=cwe,
        references=references,
        reference_tags=reference_tags,
        has_public_poc_ref=has_public_poc_ref,
        cpe_matches=cpe_matches,
    )


def _as_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _as_str(value: Any) -> str | None:
    return str(value) if value not in (None, "") else None


__all__ = [
    "CpeMatch",
    "NVDClient",
    "NVDError",
    "NVDVulnerability",
    "cpe_match_applies",
    "match_applies",
    "parse_cpe",
    "parse_nvd_entry",
    "split_cpe",
    "unescape_cpe",
    "version_in_range",
    "vulnerability_applies",
]
