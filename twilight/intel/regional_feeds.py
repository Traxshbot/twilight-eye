"""Regional vulnerability advisories and public exploit-reference indexing.

JVN iPedia (Japan) and CERT-FR (France) are normalized into a small advisory
model, then merged into CVE findings.  Exploit-DB / Metasploit / Nuclei
references are metadata only: this module records IDs and URLs and never
downloads exploit code.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlparse

import httpx

from twilight.core.config import Settings, get_settings
from twilight.intel.cache import IntelCache

logger = logging.getLogger(__name__)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
JVNDB_RE = re.compile(r"\bJVNDB-\d{4}-\d{4,7}\b", re.IGNORECASE)
CERTFR_RE = re.compile(r"\bCERTFR-\d{4}-(?:AVI|ALE|ACT|INC)-\d{3,5}\b", re.IGNORECASE)
EDB_RE = re.compile(r"(?:EDB[-_ ]?|exploit-db\.com/exploits/)(\d{3,8})", re.IGNORECASE)
MSF_RE = re.compile(
    r"(?:metasploit-framework/(?:blob|tree)/[^/]+/modules|rapid7\.com/db/modules)/([^\s#?]+)",
    re.IGNORECASE,
)
NUCLEI_RE = re.compile(
    r"(?:nuclei-templates|nuclei-template|nuclei)/([^\s#?]+\.ya?ml)",
    re.IGNORECASE,
)


@dataclass(slots=True)
class RegionalAdvisory:
    source: str
    advisory_id: str
    title: str
    url: str = ""
    cve_ids: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    published: str | None = None
    summary: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "id": self.advisory_id,
            "advisory_id": self.advisory_id,
            "title": self.title,
            "url": self.url,
            "cve_ids": self.cve_ids,
            "cvss_score": self.cvss_score,
            "published": self.published,
            "summary": self.summary,
        }


def _local_name(tag: str) -> str:
    return str(tag).rsplit("}", 1)[-1].lower()


def _text(node: ET.Element) -> str:
    return " ".join("".join(node.itertext()).split())


def _child_text(node: ET.Element, names: set[str]) -> str:
    for child in node.iter():
        if child is node:
            continue
        if _local_name(child.tag) in names and _text(child):
            return _text(child)
    return ""


def _float(value: Any) -> float | None:
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _first_cvss(node: ET.Element) -> float | None:
    for element in node.iter():
        for key, value in element.attrib.items():
            if _local_name(key) in {"score", "basescore", "cvss"}:
                score = _float(value)
                if score is not None:
                    return score
        if _local_name(element.tag) in {"score", "basescore"}:
            score = _float(_text(element))
            if score is not None:
                return score
    return None


def _cves(value: str) -> list[str]:
    return sorted({match.upper() for match in CVE_RE.findall(value or "")})


def parse_jvn(xml_payload: str | bytes) -> list[RegionalAdvisory]:
    """Parse a JVN iPedia ``getVulnOverviewList`` XML feed."""

    try:
        root = ET.fromstring(
            xml_payload.decode("utf-8", errors="replace")
            if isinstance(xml_payload, bytes)
            else xml_payload
        )
    except (ET.ParseError, TypeError, ValueError) as exc:
        logger.debug("JVN XML parse failed: %s", exc)
        return []
    items = [node for node in root.iter() if _local_name(node.tag) == "item"]
    if not items:
        items = [root]
    advisories: list[RegionalAdvisory] = []
    seen: set[str] = set()
    for item in items:
        text = " ".join(
            [
                _text(item),
                " ".join(
                    str(value)
                    for element in item.iter()
                    for value in element.attrib.values()
                ),
            ]
        )
        ids = sorted({match.upper() for match in JVNDB_RE.findall(text)})
        if not ids:
            continue
        title = _child_text(item, {"title", "vulntitle", "vulnerabilitytitle"})
        link = _child_text(item, {"link", "identifier", "url"})
        if not link:
            for element in item.iter():
                candidate = element.attrib.get("{http://www.w3.org/1999/02/22-rdf-syntax-ns#}about")
                if candidate:
                    link = candidate
                    break
        published = _child_text(item, {"date", "pubdate", "published"})
        summary = _child_text(item, {"description", "summary"})
        score = _first_cvss(item)
        for advisory_id in ids:
            if advisory_id in seen:
                continue
            seen.add(advisory_id)
            advisories.append(
                RegionalAdvisory(
                    source="JVN iPedia",
                    advisory_id=advisory_id,
                    title=title or advisory_id,
                    url=link or f"https://jvndb.jvn.jp/ja/contents/{advisory_id}.html",
                    cve_ids=_cves(text),
                    cvss_score=score,
                    published=published or None,
                    summary=summary,
                )
            )
    return advisories


def _advisory_from_mapping(item: Mapping[str, Any], source: str) -> RegionalAdvisory | None:
    advisory_id = str(
        item.get("id")
        or item.get("reference")
        or item.get("certfr_id")
        or item.get("advisory_id")
        or ""
    ).strip()
    title = str(item.get("title") or item.get("summary") or advisory_id).strip()
    text = " ".join(
        str(item.get(key) or "")
        for key in ("title", "summary", "description", "content", "cves", "cve")
    )
    cves = _cves(text)
    for value in item.get("cves") or item.get("cve") or []:
        cves.extend(_cves(str(value)))
    cves = sorted(set(cves))
    certfr = CERTFR_RE.search(advisory_id) or CERTFR_RE.search(text)
    if not advisory_id and certfr:
        advisory_id = certfr.group(0).upper()
    if not advisory_id:
        return None
    return RegionalAdvisory(
        source=source,
        advisory_id=advisory_id,
        title=title or advisory_id,
        url=str(item.get("url") or item.get("link") or ""),
        cve_ids=cves,
        cvss_score=_float(item.get("cvss") or item.get("cvss_score")),
        published=str(
            item.get("published")
            or item.get("pubDate")
            or item.get("date")
            or ""
        )
        or None,
        summary=str(item.get("description") or item.get("summary") or ""),
    )


def parse_certfr(payload: str | bytes | Mapping[str, Any] | list[Any]) -> list[RegionalAdvisory]:
    """Parse CERT-FR RSS or JSON bulletin payloads."""

    if isinstance(payload, (Mapping, list)):
        data: Any = payload
    else:
        raw = payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else payload
        stripped = raw.lstrip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                data = json.loads(raw)
            except ValueError:
                data = None
        else:
            try:
                root = ET.fromstring(raw)
            except (ET.ParseError, TypeError, ValueError):
                return []
            data = None
            items = [node for node in root.iter() if _local_name(node.tag) == "item"]
            parsed: list[RegionalAdvisory] = []
            for item in items:
                title = _child_text(item, {"title"})
                link = _child_text(item, {"link", "guid"})
                description = _child_text(item, {"description", "summary"})
                published = _child_text(item, {"pubdate", "date"})
                text = " ".join([title, link, description])
                match = CERTFR_RE.search(text)
                if not match:
                    continue
                parsed.append(
                    RegionalAdvisory(
                        source="CERT-FR",
                        advisory_id=match.group(0).upper(),
                        title=title or match.group(0),
                        url=link,
                        cve_ids=_cves(text),
                        published=published or None,
                        summary=description,
                    )
                )
            return parsed
    records: list[Mapping[str, Any]] = []
    if isinstance(data, list):
        records = [item for item in data if isinstance(item, Mapping)]
    elif isinstance(data, Mapping):
        for key in ("items", "data", "results", "advisories", "entries"):
            if isinstance(data.get(key), list):
                records = [item for item in data[key] if isinstance(item, Mapping)]
                break
        if not records and ("title" in data or "reference" in data or "id" in data):
            records = [data]
    parsed = []
    seen: set[str] = set()
    for item in records:
        advisory = _advisory_from_mapping(item, "CERT-FR")
        if advisory is not None and advisory.advisory_id not in seen:
            seen.add(advisory.advisory_id)
            parsed.append(advisory)
    return parsed


def extract_exploit_refs(
    references: Iterable[Any] | None,
    *,
    source: str = "references",
) -> list[dict[str, str]]:
    """Extract public exploit/template IDs from references without downloading them."""

    values: list[str] = []
    for reference in references or []:
        if isinstance(reference, Mapping):
            value = reference.get("url") or reference.get("href") or reference.get("link")
            if value:
                values.append(str(value))
        elif reference:
            values.append(str(reference))
    found: dict[tuple[str, str], dict[str, str]] = {}
    for value in values:
        lowered = value.lower()
        for match in EDB_RE.finditer(value):
            key = ("exploit-db", f"EDB-{match.group(1)}")
            found[key] = {
                "type": key[0],
                "id": key[1],
                "url": value,
                "source": source,
            }
        if "metasploit" in lowered or "rapid7.com/db/modules" in lowered:
            match = MSF_RE.search(value)
            identifier = match.group(1) if match else urlparse(value).path.strip("/")
            if identifier:
                key = ("metasploit", identifier)
                found[key] = {
                    "type": key[0],
                    "id": key[1],
                    "url": value,
                    "source": source,
                }
        if "nuclei" in lowered:
            match = NUCLEI_RE.search(value)
            identifier = match.group(1) if match else urlparse(value).path.strip("/")
            if identifier:
                key = ("nuclei", identifier)
                found[key] = {
                    "type": key[0],
                    "id": key[1],
                    "url": value,
                    "source": source,
                }
    return sorted(found.values(), key=lambda item: (item["type"], item["id"]))


class RegionalFeedService:
    """Fetch JVN / CERT-FR advisories and index public exploit references."""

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
        self._semaphore = asyncio.Semaphore(
            max(2, min(self.settings.concurrency, 10))
        )

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.regional_timeout),
                headers={
                    "User-Agent": self.settings.user_agent,
                    "Accept": "application/xml,application/rss+xml,application/json,text/xml,*/*;q=0.5",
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
    def _cache_key(kind: str, value: str) -> str:
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:32]
        return f"regional:{kind}:{digest}"

    async def _fetch_text(
        self,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        cache_key: str | None = None,
    ) -> str:
        if self.cache is not None and cache_key:
            cached = await self.cache.get(cache_key)
            if cached:
                return cached
        client = await self._get_client()

        async def _request() -> httpx.Response:
            return await client.get(url, params=dict(params or {}))

        response = await asyncio.wait_for(
            _request(), timeout=self.settings.regional_timeout
        )
        response.raise_for_status()
        text = response.text
        if self.cache is not None and cache_key:
            await self.cache.set(cache_key, text, self.settings.regional_cache_ttl)
        return text

    async def jvn_search(self, query: str) -> list[RegionalAdvisory]:
        value = str(query or "").strip()
        if not value:
            return []
        key = self._cache_key("jvn", value.lower())
        try:
            text = await self._fetch_text(
                self.settings.jvn_api_url,
                params={
                    "method": "getVulnOverviewList",
                    "feed": "hnd",
                    "keyword": value,
                },
                cache_key=key,
            )
        except (httpx.HTTPError, asyncio.TimeoutError, ValueError) as exc:
            logger.warning("JVN iPedia lookup failed for %s: %s", value, exc)
            return []
        return parse_jvn(text)

    async def certfr_feed(self, kind: str = "avis") -> list[RegionalAdvisory]:
        url = (
            self.settings.certfr_alerte_feed_url
            if kind == "alerte"
            else self.settings.certfr_avis_feed_url
        )
        key = self._cache_key("certfr", kind)
        try:
            text = await self._fetch_text(url, cache_key=key)
        except (httpx.HTTPError, asyncio.TimeoutError, ValueError) as exc:
            logger.warning("CERT-FR %s feed failed: %s", kind, exc)
            return []
        return parse_certfr(text)

    async def circl_lookup(self, cve_id: str) -> list[str]:
        value = str(cve_id or "").strip().upper()
        if not value.startswith("CVE-"):
            return []
        key = self._cache_key("circl", value)
        try:
            text = await self._fetch_text(
                f"{self.settings.circl_cve_api_base.rstrip('/')}/{value}",
                cache_key=key,
            )
        except (httpx.HTTPError, asyncio.TimeoutError, ValueError) as exc:
            logger.debug("CIRCL lookup failed for %s: %s", value, exc)
            return []
        try:
            payload = json.loads(text)
        except ValueError:
            return []
        if not isinstance(payload, Mapping):
            return []
        references: list[str] = []
        for key in ("references", "refmap", "urls"):
            values = payload.get(key)
            if isinstance(values, list):
                for item in values:
                    if isinstance(item, Mapping):
                        ref = item.get("url") or item.get("href")
                        if ref:
                            references.append(str(ref))
                    elif item:
                        references.append(str(item))
        return list(dict.fromkeys(references))

    async def enrich_many(
        self,
        cve_ids: Sequence[str],
        references_by_cve: Mapping[str, Iterable[Any]] | None = None,
    ) -> dict[str, dict[str, Any]]:
        compatible = [
            str(cve).upper()
            for cve in cve_ids
            if str(cve).upper().startswith("CVE-")
        ]
        if not compatible:
            return {}

        async def _jvn(cve: str) -> list[RegionalAdvisory]:
            async with self._semaphore:
                return await self.jvn_search(cve)

        async def _circl(cve: str) -> list[str]:
            async with self._semaphore:
                return await self.circl_lookup(cve)

        jvn_task = asyncio.gather(
            *(_jvn(cve) for cve in compatible), return_exceptions=True
        )
        cert_task = asyncio.gather(
            self.certfr_feed("avis"),
            self.certfr_feed("alerte"),
            return_exceptions=True,
        )
        circl_task = asyncio.gather(
            *(_circl(cve) for cve in compatible), return_exceptions=True
        )
        jvn_results, cert_results, circl_results = await asyncio.gather(
            jvn_task, cert_task, circl_task
        )
        cert_advisories: list[RegionalAdvisory] = []
        for result in cert_results:
            if isinstance(result, list):
                cert_advisories.extend(result)
        result_map: dict[str, dict[str, Any]] = {}
        for index, cve in enumerate(compatible):
            regional: list[dict[str, Any]] = []
            jvn_rows = jvn_results[index]
            if isinstance(jvn_rows, list):
                regional.extend(
                    advisory.as_dict()
                    for advisory in jvn_rows
                    if cve in advisory.cve_ids
                )
            regional.extend(
                advisory.as_dict()
                for advisory in cert_advisories
                if cve in advisory.cve_ids
            )
            references = list((references_by_cve or {}).get(cve) or [])
            circl_rows = circl_results[index]
            if isinstance(circl_rows, list):
                references.extend(circl_rows)
            exploit_refs = extract_exploit_refs(references, source="cve-references")
            cna_cvss = next(
                (
                    float(item["cvss_score"])
                    for item in regional
                    if item.get("cvss_score") is not None
                ),
                None,
            )
            result_map[cve] = {
                "regional_refs": regional,
                "exploit_refs": exploit_refs,
                "cna_cvss": cna_cvss,
                "sources": sorted({item["source"] for item in regional}),
            }
        return result_map


async def enrich_regional(
    cve_ids: Sequence[str],
    references_by_cve: Mapping[str, Iterable[Any]] | None = None,
    *,
    settings: Settings | None = None,
    cache: IntelCache | None = None,
) -> dict[str, dict[str, Any]]:
    service = RegionalFeedService(settings, cache=cache)
    try:
        return await service.enrich_many(cve_ids, references_by_cve)
    finally:
        await service.close()


__all__ = [
    "RegionalAdvisory",
    "RegionalFeedService",
    "enrich_regional",
    "extract_exploit_refs",
    "parse_certfr",
    "parse_jvn",
]
