"""Passive OSINT subdomain and historical URL collection.

The module deliberately avoids authenticated APIs and invasive requests.  Every
source is an open registry or public dataset; failures are isolated so one
rate-limited provider cannot abort a scan.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from twilight.core.config import Settings, get_settings
from twilight.core.validation import (
    is_within_domain,
    normalize_domain,
    normalize_hostname,
)

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class PassiveOsintResult:
    domain: str
    subdomains: dict[str, set[str]] = field(default_factory=dict)
    urls: list[dict[str, str]] = field(default_factory=list)
    source_counts: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def add_name(self, value: str, source: str) -> None:
        normalized = normalize_hostname(value)
        if not normalized or not is_within_domain(normalized, self.domain):
            return
        self.subdomains.setdefault(normalized, set()).add(source)

    def add_url(self, value: str, source: str) -> None:
        url = str(value or "").strip()
        if not url or len(url) > 4096 or not url.startswith(("http://", "https://")):
            return
        host = urlsplit(url).hostname
        if host:
            self.add_name(host, source)
        if not any(entry["url"] == url for entry in self.urls):
            self.urls.append({"url": url, "source": source})

    def as_dict(self) -> dict[str, Any]:
        return {
            "subdomains": {name: sorted(sources) for name, sources in self.subdomains.items()},
            "urls": self.urls,
            "source_counts": self.source_counts,
            "errors": self.errors,
        }


class PassiveOsintScanner:
    """Collect names and URLs from OTX, HackerTarget, AnubisDB and Wayback."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        client: httpx.AsyncClient | None = None,
        concurrency: int | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._client = client
        self._owns_client = client is None
        self._semaphore = asyncio.Semaphore(
            concurrency or self.settings.passive_osint_concurrency
        )

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.passive_osint_timeout),
                headers={
                    "User-Agent": self.settings.user_agent,
                    "Accept": "application/json, text/plain;q=0.9, */*;q=0.8",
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

    async def _request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
    ) -> httpx.Response:
        client = await self._get_client()
        async with self._semaphore:
            response = await client.request(method, url, params=params)
        response.raise_for_status()
        return response

    async def _otx_dns(self, target: str, result: PassiveOsintResult) -> int:
        response = await self._request(
            "GET",
            f"https://otx.alienvault.com/api/v1/indicators/domain/{target}/passive_dns",
        )
        payload = response.json()
        entries = payload.get("passive_dns") if isinstance(payload, dict) else None
        count = 0
        for entry in entries or []:
            if not isinstance(entry, dict):
                continue
            hostname = entry.get("hostname") or entry.get("domain")
            if hostname:
                result.add_name(str(hostname), "otx")
                count += 1
        return count

    async def _otx_urls(self, target: str, result: PassiveOsintResult) -> int:
        response = await self._request(
            "GET",
            f"https://otx.alienvault.com/api/v1/indicators/domain/{target}/url_list",
            params={"limit": 500},
        )
        payload = response.json()
        entries = payload.get("url_list") if isinstance(payload, dict) else None
        count = 0
        for entry in entries or []:
            if isinstance(entry, dict):
                url = entry.get("url")
            else:
                url = entry
            if url:
                result.add_url(str(url), "otx-url")
                count += 1
        return count

    async def _hackertarget(self, target: str, result: PassiveOsintResult) -> int:
        response = await self._request(
            "GET",
            "https://api.hackertarget.com/hostsearch/",
            params={"q": target},
        )
        text = response.text.strip()
        if not text or "error" in text.lower() or "exceeded" in text.lower():
            raise ValueError(text[:200] or "empty HackerTarget response")
        count = 0
        for line in text.splitlines():
            value = line.split(",", 1)[0].strip()
            if value:
                result.add_name(value, "hackertarget")
                count += 1
        return count

    async def _anubis(self, target: str, result: PassiveOsintResult) -> int:
        response = await self._request(
            "GET",
            f"https://jldc.me/anubis/subdomains/{target}",
        )
        payload = response.json()
        if not isinstance(payload, list):
            raise ValueError("unexpected AnubisDB response")
        count = 0
        for value in payload:
            if isinstance(value, str):
                result.add_name(value, "anubis")
                count += 1
        return count

    async def _wayback(self, target: str, result: PassiveOsintResult) -> int:
        response = await self._request(
            "GET",
            self.settings.wayback_cdx_url,
            params={
                "url": f"*.{target}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": 1000,
            },
        )
        text = response.text.strip()
        if not text:
            return 0
        try:
            payload = response.json()
        except ValueError:
            # CDX occasionally returns a JSON array split across whitespace.
            payload = None
        rows: list[Any] = payload if isinstance(payload, list) else []
        if not rows:
            return 0
        header = rows[0] if isinstance(rows[0], list) else []
        index = header.index("original") if "original" in header else 0
        count = 0
        for row in rows[1:]:
            if not isinstance(row, list) or index >= len(row):
                continue
            url = row[index]
            if url:
                result.add_url(str(url), "wayback")
                count += 1
        return count

    async def discover(self, domain: str) -> PassiveOsintResult:
        target = normalize_domain(domain)
        result = PassiveOsintResult(domain=target)
        providers = (
            ("otx", self._otx_dns),
            ("otx-urls", self._otx_urls),
            ("hackertarget", self._hackertarget),
            ("anubis", self._anubis),
            ("wayback", self._wayback),
        )
        outcomes = await asyncio.gather(
            *(provider(target, result) for _, provider in providers),
            return_exceptions=True,
        )
        for (name, _), outcome in zip(providers, outcomes, strict=True):
            if isinstance(outcome, BaseException):
                result.errors.append(f"{name}: {type(outcome).__name__}: {outcome}")
                result.source_counts[name] = 0
            else:
                result.source_counts[name] = int(outcome)
        return result


__all__ = ["PassiveOsintResult", "PassiveOsintScanner"]
