"""Polite HTTP(S) service probing.

Only standard ``HEAD``/``GET`` requests are issued, through one global token
bucket shared by the whole scan.  Bodies are streamed and truncated to a safe
inspection limit; favicon hashes follow the Shodan-compatible
``mmh3(base64(favicon))`` convention.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import logging
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import httpx
import mmh3
from bs4 import BeautifulSoup

from twilight.core.config import Settings, get_settings
from twilight.core.ratelimit import TokenBucket
from twilight.scanners.tls import TlsInfo, inspect_tls

logger = logging.getLogger(__name__)

TLS_PORTS = {443, 8443, 9443, 10443}
HTML_HINTS = ("text/html", "application/xhtml+xml", "application/xml", "text/plain")


@dataclass(slots=True)
class HttpProbeResult:
    host: str
    port: int
    scheme: str
    url: str
    open: bool = False
    status_code: int | None = None
    final_url: str | None = None
    title: str | None = None
    server: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    tls: TlsInfo | None = None
    favicon_hash: int | None = None
    body_sample: str = ""
    error: str | None = None
    elapsed_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "scheme": self.scheme,
            "url": self.url,
            "open": self.open,
            "status_code": self.status_code,
            "final_url": self.final_url,
            "title": self.title,
            "server": self.server,
            "headers": self.headers,
            "tls": self.tls.as_dict() if self.tls else None,
            "favicon_hash": self.favicon_hash,
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
        }


def port_scheme(port: int) -> str:
    return "https" if port in TLS_PORTS else "http"


def build_url(host: str, port: int, scheme: str | None = None) -> str:
    scheme = scheme or port_scheme(port)
    host_value = host
    try:
        parsed_host = ipaddress.ip_address(host)
    except ValueError:
        parsed_host = None
    if isinstance(parsed_host, ipaddress.IPv6Address):
        host_value = f"[{host}]"
    default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    return f"{scheme}://{host_value}{'' if default_port else f':{port}'}/"


def extract_title(body: bytes | str, content_type: str | None = None) -> str | None:
    try:
        soup = BeautifulSoup(body, "html.parser")
    except Exception:  # noqa: BLE001 - malformed HTML must not fail a probe
        return None
    if soup.title and soup.title.string:
        title = " ".join(soup.title.string.split())
        return title[:512] or None
    return None


def favicon_hash(data: bytes) -> int:
    """Shodan-compatible MurmurHash3 of the base64 favicon bytes."""

    return mmh3.hash(base64.encodebytes(data))


def parse_set_cookie(value: str | None) -> dict[str, str]:
    cookies: dict[str, str] = {}
    if not value:
        return cookies
    for part in value.split(","):
        pair = part.split(";", 1)[0].strip()
        if "=" not in pair:
            continue
        name, cookie_value = pair.split("=", 1)
        name = name.strip()
        if name and name.lower() not in {"path", "expires", "domain", "secure", "httponly", "samesite"}:
            cookies[name] = cookie_value.strip()[:512]
    return cookies


class HttpProbe:
    """Async HTTP probe with a shared global rate limiter."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        limiter: TokenBucket | Any | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.limiter = limiter or TokenBucket(self.settings.probe_rate)
        self._client = client
        self._owns_client = client is None
        self._semaphore = asyncio.Semaphore(self.settings.probe_concurrency)

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.probe_timeout),
                headers={"User-Agent": self.settings.user_agent},
                follow_redirects=False,
                verify=False,
                trust_env=False,
                limits=httpx.Limits(
                    max_connections=self.settings.probe_concurrency * 2,
                    max_keepalive_connections=self.settings.probe_concurrency,
                ),
            )
            self._owns_client = True
        return self._client

    async def close(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "User-Agent": self.settings.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.7",
            "Connection": "close",
        }
        if extra:
            headers.update(extra)
        return headers

    async def _head(self, client: httpx.AsyncClient, url: str) -> httpx.Response | None:
        await self.limiter.acquire()
        try:
            return await client.head(url, headers=self._headers(), follow_redirects=False)
        except httpx.HTTPError as exc:
            logger.debug("HEAD %s failed: %s", url, exc)
            return None

    async def _get(
        self,
        client: httpx.AsyncClient,
        url: str,
        *,
        limit: int | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[httpx.Response, bytes] | None:
        await self.limiter.acquire()
        limit = limit or self.settings.probe_max_body
        try:
            async with client.stream(
                "GET",
                url,
                headers=self._headers(extra_headers),
                follow_redirects=False,
            ) as response:
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    if not chunk:
                        continue
                    remaining = limit - total
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    total += min(len(chunk), remaining)
                    if total >= limit:
                        break
                return response, b"".join(chunks)
        except httpx.HTTPError as exc:
            logger.debug("GET %s failed: %s", url, exc)
            return None

    async def probe(self, host: str, port: int, *, scheme: str | None = None) -> HttpProbeResult:
        scheme = scheme or port_scheme(port)
        url = build_url(host, port, scheme)
        result = HttpProbeResult(host=host, port=port, scheme=scheme, url=url)
        started = time.monotonic()
        async with self._semaphore:
            client = await self._get_client()
            tls_info: TlsInfo | None = None
            if scheme == "https":
                tls_info = await inspect_tls(
                    host,
                    port,
                    timeout=self.settings.probe_timeout,
                    limiter=self.limiter,
                    server_hostname=None if _is_ip(host) else host,
                )
                result.tls = tls_info
            head = await self._head(client, url)
            if head is not None:
                result.open = True
                result.status_code = head.status_code
                result.headers = {key.lower(): value for key, value in head.headers.items()}
                result.server = head.headers.get("server")
                cookie = parse_set_cookie(head.headers.get("set-cookie"))
                result.cookies.update(cookie)
            elif tls_info is not None and tls_info.enabled:
                # The TLS handshake succeeded, so the service exists even if the
                # HTTP layer refused the HEAD request.
                result.open = True

            should_get = head is None or head.status_code < 500
            if should_get:
                fetched = await self._get(client, url)
                if fetched is not None:
                    response, body = fetched
                    result.open = True
                    result.status_code = response.status_code
                    result.final_url = str(response.url)
                    headers = {key.lower(): value for key, value in response.headers.items()}
                    result.headers.update(headers)
                    result.server = headers.get("server") or result.server
                    result.cookies.update(parse_set_cookie(headers.get("set-cookie")))
                    content_type = headers.get("content-type", "")
                    should_parse = (
                        not content_type
                        or any(hint in content_type.lower() for hint in HTML_HINTS)
                    )
                    if should_parse and body:
                        result.title = extract_title(body)
                        encoding = response.encoding or "utf-8"
                        try:
                            result.body_sample = body.decode(encoding, errors="replace")[:200_000]
                        except LookupError:
                            result.body_sample = body.decode("utf-8", errors="replace")[:200_000]
                    if result.open and not (result.title == "404" and result.status_code == 404):
                        favicon = await self._fetch_favicon(client, url)
                        if favicon is not None:
                            result.favicon_hash = favicon
                elif head is not None:
                    result.error = "GET failed after successful HEAD"
                else:
                    result.error = "connection failed"
            if not result.open and result.error is None:
                result.error = "connection failed"
        result.elapsed_ms = int((time.monotonic() - started) * 1000)
        return result

    async def _fetch_favicon(self, client: httpx.AsyncClient, base_url: str) -> int | None:
        favicon_url = urljoin(base_url, "/favicon.ico")
        fetched = await self._get(
            client,
            favicon_url,
            limit=131_072,
            extra_headers={"Accept": "image/avif,image/webp,image/png,image/x-icon,image/*,*/*;q=0.8"},
        )
        if fetched is None:
            return None
        response, body = fetched
        if response.status_code != 200 or not body:
            return None
        content_type = response.headers.get("content-type", "").lower()
        if content_type and not any(
            token in content_type
            for token in ("image", "icon", "octet-stream", "png", "webp", "svg")
        ):
            return None
        if len(body) < 4:
            return None
        return favicon_hash(body)

    async def probe_many(self, host: str, ports: list[int]) -> list[HttpProbeResult]:
        return list(await asyncio.gather(*(self.probe(host, port) for port in ports)))


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


async def probe_target(
    host: str,
    ports: list[int],
    settings: Settings | None = None,
    *,
    limiter: TokenBucket | Any | None = None,
) -> list[HttpProbeResult]:
    probe = HttpProbe(settings, limiter=limiter)
    try:
        return await probe.probe_many(host, ports)
    finally:
        await probe.close()


__all__ = [
    "HttpProbe",
    "HttpProbeResult",
    "build_url",
    "extract_title",
    "favicon_hash",
    "port_scheme",
    "probe_target",
]
