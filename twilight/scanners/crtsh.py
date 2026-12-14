"""Passive subdomain discovery via Certificate Transparency (crt.sh).

No traffic is sent to the target.  The only outbound request goes to the public
crt.sh registry.  Hostnames are normalized (IDNA, lowercase) and strictly
validated against the scan domain boundary; wildcard certificates are unwrapped
into their base hostname.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any

import httpx

from twilight.core.config import Settings, get_settings
from twilight.core.validation import (
    TargetValidationError,
    is_within_domain,
    normalize_domain,
    normalize_hostname,
)

logger = logging.getLogger(__name__)


class CrtShError(RuntimeError):
    """Raised when the CT registry cannot be queried."""


@dataclass(slots=True)
class CertificateInfo:
    id: int | None
    common_name: str
    issuer: str
    not_before: str
    not_after: str


@dataclass(slots=True)
class CrtShResult:
    domain: str
    subdomains: list[str] = field(default_factory=list)
    certificates: list[CertificateInfo] = field(default_factory=list)
    wildcard_hosts: list[str] = field(default_factory=list)
    raw_entries: int = 0
    source_counts: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


class CrtShScanner:
    """Async client for ``https://crt.sh/?q=...&output=json``."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        client: httpx.AsyncClient | None = None,
        max_retries: int = 2,
    ) -> None:
        self.settings = settings or get_settings()
        self._client = client
        self._owns_client = client is None
        self.max_retries = max_retries

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.crtsh_timeout),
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

    async def fetch(self, domain: str, *, limit: int | None = None) -> list[dict[str, Any]]:
        target = normalize_domain(domain)
        client = await self._get_client()
        params = {"q": f"%.{target}", "output": "json"}
        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                response = await client.get(
                    self.settings.crtsh_url,
                    params=params,
                    headers={"Accept": "application/json"},
                )
                if response.status_code == 429 or response.status_code >= 500:
                    raise CrtShError(f"crt.sh returned HTTP {response.status_code}")
                response.raise_for_status()
                content_type = response.headers.get("content-type", "")
                text = response.text.strip()
                if not text:
                    return []
                if "json" not in content_type and not text.startswith(("[", "{")):
                    raise CrtShError("crt.sh returned a non-JSON response (possibly rate limited)")
                payload = response.json()
                if isinstance(payload, dict):
                    entries = payload.get("data") or payload.get("certificates") or []
                elif isinstance(payload, list):
                    entries = payload
                else:
                    raise CrtShError("unexpected crt.sh payload shape")
                if not isinstance(entries, list):
                    raise CrtShError("unexpected crt.sh entries shape")
                if limit is not None and len(entries) > limit:
                    entries = entries[:limit]
                return [entry for entry in entries if isinstance(entry, dict)]
            except (httpx.HTTPError, ValueError, CrtShError) as exc:
                last_error = exc
                if attempt >= self.max_retries:
                    break
                await asyncio.sleep(1.5 * (attempt + 1))
        logger.warning("crt.sh discovery failed for %s: %s", target, last_error)
        raise CrtShError(f"crt.sh discovery failed for {target}: {last_error}") from last_error

    async def fetch_certspotter(
        self, domain: str, *, limit: int | None = None
    ) -> list[dict[str, Any]]:
        """Query CertSpotter's public issuance feed (no API key required)."""

        if not self.settings.certspotter_enabled:
            return []
        target = normalize_domain(domain)
        client = await self._get_client()
        params = {
            "domain": target,
            "include_subdomains": "true",
            "expand": "dns_names",
        }
        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                response = await client.get(
                    self.settings.certspotter_url,
                    params=params,
                    headers={"Accept": "application/json"},
                )
                if response.status_code in {429, 500, 502, 503, 504}:
                    raise CrtShError(
                        f"CertSpotter returned HTTP {response.status_code}"
                    )
                response.raise_for_status()
                payload = response.json()
                if not isinstance(payload, list):
                    raise CrtShError("unexpected CertSpotter payload shape")
                entries = [item for item in payload if isinstance(item, dict)]
                if limit is not None and len(entries) > limit:
                    entries = entries[:limit]
                return entries
            except (httpx.HTTPError, ValueError, CrtShError) as exc:
                last_error = exc
                if attempt >= self.max_retries:
                    break
                await asyncio.sleep(1.2 * (attempt + 1))
        raise CrtShError(
            f"CertSpotter discovery failed for {target}: {last_error}"
        ) from last_error

    async def discover(self, domain: str, *, limit: int | None = None) -> CrtShResult:
        target = normalize_domain(domain)
        errors: list[str] = []
        crt_entries: list[dict[str, Any]] = []
        certspotter_entries: list[dict[str, Any]] = []
        tasks: list[Any] = [self.fetch(target, limit=limit)]
        if self.settings.certspotter_enabled:
            tasks.append(self.fetch_certspotter(target, limit=limit))
        results = await asyncio.gather(*tasks, return_exceptions=True)
        if results:
            if isinstance(results[0], BaseException):
                errors.append(f"crt.sh: {results[0]}")
            else:
                crt_entries = results[0]
        if len(results) > 1:
            if isinstance(results[1], BaseException):
                errors.append(f"CertSpotter: {results[1]}")
            else:
                certspotter_entries = results[1]
        if not crt_entries and not certspotter_entries and errors:
            raise CrtShError("; ".join(errors))

        entries = [*crt_entries, *certspotter_entries]
        names: set[str] = {target}
        wildcards: set[str] = set()
        certificates: list[CertificateInfo] = []
        seen_certificates: set[tuple[Any, ...]] = set()

        for entry in entries:
            values: list[str] = []
            for key in ("name_value", "common_name"):
                raw = entry.get(key)
                if isinstance(raw, str):
                    values.extend(raw.splitlines())
            raw_dns_names = entry.get("dns_names")
            if isinstance(raw_dns_names, list):
                values.extend(str(item) for item in raw_dns_names)
            for raw_name in values:
                candidate = raw_name.strip()
                if not candidate:
                    continue
                if candidate.startswith("*."):
                    normalized = normalize_hostname(candidate)
                    if normalized and is_within_domain(normalized, target):
                        wildcards.add(normalized)
                        names.add(normalized)
                    continue
                normalized = normalize_hostname(candidate)
                if normalized and is_within_domain(normalized, target):
                    names.add(normalized)

            cn = str(entry.get("common_name") or "").strip()
            identity = (entry.get("id"), cn, entry.get("not_after"))
            if cn and identity not in seen_certificates and len(certificates) < 500:
                seen_certificates.add(identity)
                certificates.append(
                    CertificateInfo(
                        id=_as_int(entry.get("id")),
                        common_name=cn,
                        issuer=str(
                            entry.get("issuer_name") or entry.get("issuer") or ""
                        )[:512],
                        not_before=str(entry.get("not_before") or ""),
                        not_after=str(entry.get("not_after") or ""),
                    )
                )

        ordered = sorted(names, key=lambda item: (item.count("."), item))[: limit or self.settings.max_subdomains]
        if target not in ordered:
            ordered.insert(0, target)
        return CrtShResult(
            domain=target,
            subdomains=ordered,
            certificates=certificates,
            wildcard_hosts=sorted(wildcards),
            raw_entries=len(entries),
            source_counts={
                "crt.sh": len(crt_entries),
                "certspotter": len(certspotter_entries),
            },
            errors=errors,
        )


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


async def discover_subdomains(
    domain: str,
    settings: Settings | None = None,
    *,
    client: httpx.AsyncClient | None = None,
) -> CrtShResult:
    """Functional wrapper used by the pipeline and tests."""

    scanner = CrtShScanner(settings, client=client)
    try:
        return await scanner.discover(domain)
    finally:
        if client is None:
            await scanner.close()


__all__ = [
    "CertificateInfo",
    "CrtShError",
    "CrtShResult",
    "CrtShScanner",
    "TargetValidationError",
    "discover_subdomains",
]
