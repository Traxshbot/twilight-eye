"""Passive infrastructure enrichment: RDAP, RIPE Stat and Shodan InternetDB.

No active traffic is sent to the scanned hosts.  RDAP, RIPE Stat, InternetDB
and the optional full Shodan Host API are public registries / telemetry
services.  Every provider is optional and failures are reported individually.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any

import httpx

from twilight.core.config import Settings, get_settings
from twilight.intel.cache import IntelCache

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class EnrichmentResult:
    domain: str
    rdap: dict[str, Any] = field(default_factory=dict)
    ips: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    source_counts: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "rdap": self.rdap,
            "ips": self.ips,
            "errors": self.errors,
            "source_counts": self.source_counts,
        }


class EnrichmentScanner:
    """Fetch public registration and network intelligence for a domain."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        client: httpx.AsyncClient | None = None,
        cache: IntelCache | None = None,
        concurrency: int | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._client = client
        self._owns_client = client is None
        self.cache = cache
        self._semaphore = asyncio.Semaphore(
            concurrency or self.settings.osint_concurrency
        )

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.osint_timeout),
                headers={
                    "User-Agent": self.settings.user_agent,
                    "Accept": "application/json, application/rdap+json;q=0.9, */*;q=0.5",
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

    async def _get_json(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        allow_404: bool = False,
    ) -> Any | None:
        client = await self._get_client()
        async with self._semaphore:
            response = await client.get(url, params=params)
        if response.status_code == 404 and allow_404:
            return None
        response.raise_for_status()
        return response.json()

    async def _cached(
        self, key: str, ttl: int, loader: Any
    ) -> Any | None:
        if self.cache is not None and ttl > 0:
            cached = await self.cache.get_json(key)
            if cached is not None:
                return cached
        value = await loader()
        if value is not None and self.cache is not None and ttl > 0:
            await self.cache.set_json(key, value, ttl)
        return value

    async def rdap(self, domain: str) -> dict[str, Any]:
        async def load() -> dict[str, Any]:
            url = f"{self.settings.rdap_url.rstrip('/')}/{domain}"
            payload = await self._get_json(url, allow_404=True)
            if not isinstance(payload, dict):
                return {}
            registrar = ""
            entities = payload.get("entities") or []
            for entity in entities:
                if not isinstance(entity, dict):
                    continue
                roles = [str(item).lower() for item in entity.get("roles") or []]
                if "registrar" not in roles:
                    continue
                vcard = entity.get("vcardArray") or []
                if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                    for field_entry in vcard[1]:
                        if (
                            isinstance(field_entry, list)
                            and len(field_entry) >= 4
                            and str(field_entry[0]).lower() == "fn"
                        ):
                            registrar = str(field_entry[3])
                            break
                if not registrar:
                    registrar = str(entity.get("handle") or "")
                if registrar:
                    break
            events: dict[str, str] = {}
            for event in payload.get("events") or []:
                if isinstance(event, dict) and event.get("eventAction"):
                    events[str(event["eventAction"]).lower()] = str(
                        event.get("eventDate") or ""
                    )
            nameservers = [
                str(item.get("ldhName") or "")
                for item in payload.get("nameservers") or []
                if isinstance(item, dict)
            ]
            return {
                "domain": str(payload.get("ldhName") or domain).lower(),
                "registrar": registrar,
                "statuses": [str(item) for item in payload.get("status") or []],
                "created": events.get("registration"),
                "updated": events.get("last changed") or events.get("last update"),
                "expires": events.get("expiration"),
                "nameservers": sorted(item for item in nameservers if item),
                "source": "RDAP",
            }

        try:
            value = await self._cached(
                f"osint:rdap:{domain}", self.settings.osint_cache_ttl, load
            )
            return value if isinstance(value, dict) else {}
        except Exception as exc:  # noqa: BLE001 - enrichment is best effort
            logger.warning("RDAP lookup failed for %s: %s", domain, exc)
            raise

    async def asn_overview(self, asn: str) -> dict[str, Any]:
        async def load() -> dict[str, Any]:
            payload = await self._get_json(
                self.settings.ripeatlas_as_url,
                params={"resource": asn, "sourceapp": "twilight-eye"},
            )
            data = payload.get("data") if isinstance(payload, dict) else {}
            if not isinstance(data, dict):
                return {}
            return {
                "asn": str(data.get("asn") or asn),
                "name": str(
                    data.get("holder")
                    or data.get("name")
                    or data.get("description")
                    or ""
                ),
                "source": "RIPEStat",
            }

        try:
            value = await self._cached(
                f"osint:asn:{asn}", self.settings.osint_cache_ttl, load
            )
            return value if isinstance(value, dict) else {}
        except Exception as exc:  # noqa: BLE001
            logger.warning("RIPE Stat ASN lookup failed for %s: %s", asn, exc)
            raise

    async def network(self, ip: str) -> dict[str, Any]:
        async def load() -> dict[str, Any]:
            payload = await self._get_json(
                self.settings.ripeatlas_network_url,
                params={"resource": ip, "sourceapp": "twilight-eye"},
            )
            data = payload.get("data") if isinstance(payload, dict) else {}
            if not isinstance(data, dict):
                return {}
            asns = [str(item) for item in data.get("asns") or []]
            origin = str(data.get("origin") or "")
            asn = origin.replace("AS", "") if origin.upper().startswith("AS") else ""
            if not asn and asns:
                asn = asns[0].replace("AS", "").strip()
            return {
                "asn": asn,
                "asns": asns,
                "prefix": str(data.get("prefix") or ""),
                "origin": origin,
                "source": "RIPEStat",
            }

        try:
            value = await self._cached(
                f"osint:network:{ip}", self.settings.osint_cache_ttl, load
            )
            return value if isinstance(value, dict) else {}
        except Exception as exc:  # noqa: BLE001
            logger.warning("RIPE Stat network lookup failed for %s: %s", ip, exc)
            raise

    async def internetdb(self, ip: str) -> dict[str, Any]:
        async def load() -> dict[str, Any]:
            url = f"{self.settings.internetdb_url.rstrip('/')}/{ip}"
            payload = await self._get_json(url, allow_404=True)
            if not isinstance(payload, dict):
                return {}
            return {
                "ports": sorted(int(item) for item in payload.get("ports") or []),
                "hostnames": [str(item) for item in payload.get("hostnames") or []],
                "tags": [str(item) for item in payload.get("tags") or []],
                "cpes": [str(item) for item in payload.get("cpes") or []],
                "vulns": [str(item) for item in payload.get("vulns") or []],
                "source": "Shodan InternetDB",
            }

        try:
            value = await self._cached(
                f"osint:internetdb:{ip}", self.settings.osint_cache_ttl, load
            )
            return value if isinstance(value, dict) else {}
        except Exception as exc:  # noqa: BLE001
            logger.warning("Shodan InternetDB lookup failed for %s: %s", ip, exc)
            raise

    async def shodan_host(self, ip: str) -> dict[str, Any]:
        if not self.settings.shodan_api_key:
            return {}

        async def load() -> dict[str, Any]:
            payload = await self._get_json(
                f"{self.settings.shodan_api_base.rstrip('/')}/shodan/host/{ip}",
                params={"key": self.settings.shodan_api_key},
                allow_404=True,
            )
            if not isinstance(payload, dict):
                return {}
            return {
                "org": str(payload.get("org") or ""),
                "isp": str(payload.get("isp") or ""),
                "asn": str(payload.get("asn") or ""),
                "os": str(payload.get("os") or ""),
                "country": str(payload.get("country_name") or ""),
                "city": str(payload.get("city") or ""),
                "domains": [str(item) for item in payload.get("domains") or []],
                "hostnames": [str(item) for item in payload.get("hostnames") or []],
                "tags": [str(item) for item in payload.get("tags") or []],
                "ports": sorted(int(item) for item in payload.get("ports") or []),
                "vulns": sorted(str(item) for item in (payload.get("vulns") or {})),
                "source": "Shodan Host API",
            }

        try:
            value = await self._cached(
                f"osint:shodan:{ip}", self.settings.osint_cache_ttl, load
            )
            return value if isinstance(value, dict) else {}
        except Exception as exc:  # noqa: BLE001
            logger.warning("Shodan Host API lookup failed for %s: %s", ip, exc)
            raise

    async def enrich_ip(self, ip: str) -> dict[str, Any]:
        network_task = self.network(ip)
        internetdb_task = self.internetdb(ip)
        shodan_task = self.shodan_host(ip)
        outcomes = await asyncio.gather(
            network_task, internetdb_task, shodan_task, return_exceptions=True
        )
        network = outcomes[0] if isinstance(outcomes[0], dict) else {}
        internetdb = outcomes[1] if isinstance(outcomes[1], dict) else {}
        shodan = outcomes[2] if isinstance(outcomes[2], dict) else {}
        errors = [
            f"{label}: {type(outcome).__name__}: {outcome}"
            for label, outcome in zip(
                ("network", "internetdb", "shodan"), outcomes, strict=True
            )
            if isinstance(outcome, BaseException)
        ]
        asn = str(network.get("asn") or shodan.get("asn") or "").replace("AS", "")
        overview: dict[str, Any] = {}
        if asn:
            try:
                overview = await self.asn_overview(asn)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"asn: {type(exc).__name__}: {exc}")
        data = {
            "network": network,
            "internetdb": internetdb,
            "shodan": shodan,
            "asn": asn,
            "asn_name": str(overview.get("name") or ""),
            "org": str(shodan.get("org") or overview.get("name") or ""),
            "prefix": str(network.get("prefix") or ""),
            "ports": sorted(
                set(internetdb.get("ports") or []) | set(shodan.get("ports") or [])
            ),
            "hostnames": sorted(
                set(internetdb.get("hostnames") or [])
                | set(shodan.get("hostnames") or [])
            ),
            "tags": sorted(
                set(internetdb.get("tags") or []) | set(shodan.get("tags") or [])
            ),
            "cpes": sorted(set(internetdb.get("cpes") or [])),
            "vulns": sorted(
                set(internetdb.get("vulns") or []) | set(shodan.get("vulns") or [])
            ),
            "errors": errors,
            "source_counts": {
                "network": 1 if network else 0,
                "internetdb": 1 if internetdb else 0,
                "shodan": 1 if shodan else 0,
                "asn": 1 if overview else 0,
            },
        }
        return data

    async def enrich_domain(
        self, domain: str, ips: list[str] | None = None
    ) -> EnrichmentResult:
        result = EnrichmentResult(domain=domain)
        unique_ips = []
        for ip in ips or []:
            value = str(ip).strip()
            if value and value not in unique_ips:
                unique_ips.append(value)
        unique_ips = unique_ips[: self.settings.osint_max_ips]
        rdap_task = self.rdap(domain)
        ip_tasks = [self.enrich_ip(ip) for ip in unique_ips]
        outcomes = await asyncio.gather(rdap_task, *ip_tasks, return_exceptions=True)
        if isinstance(outcomes[0], BaseException):
            result.errors.append(f"rdap: {type(outcomes[0]).__name__}: {outcomes[0]}")
        elif isinstance(outcomes[0], dict):
            result.rdap = outcomes[0]
        for ip, outcome in zip(unique_ips, outcomes[1:], strict=True):
            if isinstance(outcome, BaseException):
                result.errors.append(f"{ip}: {type(outcome).__name__}: {outcome}")
                result.ips[ip] = {"errors": [str(outcome)]}
            elif isinstance(outcome, dict):
                result.ips[ip] = outcome
                result.errors.extend(outcome.get("errors") or [])
        result.source_counts = {
            "rdap": 1 if result.rdap else 0,
            "ips": len(result.ips),
            "internetdb": sum(
                1 for item in result.ips.values() if item.get("internetdb")
            ),
            "shodan": sum(1 for item in result.ips.values() if item.get("shodan")),
            "asn": sum(1 for item in result.ips.values() if item.get("asn")),
        }
        return result


__all__ = ["EnrichmentResult", "EnrichmentScanner"]
