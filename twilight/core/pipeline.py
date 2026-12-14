"""Event-driven scan pipeline.

Stages:
``recon → dns → probe → fingerprint → intel`` (and optional ``ai``).

Each stage persists its own results, publishes typed events and degrades
gracefully when an external source is unavailable.  Only unexpected fatal
errors mark the whole scan as failed.
"""

from __future__ import annotations

import asyncio
import logging
import time
import traceback
from dataclasses import dataclass, field
from typing import Any

from twilight.core.config import Settings, get_settings
from twilight.core.database import Database
from twilight.core.events import EventBus, EventType, PipelineEvent, Stage
from twilight.core.ratelimit import TokenBucket
from twilight.core.repository import Repository
from twilight.core.validation import all_addresses_public
from twilight.intel.cache import IntelCache
from twilight.intel.cve_lookup import CveLookupService, EnrichedVulnerability, TechnologyRef
from twilight.scanners.crtsh import CrtShError, CrtShScanner
from twilight.scanners.dns_resolver import DnsAnswer, DnsScanner
from twilight.scanners.enrichment import EnrichmentScanner
from twilight.scanners.fingerprint import TechnologyFinding, fingerprint_service
from twilight.scanners.http_probe import HttpProbe, HttpProbeResult
from twilight.scanners.passive_osint import PassiveOsintScanner
from twilight.scanners.posture import PostureScanner

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class PipelineResult:
    scan_id: str
    status: str
    stats: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    warnings: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0


@dataclass(slots=True)
class _ProbedService:
    subdomain_id: int
    subdomain_name: str
    ip_id: int | None
    service_id: int
    result: HttpProbeResult


@dataclass(slots=True)
class _ScanContext:
    scan_id: str
    target: str
    exposure: str
    deep: bool
    brute: bool
    use_ai: bool
    max_subdomains: int = 0
    subdomain_ids: dict[str, int] = field(default_factory=dict)
    subdomain_meta: dict[str, dict[str, Any]] = field(default_factory=dict)
    answers: dict[str, DnsAnswer] = field(default_factory=dict)
    ip_ids: dict[str, int] = field(default_factory=dict)
    passive_urls: list[dict[str, str]] = field(default_factory=list)
    saas_providers: dict[str, dict[str, Any]] = field(default_factory=dict)
    ip_hosts: dict[str, list[str]] = field(default_factory=dict)
    limiter: TokenBucket | None = None
    probed: list[_ProbedService] = field(default_factory=list)
    technologies: list[TechnologyRef] = field(default_factory=list)
    vulnerabilities: list[EnrichedVulnerability] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    stage_timings: dict[str, float] = field(default_factory=dict)


class ScanPipeline:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        database: Database | None = None,
        repository: Repository | None = None,
        event_bus: EventBus | None = None,
        crtsh: CrtShScanner | None = None,
        passive_osint: PassiveOsintScanner | None = None,
        enrichment: EnrichmentScanner | None = None,
        posture: PostureScanner | None = None,
        dns: DnsScanner | None = None,
        http: HttpProbe | None = None,
        cache: IntelCache | None = None,
        cve_service: CveLookupService | None = None,
        oracle: Any | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.database = database
        self.repository = repository
        self.bus = event_bus or EventBus()
        self._crtsh = crtsh
        self._passive_osint = passive_osint
        self._enrichment = enrichment
        self._posture = posture
        self._dns = dns
        self._http = http
        self._cache = cache
        self._cve_service = cve_service
        self._oracle = oracle
        self._owns_database = False

    async def _ensure_repository(self) -> Repository:
        if self.repository is not None:
            return self.repository
        if self.database is None:
            self.database = Database(self.settings)
            await self.database.init()
            self._owns_database = True
        self.repository = Repository(self.database.session_factory)
        if self._cache is None:
            self._cache = IntelCache(self.database.session_factory)
        return self.repository

    async def _emit(
        self,
        event_type: EventType,
        scan_id: str,
        stage: Stage | None = None,
        message: str = "",
        **data: Any,
    ) -> None:
        await self.bus.publish(
            PipelineEvent(
                type=event_type,
                scan_id=scan_id,
                stage=stage,
                message=message,
                data=data,
            )
        )

    async def run(self, scan_id: str) -> PipelineResult:
        repo = await self._ensure_repository()
        scan = await repo.get_scan(scan_id)
        if scan is None:
            raise ValueError(f"scan not found: {scan_id}")
        if scan["status"] == "running":
            raise RuntimeError(f"scan already running: {scan_id}")
        started = time.monotonic()
        context = _ScanContext(
            scan_id=scan_id,
            target=scan["target"],
            exposure=scan.get("exposure") or self.settings.exposure,
            deep=bool(scan.get("deep")),
            brute=bool(scan.get("brute")),
            use_ai=bool(scan.get("use_ai")),
            max_subdomains=int(scan.get("max_subdomains") or 0),
        )
        await repo.set_scan_status(scan_id, "running", started=True, error=None, stats={"stage": "recon"})
        await self._emit(EventType.SCAN_STARTED, scan_id, message=f"scanning {context.target}")
        try:
            stages = (
                (Stage.RECON, self._recon),
                (Stage.DNS, self._dns_stage),
                (Stage.PROBE, self._probe_stage),
                (Stage.FINGERPRINT, self._fingerprint_stage),
                (Stage.POSTURE, self._posture_stage),
                (Stage.INTEL, self._intel_stage),
            )
            truncated = False
            for stage, handler in stages:
                remaining = self.settings.scan_timeout - (time.monotonic() - started)
                if remaining <= 1:
                    truncated = True
                    context.warnings.append(
                        f"scan timeout after {self.settings.scan_timeout:g}s; "
                        f"stage {stage.value} and later stages skipped"
                    )
                    break
                try:
                    await asyncio.wait_for(
                        self._run_stage(context, stage, handler, repo),
                        timeout=remaining,
                    )
                except asyncio.TimeoutError:
                    truncated = True
                    context.stage_timings[stage.value] = round(
                        time.monotonic() - started, 2
                    )
                    context.warnings.append(
                        f"scan timeout after {self.settings.scan_timeout:g}s "
                        f"during {stage.value}; using partial results"
                    )
                    await self._emit(
                        EventType.STAGE_FAILED,
                        scan_id,
                        stage,
                        f"{stage.value} timed out",
                        error="scan timeout",
                    )
                    break
            if context.use_ai and not truncated:
                remaining = self.settings.scan_timeout - (time.monotonic() - started)
                if remaining > 1:
                    try:
                        await asyncio.wait_for(
                            self._run_stage(context, Stage.AI, self._ai_stage, repo),
                            timeout=remaining,
                        )
                    except asyncio.TimeoutError:
                        context.warnings.append(
                            f"scan timeout after {self.settings.scan_timeout:g}s during ai"
                        )
            duration = time.monotonic() - started
            counts = await repo.finalize_scan(scan_id, "completed")
            counts.update(
                {
                    "stage": "completed",
                    "warnings": context.warnings,
                    "stage_timings": context.stage_timings,
                    "duration_seconds": round(duration, 2),
                }
            )
            await repo.update_scan_stats(scan_id, **counts)
            await self._emit(
                EventType.SCAN_COMPLETED,
                scan_id,
                message="scan completed",
                **counts,
            )
            return PipelineResult(
                scan_id=scan_id,
                status="completed",
                stats=counts,
                warnings=context.warnings,
                duration_seconds=round(duration, 2),
            )
        except Exception as exc:  # noqa: BLE001 - persisted, re-raised for caller
            logger.exception("scan %s failed", scan_id)
            duration = time.monotonic() - started
            error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=8)}"
            counts = await repo.finalize_scan(scan_id, "failed", error=error)
            counts.update(
                {
                    "stage": "failed",
                    "warnings": context.warnings,
                    "stage_timings": context.stage_timings,
                    "duration_seconds": round(duration, 2),
                }
            )
            await repo.update_scan_stats(scan_id, **counts)
            await self._emit(
                EventType.SCAN_FAILED,
                scan_id,
                message=str(exc),
                error=str(exc),
            )
            return PipelineResult(
                scan_id=scan_id,
                status="failed",
                stats=counts,
                error=error,
                warnings=context.warnings,
                duration_seconds=round(duration, 2),
            )
        finally:
            if self._owns_database and self.database is not None:
                await self.database.dispose()
                self._owns_database = False

    async def _run_stage(self, context: _ScanContext, stage: Stage, handler: Any, repo: Repository) -> None:
        started = time.monotonic()
        await self._emit(EventType.STAGE_STARTED, context.scan_id, stage, f"{stage.value} started")
        await repo.update_scan_stats(context.scan_id, stage=stage.value)
        try:
            await handler(context, repo)
            elapsed = round(time.monotonic() - started, 2)
            context.stage_timings[stage.value] = elapsed
            await self._emit(
                EventType.STAGE_COMPLETED,
                context.scan_id,
                stage,
                f"{stage.value} completed",
                duration_seconds=elapsed,
            )
        except Exception as exc:  # noqa: BLE001
            elapsed = round(time.monotonic() - started, 2)
            context.stage_timings[stage.value] = elapsed
            logger.exception("stage %s failed", stage.value)
            await self._emit(
                EventType.STAGE_FAILED,
                context.scan_id,
                stage,
                f"{stage.value} failed: {exc}",
                error=str(exc),
            )
            raise

    # ── Recon ────────────────────────────────────────────────────────────────
    async def _recon(self, context: _ScanContext, repo: Repository) -> None:
        names: dict[str, set[str]] = {context.target: {"target"}}
        source_counts: dict[str, int] = {}
        osint_errors: list[str] = []
        scanner = self._crtsh or CrtShScanner(self.settings)
        owns_scanner = self._crtsh is None
        try:
            result = await scanner.discover(context.target)
            for name in result.subdomains:
                names.setdefault(name, set()).add("certificate-transparency")
            for wildcard in result.wildcard_hosts:
                names.setdefault(wildcard, set()).add("certificate-transparency")
            source_counts.update(result.source_counts)
            osint_errors.extend(result.errors)
            context.warnings.append(
                "certificate sources returned "
                f"{result.raw_entries} entries "
                f"({len(result.subdomains)} unique names)"
            )
            for error in result.errors:
                context.warnings.append(f"certificate source degraded: {error}")
        except CrtShError as exc:
            context.warnings.append(f"certificate transparency unavailable: {exc}")
        finally:
            if owns_scanner:
                await scanner.close()

        passive = self._passive_osint
        owns_passive = passive is None and self.settings.passive_osint_enabled
        if passive is None and owns_passive:
            passive = PassiveOsintScanner(self.settings)
        if passive is not None and (owns_passive or self._passive_osint is not None):
            try:
                passive_result = await passive.discover(context.target)
                for name, sources in passive_result.subdomains.items():
                    names.setdefault(name, set()).update(sources)
                context.passive_urls.extend(passive_result.urls)
                source_counts.update(passive_result.source_counts)
                osint_errors.extend(passive_result.errors)
                context.warnings.append(
                    "passive OSINT returned "
                    f"{len(passive_result.subdomains)} hosts and "
                    f"{len(passive_result.urls)} historical URLs"
                )
                for error in passive_result.errors:
                    context.warnings.append(f"passive OSINT degraded: {error}")
            except Exception as exc:  # noqa: BLE001 - passive source must not fail a scan
                context.warnings.append(f"passive OSINT unavailable: {exc}")
            finally:
                if owns_passive:
                    await passive.close()

        limit = context.max_subdomains or self.settings.max_subdomains
        prioritized = sorted(
            names.items(),
            key=lambda item: (
                0 if item[0] == context.target else 1,
                0 if "certificate-transparency" in item[1] else 1,
                len(item[0]),
                item[0],
            ),
        )
        for name, sources in prioritized[:limit]:
            ordered_sources = sorted(sources) or ["recon"]
            subdomain_id = await repo.add_subdomain(
                context.scan_id, name, ordered_sources[0]
            )
            for source in ordered_sources[1:]:
                await repo.add_subdomain(context.scan_id, name, source)
            context.subdomain_ids[name] = subdomain_id
            context.subdomain_meta[name] = {
                "resolved": False,
                "wildcard": False,
                "sources": ordered_sources,
            }
        await repo.merge_scan_osint(
            context.scan_id,
            {
                "passive_sources": source_counts,
                "wayback_urls": context.passive_urls,
                "osint_errors": osint_errors,
            },
        )
        await repo.update_scan_stats(
            context.scan_id,
            subdomains=len(context.subdomain_ids),
            osint_sources=sum(source_counts.values()),
            stage="dns",
        )
        await self._emit(
            EventType.STAGE_PROGRESS,
            context.scan_id,
            Stage.RECON,
            f"{len(context.subdomain_ids)} candidate subdomains",
            count=len(context.subdomain_ids),
            urls=len(context.passive_urls),
        )

    # ── DNS ──────────────────────────────────────────────────────────────────
    async def _dns_stage(self, context: _ScanContext, repo: Repository) -> None:
        scanner = self._dns or DnsScanner(self.settings)
        wildcard = await scanner.detect_wildcard(context.target)
        if wildcard.detected:
            context.warnings.append(
                f"DNS wildcard detected for {context.target}: "
                f"{', '.join(sorted(wildcard.addresses))}"
            )
        candidates = list(context.subdomain_ids.keys())
        if context.brute:
            candidates.extend(scanner.brute_candidates(context.target))
        answers = await scanner.resolve_many(
            candidates,
            wildcard_addresses=wildcard.addresses,
            dmarc_names={context.target},
        )
        resolved_count = 0
        for answer in answers:
            name = answer.name
            known = name in context.subdomain_ids
            if not known:
                if not answer.resolved or answer.wildcard:
                    continue
                subdomain_id = await repo.add_subdomain(
                    context.scan_id, name, "brute", resolved=True, wildcard=answer.wildcard
                )
                context.subdomain_ids[name] = subdomain_id
                context.subdomain_meta[name] = {
                    "resolved": True,
                    "wildcard": answer.wildcard,
                    "sources": ["brute"],
                }
            subdomain_id = context.subdomain_ids[name]
            context.answers[name] = answer
            context.subdomain_meta[name]["resolved"] = answer.resolved
            context.subdomain_meta[name]["wildcard"] = answer.wildcard
            await repo.mark_subdomain_resolved(subdomain_id, answer.resolved, answer.wildcard)
            for address in answer.addresses:
                if address not in context.ip_ids:
                    context.ip_ids[address] = await repo.add_ip(context.scan_id, address)
                context.ip_hosts.setdefault(address, [])
                if name not in context.ip_hosts[address]:
                    context.ip_hosts[address].append(name)
            for address in answer.a:
                await repo.add_dns_record(
                    context.scan_id, subdomain_id, "A", address, ttl=answer.ttl
                )
            for address in answer.aaaa:
                await repo.add_dns_record(
                    context.scan_id, subdomain_id, "AAAA", address, ttl=answer.ttl
                )
            for cname in answer.cname:
                await repo.add_dns_record(
                    context.scan_id, subdomain_id, "CNAME", cname, ttl=answer.ttl
                )
            for txt in answer.txt:
                await repo.add_dns_record(
                    context.scan_id, subdomain_id, "TXT", txt, ttl=answer.ttl
                )
            for mx in answer.mx:
                await repo.add_dns_record(
                    context.scan_id,
                    subdomain_id,
                    "MX",
                    mx.exchange,
                    priority=mx.preference,
                    ttl=answer.ttl,
                )
            for nameserver in answer.ns:
                await repo.add_dns_record(
                    context.scan_id, subdomain_id, "NS", nameserver, ttl=answer.ttl
                )
            for caa in answer.caa:
                await repo.add_dns_record(
                    context.scan_id,
                    subdomain_id,
                    "CAA",
                    caa.as_text(),
                    ttl=answer.ttl,
                )
            for dmarc in answer.dmarc:
                await repo.add_dns_record(
                    context.scan_id,
                    subdomain_id,
                    "DMARC",
                    dmarc,
                    ttl=answer.ttl,
                )
            saas_payload = [provider.as_dict() for provider in answer.saas_providers]
            for provider in saas_payload:
                provider_id = str(provider.get("id") or "")
                if provider_id:
                    context.saas_providers[provider_id] = provider
            await repo.merge_subdomain_osint(
                subdomain_id,
                {
                    "ns": answer.ns,
                    "caa": [caa.as_dict() for caa in answer.caa],
                    "spf": answer.spf,
                    "dmarc": answer.dmarc,
                    "verification": answer.verification,
                    "saas": saas_payload,
                },
            )
            if answer.resolved:
                resolved_count += 1
        await repo.merge_scan_osint(
            context.scan_id,
            {"saas": list(context.saas_providers.values())},
        )
        enrichment = self._enrichment
        owns_enrichment = enrichment is None and self.settings.enrichment_enabled
        if enrichment is None and owns_enrichment:
            enrichment = EnrichmentScanner(self.settings, cache=self._cache)
        if enrichment is not None and (owns_enrichment or self._enrichment is not None):
            try:
                enriched = await enrichment.enrich_domain(
                    context.target, list(context.ip_ids.keys())
                )
                for address, data in enriched.ips.items():
                    ip_id = context.ip_ids.get(address)
                    if ip_id is not None:
                        await repo.merge_ip_osint(ip_id, data)
                await repo.merge_scan_osint(
                    context.scan_id,
                    {
                        "rdap": enriched.rdap,
                        "enrichment": {
                            "source_counts": enriched.source_counts,
                            "errors": enriched.errors,
                        },
                    },
                )
                for error in enriched.errors:
                    context.warnings.append(f"OSINT enrichment degraded: {error}")
                if enriched.rdap:
                    context.warnings.append(
                        f"RDAP registrar: {enriched.rdap.get('registrar') or 'unknown'}"
                    )
            except Exception as exc:  # noqa: BLE001 - enrichment must not fail a scan
                context.warnings.append(f"OSINT enrichment unavailable: {exc}")
            finally:
                if owns_enrichment:
                    await enrichment.close()
        await repo.update_scan_stats(
            context.scan_id,
            subdomains=len(context.subdomain_ids),
            resolved_subdomains=resolved_count,
            ips=len(context.ip_ids),
            wildcard_detected=wildcard.detected,
            saas_providers=len(context.saas_providers),
            stage="probe",
        )
        await self._emit(
            EventType.STAGE_PROGRESS,
            context.scan_id,
            Stage.DNS,
            f"{resolved_count} resolved subdomains, {len(context.ip_ids)} IPs",
            resolved=resolved_count,
            ips=len(context.ip_ids),
            wildcard=wildcard.detected,
            saas=len(context.saas_providers),
        )

    # ── HTTP probe ───────────────────────────────────────────────────────────
    async def _probe_stage(self, context: _ScanContext, repo: Repository) -> None:
        limiter = context.limiter or TokenBucket(self.settings.probe_rate)
        context.limiter = limiter
        probe = self._http or HttpProbe(self.settings, limiter=limiter)
        owns_probe = self._http is None
        ports = self.settings.scan_ports(context.deep)
        candidates = [
            name
            for name in context.subdomain_ids
            if context.subdomain_meta.get(name, {}).get("resolved")
            and not context.subdomain_meta.get(name, {}).get("wildcard")
        ]
        probe_hosts: list[str] = []
        skipped_private: list[str] = []
        for name in candidates:
            answer = context.answers.get(name)
            addresses = answer.addresses if answer else []
            if self.settings.allow_private_targets:
                probe_hosts.append(name)
            elif all_addresses_public(addresses):
                probe_hosts.append(name)
            else:
                skipped_private.append(name)
        if skipped_private:
            context.warnings.append(
                f"skipped HTTP probing for {len(skipped_private)} host(s) with "
                "private/reserved/unknown addresses (TWILIGHT_ALLOW_PRIVATE_TARGETS=false)"
            )
        if not probe_hosts:
            context.warnings.append("no resolved non-wildcard public hosts to probe")
        try:
            for name in probe_hosts:
                results = await probe.probe_many(name, ports)
                ip_id = None
                answer = context.answers.get(name)
                if answer and answer.addresses:
                    ip_id = context.ip_ids.get(answer.addresses[0])
                for result in results:
                    if not result.open:
                        continue
                    service_id = await repo.add_service(
                        context.scan_id,
                        context.subdomain_ids[name],
                        port=result.port,
                        scheme=result.scheme,
                        url=result.url,
                        open=result.open,
                        status_code=result.status_code,
                        title=result.title,
                        server=result.server,
                        headers=result.headers,
                        tls=result.tls.as_dict() if result.tls else {},
                        favicon_hash=result.favicon_hash,
                        error=result.error,
                        ip_id=ip_id,
                    )
                    context.probed.append(
                        _ProbedService(
                            subdomain_id=context.subdomain_ids[name],
                            subdomain_name=name,
                            ip_id=ip_id,
                            service_id=service_id,
                            result=result,
                        )
                    )
                await self._emit(
                    EventType.STAGE_PROGRESS,
                    context.scan_id,
                    Stage.PROBE,
                    f"probed {name}",
                    host=name,
                    open_services=sum(1 for item in context.probed if item.subdomain_name == name),
                )
        finally:
            if owns_probe:
                await probe.close()
        await repo.update_scan_stats(
            context.scan_id,
            services=len(context.probed),
            stage="fingerprint",
        )

    # ── Fingerprint ──────────────────────────────────────────────────────────
    async def _fingerprint_stage(self, context: _ScanContext, repo: Repository) -> None:
        seen: set[tuple[int, str]] = set()
        for probed in context.probed:
            findings: list[TechnologyFinding] = fingerprint_service(probed.result)
            for finding in findings:
                key = (probed.service_id, finding.cpe)
                if key in seen:
                    continue
                seen.add(key)
                tech_id = await repo.add_technology(
                    context.scan_id,
                    probed.service_id,
                    name=finding.name,
                    vendor=finding.vendor,
                    product=finding.product,
                    version=finding.version,
                    cpe=finding.cpe,
                    confidence=finding.confidence,
                    evidence=finding.evidence,
                )
                context.technologies.append(
                    TechnologyRef(
                        id=tech_id,
                        name=finding.name,
                        vendor=finding.vendor,
                        product=finding.product,
                        version=finding.version,
                        cpe=finding.cpe,
                    )
                )
        await repo.update_scan_stats(
            context.scan_id,
            technologies=len(context.technologies),
            stage="intel",
        )
        await self._emit(
            EventType.STAGE_PROGRESS,
            context.scan_id,
            Stage.FINGERPRINT,
            f"{len(context.technologies)} technologies identified",
            technologies=len(context.technologies),
        )

    # ── Posture ──────────────────────────────────────────────────────────────
    async def _posture_stage(self, context: _ScanContext, repo: Repository) -> None:
        if not self.settings.posture_enabled:
            await repo.update_scan_stats(
                context.scan_id, posture_findings=0, posture_score=100, stage="intel"
            )
            return
        subdomains: list[dict[str, Any]] = []
        for name, subdomain_id in context.subdomain_ids.items():
            answer = context.answers.get(name)
            subdomains.append(
                {
                    "id": subdomain_id,
                    "name": name,
                    "dns": answer.as_dict() if answer else {},
                    "osint": {},
                }
            )
        services = [
            {
                "subdomain": probed.subdomain_name,
                "port": probed.result.port,
                "url": probed.result.url,
                "headers": probed.result.headers,
                "tls": probed.result.tls.as_dict() if probed.result.tls else {},
            }
            for probed in context.probed
            if probed.result.open
        ]
        scanner = self._posture or PostureScanner(
            self.settings,
            dns=self._dns,
            limiter=context.limiter or TokenBucket(self.settings.probe_rate),
        )
        owns_scanner = self._posture is None
        posture: dict[str, Any] = {}
        try:
            report = await scanner.audit(
                context.target, subdomains=subdomains, services=services
            )
            posture = report.as_dict()
            await repo.merge_scan_osint(
                context.scan_id, {"posture": posture}
            )
            for name, payload in report.per_subdomain.items():
                subdomain_id = context.subdomain_ids.get(name)
                if subdomain_id is not None and payload:
                    await repo.merge_subdomain_osint(
                        subdomain_id, {"posture": payload}
                    )
            for error in report.errors:
                context.warnings.append(f"posture audit degraded: {error}")
        except Exception as exc:  # noqa: BLE001 - posture must not fail a scan
            context.warnings.append(f"posture audit unavailable: {exc}")
            logger.warning("posture audit failed for %s: %s", context.scan_id, exc)
        finally:
            if owns_scanner:
                await scanner.close()
        await repo.update_scan_stats(
            context.scan_id,
            posture_findings=int((posture.get("stats") or {}).get("total", 0)),
            posture_score=int(posture.get("score", 0)),
            stage="intel",
        )
        await self._emit(
            EventType.STAGE_PROGRESS,
            context.scan_id,
            Stage.POSTURE,
            f"{(posture.get('stats') or {}).get('total', 0)} posture findings",
            findings=int((posture.get("stats") or {}).get("total", 0)),
            score=int(posture.get("score", 0)),
        )

    # ── Intel ────────────────────────────────────────────────────────────────
    async def _intel_stage(self, context: _ScanContext, repo: Repository) -> None:
        if not context.technologies:
            context.warnings.append("no technologies identified; CVE enrichment skipped")
            await repo.update_scan_stats(context.scan_id, vulnerabilities=0, stage="ai")
            return
        owns_service = self._cve_service is None
        service = self._cve_service
        if service is None:
            cache = self._cache
            if cache is None and self.database is not None:
                cache = IntelCache(self.database.session_factory)
            service = CveLookupService(
                self.settings,
                cache=cache,
                max_concurrency=self.settings.concurrency,
            )
        try:
            enriched = await service.enrich_technologies(
                context.technologies, exposure=context.exposure
            )
            context.vulnerabilities = list(enriched)
            await repo.add_vulnerabilities(
                context.scan_id,
                [item.as_db_dict() for item in enriched],
                exposure=context.exposure,
            )
        finally:
            if owns_service:
                await service.close()
        await repo.update_scan_stats(
            context.scan_id,
            vulnerabilities=len({item.cve_id for item in context.vulnerabilities}),
            cve_records=len(context.vulnerabilities),
            stage="ai" if context.use_ai else "completed",
        )
        await self._emit(
            EventType.STAGE_PROGRESS,
            context.scan_id,
            Stage.INTEL,
            f"{len({item.cve_id for item in context.vulnerabilities})} CVEs correlated",
            cves=len({item.cve_id for item in context.vulnerabilities}),
            kev=len({item.cve_id for item in context.vulnerabilities if item.kev}),
        )

    # ── AI ───────────────────────────────────────────────────────────────────
    async def _ai_stage(self, context: _ScanContext, repo: Repository) -> None:
        from twilight.ai.oracle import AIOracle

        await self._emit(EventType.STAGE_STARTED, context.scan_id, Stage.AI, "ai started")
        started = time.monotonic()
        oracle = self._oracle or AIOracle(self.settings, repository=repo)
        owns_oracle = self._oracle is None
        try:
            report = await oracle.run(context.scan_id)
            if report.get("status") == "failed":
                context.warnings.append(f"AI triage failed: {report.get('error')}")
            context.stage_timings["ai"] = round(time.monotonic() - started, 2)
            await self._emit(
                EventType.STAGE_COMPLETED,
                context.scan_id,
                Stage.AI,
                "ai completed" if report.get("status") == "completed" else "ai failed",
                status=report.get("status"),
            )
        except Exception as exc:  # noqa: BLE001 - AI must never fail a scan
            context.warnings.append(f"AI triage failed: {type(exc).__name__}: {exc}")
            logger.warning("AI stage failed for %s: %s", context.scan_id, exc)
            await self._emit(
                EventType.STAGE_FAILED,
                context.scan_id,
                Stage.AI,
                f"ai failed: {exc}",
                error=str(exc),
            )
        finally:
            if owns_oracle:
                await oracle.close()


async def run_scan(
    scan_id: str,
    settings: Settings | None = None,
    *,
    database: Database | None = None,
    event_bus: EventBus | None = None,
    **pipeline_kwargs: Any,
) -> PipelineResult:
    pipeline = ScanPipeline(
        settings,
        database=database,
        event_bus=event_bus,
        **pipeline_kwargs,
    )
    return await pipeline.run(scan_id)


__all__ = ["PipelineResult", "ScanPipeline", "run_scan"]
