"""Passive security-posture audit built from scan evidence.

The scanner deliberately reuses HTTP/TLS/DNS facts collected by the normal
recon pipeline and only performs a handful of polite GET requests for
``robots.txt``, ``sitemap.xml`` and ``security.txt``.  It never sends exploit
payloads and never mutates the target.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urljoin

import httpx

from twilight.core.config import Settings, get_settings
from twilight.core.ratelimit import TokenBucket
from twilight.scanners.dns_resolver import DnsAnswer, DnsScanner

SECURITY_HEADERS: tuple[tuple[str, str, str], ...] = (
    ("strict-transport-security", "HSTS", "high"),
    ("content-security-policy", "CSP", "high"),
    ("x-frame-options", "X-Frame-Options", "medium"),
    ("x-content-type-options", "X-Content-Type-Options", "medium"),
    ("referrer-policy", "Referrer-Policy", "low"),
)
WEAK_TLS_VERSIONS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLS 1.0", "TLS 1.1"})
CLOUD_CNAME_PATTERNS: tuple[tuple[str, str], ...] = (
    ("s3.amazonaws.com", "AWS S3"),
    ("s3-website-", "AWS S3 website"),
    ("elb.amazonaws.com", "AWS ELB"),
    ("github.io", "GitHub Pages"),
    ("herokuapp.com", "Heroku"),
    ("azurewebsites.net", "Azure App Service"),
    ("cloudapp.azure.com", "Azure Cloud App"),
    ("trafficmanager.net", "Azure Traffic Manager"),
    ("vercel.app", "Vercel"),
    ("now.sh", "Vercel"),
)
DMARC_POLICY = re.compile(r"\bp\s*=\s*(none|quarantine|reject)\b", re.IGNORECASE)
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass(slots=True)
class PostureFinding:
    id: str
    category: str
    severity: str
    title: str
    detail: str
    evidence: list[str] = field(default_factory=list)
    recommendation: str = ""
    status: str = "open"

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "status": self.status,
        }


@dataclass(slots=True)
class PostureReport:
    target: str
    generated_at: str
    score: int
    headers: dict[str, Any] = field(default_factory=dict)
    tls: dict[str, Any] = field(default_factory=dict)
    email: dict[str, Any] = field(default_factory=dict)
    web: dict[str, Any] = field(default_factory=dict)
    dns: dict[str, Any] = field(default_factory=dict)
    findings: list[PostureFinding] = field(default_factory=list)
    per_subdomain: dict[str, dict[str, Any]] = field(default_factory=dict)
    stats: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "generated_at": self.generated_at,
            "score": self.score,
            "headers": self.headers,
            "tls": self.tls,
            "email": self.email,
            "web": self.web,
            "dns": self.dns,
            "findings": [item.as_dict() for item in self.findings],
            "per_subdomain": self.per_subdomain,
            "stats": self.stats,
            "errors": self.errors,
        }


def _header_map(headers: Mapping[str, Any] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in (headers or {}).items():
        normalized = str(key).strip().lower()
        if normalized:
            result[normalized] = str(value)
    return result


def _dmarc_policy(records: Iterable[str]) -> str:
    for record in records:
        match = DMARC_POLICY.search(str(record))
        if match:
            return match.group(1).lower()
    return ""


def _cloud_provider(cname: str) -> str | None:
    lowered = str(cname or "").lower().rstrip(".")
    for pattern, provider in CLOUD_CNAME_PATTERNS:
        if pattern in lowered:
            return provider
    return None


def _record_status(answer: DnsAnswer) -> str:
    error = str(answer.error or "").lower()
    if "nxdomain" in error:
        return "nxdomain"
    if "noanswer" in error or "no answer" in error:
        return "no_answer"
    if error:
        return "error"
    if answer.resolved:
        return "resolved"
    return "no_answer"


class PostureScanner:
    """Audit already-observed assets without intrusive probing."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        client: httpx.AsyncClient | None = None,
        dns: DnsScanner | None = None,
        limiter: TokenBucket | Any | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._client = client
        self._owns_client = client is None
        self.dns = dns or DnsScanner(self.settings)
        self.limiter = limiter or TokenBucket(self.settings.probe_rate)

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.settings.posture_timeout),
                headers={
                    "User-Agent": self.settings.user_agent,
                    "Accept": "text/plain,text/xml,application/xml,*/*;q=0.5",
                    "Connection": "close",
                },
                follow_redirects=True,
                verify=False,
                trust_env=False,
            )
            self._owns_client = True
        return self._client

    async def close(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None

    async def _fetch_path(self, base_url: str, path: str) -> dict[str, Any]:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        await self.limiter.acquire()
        try:
            client = await self._get_client()
            async with client.stream("GET", url) as response:
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    if not chunk:
                        continue
                    remaining = self.settings.posture_max_body - total
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    total += min(len(chunk), remaining)
                    if total >= self.settings.posture_max_body:
                        break
                body = b"".join(chunks)
                return {
                    "url": str(response.url),
                    "status_code": response.status_code,
                    "present": response.status_code == 200 and bool(body),
                    "body": body[: self.settings.posture_max_body].decode(
                        "utf-8", errors="replace"
                    ),
                    "content_type": response.headers.get("content-type", ""),
                }
        except httpx.HTTPError as exc:
            return {
                "url": url,
                "status_code": None,
                "present": False,
                "body": "",
                "error": f"{type(exc).__name__}: {exc}"[:300],
            }

    def _base_urls(
        self, target: str, services: Sequence[Mapping[str, Any]]
    ) -> list[str]:
        urls: list[str] = []
        for service in services:
            url = str(service.get("url") or "").strip()
            if not url:
                continue
            if url not in urls:
                urls.append(url)
        if not urls:
            urls.append(f"https://{target}/")
        # Prefer services for the apex target and cap the extra GET surface.
        urls.sort(key=lambda value: (target not in value, "https://" not in value))
        return urls[:2]

    async def _security_txt(self, bases: Sequence[str]) -> dict[str, Any]:
        for base in bases:
            result = await self._fetch_path(base, "/.well-known/security.txt")
            if result.get("present"):
                contact = []
                expires = ""
                for line in str(result.get("body") or "").splitlines():
                    lowered = line.lower().strip()
                    if lowered.startswith("contact:"):
                        contact.append(line.split(":", 1)[1].strip())
                    elif lowered.startswith("expires:"):
                        expires = line.split(":", 1)[1].strip()
                return {
                    "present": True,
                    "url": result.get("url"),
                    "status_code": result.get("status_code"),
                    "contact": contact[:10],
                    "expires": expires,
                }
        return {
            "present": False,
            "url": urljoin(bases[0].rstrip("/") + "/", ".well-known/security.txt")
            if bases
            else "",
            "status_code": None,
            "contact": [],
            "expires": "",
        }

    async def _dangling_cnames(
        self, subdomains: Sequence[Mapping[str, Any]]
    ) -> list[dict[str, Any]]:
        candidates: list[tuple[str, str, str]] = []
        seen: set[str] = set()
        for subdomain in subdomains:
            name = str(subdomain.get("name") or "").strip()
            dns = subdomain.get("dns") if isinstance(subdomain.get("dns"), Mapping) else {}
            for cname in dns.get("CNAME") or []:
                value = str(cname or "").strip().rstrip(".")
                provider = _cloud_provider(value)
                if not provider or value.lower() in seen:
                    continue
                seen.add(value.lower())
                candidates.append((name, value, provider))
        findings: list[dict[str, Any]] = []
        for name, cname, provider in candidates[: self.settings.posture_max_dns_checks]:
            answer = await self.dns.resolve(cname)
            status = _record_status(answer)
            if status in {"nxdomain", "no_answer", "error"}:
                findings.append(
                    {
                        "subdomain": name,
                        "cname": cname,
                        "provider": provider,
                        "status": status,
                        "error": answer.error,
                    }
                )
        return findings

    def _header_checks(
        self,
        services: Sequence[Mapping[str, Any]],
        findings: list[PostureFinding],
        per_subdomain: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        hosts: list[dict[str, Any]] = []
        missing_all: list[str] = []
        for service in services:
            host = str(service.get("subdomain") or "")
            url = str(service.get("url") or "")
            headers = _header_map(service.get("headers") if isinstance(service.get("headers"), Mapping) else {})
            missing: list[str] = []
            present: dict[str, str] = {}
            for header, label, _severity in SECURITY_HEADERS:
                if header == "strict-transport-security" and not url.startswith("https://"):
                    continue
                value = headers.get(header)
                if value:
                    present[label] = value[:240]
                else:
                    missing.append(label)
            if missing:
                for label in missing:
                    if label not in missing_all:
                        missing_all.append(label)
                severity = (
                    "high"
                    if any(
                        item[1] in missing
                        for item in SECURITY_HEADERS
                        if item[2] == "high"
                    )
                    else "medium"
                )
                findings.append(
                    PostureFinding(
                        id=f"posture:headers:{host}:{service.get('port')}",
                        category="headers",
                        severity=severity,
                        title=f"Missing HTTP security headers on {host}",
                        detail=", ".join(missing),
                        evidence=[url],
                        recommendation="Add the missing headers at the reverse proxy or application layer.",
                    )
                )
            host_entry = {
                "subdomain": host,
                "url": url,
                "port": service.get("port"),
                "present": present,
                "missing": missing,
            }
            hosts.append(host_entry)
            per_subdomain.setdefault(host, {})["headers_missing"] = missing
        return {
            "checked": len(hosts),
            "missing": missing_all,
            "hosts": hosts,
        }

    def _tls_checks(
        self,
        services: Sequence[Mapping[str, Any]],
        findings: list[PostureFinding],
        per_subdomain: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        entries: list[dict[str, Any]] = []
        for service in services:
            tls = service.get("tls") if isinstance(service.get("tls"), Mapping) else {}
            if not tls.get("enabled"):
                continue
            certificate = tls.get("certificate") if isinstance(tls.get("certificate"), Mapping) else {}
            days = certificate.get("days_remaining")
            try:
                days_value = int(days) if days is not None else None
            except (TypeError, ValueError):
                days_value = None
            expired = bool(certificate.get("expired")) or (days_value is not None and days_value < 0)
            expiring_soon = days_value is not None and 0 <= days_value < 30
            version = str(tls.get("version") or "")
            weak = version in WEAK_TLS_VERSIONS
            host = str(service.get("subdomain") or "")
            url = str(service.get("url") or "")
            entry = {
                "subdomain": host,
                "url": url,
                "version": version,
                "days_remaining": days_value,
                "expired": expired,
                "expiring_soon": expiring_soon,
                "weak_protocol": weak,
            }
            entries.append(entry)
            per_subdomain.setdefault(host, {})["tls"] = entry
            if expired:
                findings.append(
                    PostureFinding(
                        id=f"posture:tls-expired:{host}",
                        category="tls",
                        severity="critical",
                        title=f"Expired TLS certificate on {host}",
                        detail=f"Certificate expired ({days_value} days remaining).",
                        evidence=[url],
                        recommendation="Renew and deploy the TLS certificate immediately.",
                    )
                )
            elif expiring_soon:
                findings.append(
                    PostureFinding(
                        id=f"posture:tls-expiring:{host}",
                        category="tls",
                        severity="high",
                        title=f"TLS certificate expires soon on {host}",
                        detail=f"{days_value} days remaining.",
                        evidence=[url],
                        recommendation="Renew the certificate before the 30-day expiry window closes.",
                    )
                )
            if weak:
                findings.append(
                    PostureFinding(
                        id=f"posture:tls-weak:{host}",
                        category="tls",
                        severity="high",
                        title=f"Weak TLS protocol on {host}",
                        detail=version,
                        evidence=[url],
                        recommendation="Disable TLS 1.0/1.1 and require TLS 1.2 or newer.",
                    )
                )
        return {
            "checked": len(entries),
            "expired": [entry for entry in entries if entry["expired"]],
            "expiring_soon": [entry for entry in entries if entry["expiring_soon"]],
            "weak_protocols": [entry for entry in entries if entry["weak_protocol"]],
            "hosts": entries,
        }

    def _email_checks(
        self,
        target: str,
        subdomains: Sequence[Mapping[str, Any]],
        findings: list[PostureFinding],
    ) -> dict[str, Any]:
        target_entry = next(
            (item for item in subdomains if str(item.get("name") or "").lower() == target.lower()),
            {},
        )
        dns = target_entry.get("dns") if isinstance(target_entry.get("dns"), Mapping) else {}
        osint = target_entry.get("osint") if isinstance(target_entry.get("osint"), Mapping) else {}
        spf = [str(item) for item in (dns.get("SPF") or osint.get("spf") or []) if item]
        dmarc = [str(item) for item in (dns.get("DMARC") or osint.get("dmarc") or []) if item]
        caa = list(dns.get("CAA") or osint.get("caa") or [])
        policy = _dmarc_policy(dmarc)
        if not spf:
            findings.append(
                PostureFinding(
                    id="posture:spf",
                    category="email",
                    severity="medium",
                    title="SPF record is missing",
                    detail=f"No SPF TXT record was observed for {target}.",
                    recommendation="Publish a restrictive SPF record and keep the include chain minimal.",
                )
            )
        if not dmarc:
            findings.append(
                PostureFinding(
                    id="posture:dmarc-missing",
                    category="email",
                    severity="high",
                    title="DMARC record is missing",
                    detail=f"No DMARC policy was observed for {target}.",
                    recommendation="Publish a DMARC record with p=quarantine or p=reject.",
                )
            )
        elif policy == "none":
            findings.append(
                PostureFinding(
                    id="posture:dmarc-none",
                    category="email",
                    severity="medium",
                    title="DMARC policy is p=none",
                    detail="DMARC is report-only and does not block spoofed mail.",
                    evidence=dmarc[:3],
                    recommendation="Move the DMARC policy to quarantine, then reject after monitoring.",
                )
            )
        if not caa:
            findings.append(
                PostureFinding(
                    id="posture:caa",
                    category="dns",
                    severity="low",
                    title="CAA record is missing",
                    detail=f"No CAA policy restricts certificate issuance for {target}.",
                    recommendation="Publish CAA records for the certificate authorities you actually use.",
                )
            )
        return {
            "spf_present": bool(spf),
            "spf": spf[:5],
            "dmarc_present": bool(dmarc),
            "dmarc_policy": policy or "none",
            "dmarc": dmarc[:5],
            "caa_present": bool(caa),
            "caa": caa[:10],
        }

    async def audit(
        self,
        target: str,
        *,
        subdomains: Sequence[Mapping[str, Any]] | None = None,
        services: Sequence[Mapping[str, Any]] | None = None,
    ) -> PostureReport:
        target = str(target or "").strip().lower()
        subdomains = list(subdomains or [])
        services = list(services or [])
        findings: list[PostureFinding] = []
        per_subdomain: dict[str, dict[str, Any]] = {}
        headers = self._header_checks(services, findings, per_subdomain)
        tls = self._tls_checks(services, findings, per_subdomain)
        email = self._email_checks(target, subdomains, findings)
        bases = self._base_urls(target, services)
        security_txt = await self._security_txt(bases)
        robots = await self._fetch_path(bases[0], "/robots.txt") if bases else {}
        sitemap = await self._fetch_path(bases[0], "/sitemap.xml") if bases else {}
        if not security_txt.get("present"):
            findings.append(
                PostureFinding(
                    id="posture:security-txt",
                    category="web",
                    severity="low",
                    title="security.txt is missing",
                    detail="No /.well-known/security.txt was served by the primary web endpoint.",
                    evidence=[security_txt.get("url") or ""],
                    recommendation="Publish a security.txt with a security contact and expiry date.",
                )
            )
        dangling = await self._dangling_cnames(subdomains)
        for item in dangling:
            findings.append(
                PostureFinding(
                    id=f"posture:dangling-cname:{item['subdomain']}",
                    category="dns",
                    severity="high",
                    title=f"Possible dangling CNAME on {item['subdomain']}",
                    detail=f"{item['cname']} ({item['provider']}) does not currently resolve.",
                    evidence=[item["subdomain"], item["cname"]],
                    recommendation="Remove the stale record or reclaim the cloud resource before it is abused.",
                )
            )
            per_subdomain.setdefault(item["subdomain"], {})["dangling_cnames"] = [item]

        findings.sort(key=lambda item: SEVERITY_RANK.get(item.severity, 0), reverse=True)
        stats = {
            "total": len(findings),
            "critical": sum(1 for item in findings if item.severity == "critical"),
            "high": sum(1 for item in findings if item.severity == "high"),
            "medium": sum(1 for item in findings if item.severity == "medium"),
            "low": sum(1 for item in findings if item.severity == "low"),
        }
        penalty = stats["critical"] * 25 + stats["high"] * 12 + stats["medium"] * 6 + stats["low"] * 2
        score = max(0, min(100, 100 - penalty))
        return PostureReport(
            target=target,
            generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            score=score,
            headers=headers,
            tls=tls,
            email=email,
            web={
                "security_txt": security_txt,
                "robots_txt": {
                    "url": robots.get("url"),
                    "status_code": robots.get("status_code"),
                    "present": bool(robots.get("present")),
                },
                "sitemap_xml": {
                    "url": sitemap.get("url"),
                    "status_code": sitemap.get("status_code"),
                    "present": bool(sitemap.get("present"))
                    and any(
                        marker in str(sitemap.get("body") or "").lower()
                        for marker in ("<urlset", "<sitemapindex")
                    ),
                },
            },
            dns={"dangling_cnames": dangling},
            findings=findings,
            per_subdomain=per_subdomain,
            stats=stats,
            errors=[],
        )


async def audit_posture(
    target: str,
    *,
    subdomains: Sequence[Mapping[str, Any]] | None = None,
    services: Sequence[Mapping[str, Any]] | None = None,
    settings: Settings | None = None,
    dns: DnsScanner | None = None,
    client: httpx.AsyncClient | None = None,
) -> PostureReport:
    scanner = PostureScanner(settings, dns=dns, client=client)
    try:
        return await scanner.audit(target, subdomains=subdomains, services=services)
    finally:
        await scanner.close()


__all__ = [
    "PostureFinding",
    "PostureReport",
    "PostureScanner",
    "audit_posture",
]
