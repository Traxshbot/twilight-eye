"""Asynchronous DNS inventory with wildcard detection.

Queries A/AAAA/CNAME/TXT/MX through ``dns.asyncresolver``.  Wildcard DNS is
detected by resolving random, almost certainly nonexistent labels; hosts whose
addresses only consist of wildcard answers are flagged (and later excluded from
active HTTP probing) to avoid fabricating assets.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
from dataclasses import dataclass, field
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver

from twilight.core.config import Settings, get_settings
from twilight.core.validation import normalize_domain, normalize_hostname

logger = logging.getLogger(__name__)

BRUTE_WORDLIST: tuple[str, ...] = (
    "www",
    "mail",
    "api",
    "app",
    "admin",
    "portal",
    "dev",
    "staging",
    "test",
    "vpn",
    "sso",
    "auth",
    "cdn",
    "static",
    "assets",
    "blog",
    "shop",
    "docs",
    "git",
    "gitlab",
    "jenkins",
    "grafana",
    "prometheus",
    "status",
    "support",
    "help",
    "m",
    "mobile",
    "beta",
    "demo",
    "download",
    "files",
    "media",
    "img",
    "ns1",
    "ns2",
    "smtp",
    "imap",
    "webmail",
    "intranet",
    "secure",
    "login",
    "dashboard",
    "console",
    "cloud",
    "storage",
    "db",
    "mysql",
    "postgres",
    "redis",
)

RECORD_TYPES = ("A", "AAAA", "CNAME", "TXT", "MX", "NS", "CAA")

SAAS_SIGNATURES: tuple[dict[str, Any], ...] = (
    {
        "id": "cloudflare",
        "name": "Cloudflare",
        "category": "CDN / WAF",
        "patterns": ("cloudflare.net", "cloudflare.com", "cloudflare-dns.com"),
    },
    {
        "id": "aws",
        "name": "Amazon Web Services",
        "category": "Cloud",
        "patterns": (
            "amazonaws.com",
            "awsdns",
            "cloudfront.net",
            "elb.amazonaws.com",
            "s3.amazonaws.com",
            "awsglobalaccelerator.com",
        ),
    },
    {
        "id": "azure",
        "name": "Microsoft Azure",
        "category": "Cloud",
        "patterns": (
            "azurewebsites.net",
            "cloudapp.azure.com",
            "azurefd.net",
            "trafficmanager.net",
            "blob.core.windows.net",
            "microsoftonline.com",
        ),
    },
    {
        "id": "gcp",
        "name": "Google Cloud",
        "category": "Cloud",
        "patterns": (
            "googlehosted.com",
            "googleusercontent.com",
            "appspot.com",
            "run.app",
            "storage.googleapis.com",
        ),
    },
    {
        "id": "vercel",
        "name": "Vercel",
        "category": "PaaS",
        "patterns": ("vercel-dns.com", "vercel.app", "now.sh"),
    },
    {
        "id": "github_pages",
        "name": "GitHub Pages",
        "category": "PaaS",
        "patterns": ("github.io", "github-pages", "github.com."),
    },
    {
        "id": "netlify",
        "name": "Netlify",
        "category": "PaaS",
        "patterns": ("netlify.app", "netlify.com", "netlifydns.com"),
    },
    {
        "id": "fastly",
        "name": "Fastly",
        "category": "CDN",
        "patterns": ("fastly.net", "fastlylb.net", "fastly.com"),
    },
    {
        "id": "akamai",
        "name": "Akamai",
        "category": "CDN",
        "patterns": ("akamai.net", "akamaiedge.net", "akamaitechnologies.com"),
    },
    {
        "id": "heroku",
        "name": "Heroku",
        "category": "PaaS",
        "patterns": ("herokudns.com", "herokuapp.com", "herokussl.com"),
    },
    {
        "id": "digitalocean",
        "name": "DigitalOcean",
        "category": "Cloud",
        "patterns": ("digitalocean.com", "ondigitalocean.app"),
    },
    {
        "id": "google_workspace",
        "name": "Google Workspace",
        "category": "Email / SaaS",
        "patterns": ("aspmx.l.google.com", "_spf.google.com", "googlemail.com"),
    },
    {
        "id": "microsoft365",
        "name": "Microsoft 365",
        "category": "Email / SaaS",
        "patterns": (
            "outlook.com",
            "protection.outlook.com",
            "spf.protection.outlook.com",
            "office365.com",
        ),
    },
    {
        "id": "shopify",
        "name": "Shopify",
        "category": "E-commerce",
        "patterns": ("myshopify.com", "shopify.com", "shopifycdn.com"),
    },
    {
        "id": "sendgrid",
        "name": "Twilio SendGrid",
        "category": "Email",
        "patterns": ("sendgrid.net", "sendgrid.com"),
    },
    {
        "id": "mailgun",
        "name": "Mailgun",
        "category": "Email",
        "patterns": ("mailgun.org", "mailgun.net"),
    },
    {
        "id": "zendesk",
        "name": "Zendesk",
        "category": "Support",
        "patterns": ("zendesk.com", "zendesk.com."),
    },
    {
        "id": "salesforce",
        "name": "Salesforce",
        "category": "CRM",
        "patterns": ("salesforce.com", "force.com", "salesforceliveagent.com"),
    },
    {
        "id": "hubspot",
        "name": "HubSpot",
        "category": "CRM",
        "patterns": ("hubspot.com", "hubspot.net", "hs-sites.com"),
    },
    {
        "id": "atlassian",
        "name": "Atlassian",
        "category": "SaaS",
        "patterns": ("atlassian.net", "atlassian.com"),
    },
    {
        "id": "stripe",
        "name": "Stripe",
        "category": "Payments",
        "patterns": ("stripe.com", "stripe.network"),
    },
)

VERIFICATION_TOKENS: tuple[tuple[str, str, str], ...] = (
    ("google-site-verification", "google", "Google Search Console"),
    ("msvalidate.01", "microsoft", "Microsoft 365 / Bing"),
    ("facebook-domain-verification", "meta", "Meta"),
    ("atlassian-domain-verification", "atlassian", "Atlassian"),
    ("adobe-idp-site-verification", "adobe", "Adobe"),
    ("shopify-verification", "shopify", "Shopify"),
    ("github-site-verification", "github", "GitHub"),
    ("stripe-verification", "stripe", "Stripe"),
    ("zoom-domain-verification", "zoom", "Zoom"),
    ("dropbox-domain-verification", "dropbox", "Dropbox"),
    ("slack-domain-verification", "slack", "Slack"),
    ("miro-verification", "miro", "Miro"),
    ("notion-domain-verification", "notion", "Notion"),
)


@dataclass(slots=True)
class MxRecord:
    preference: int
    exchange: str

    def as_text(self) -> str:
        return self.exchange


@dataclass(slots=True)
class CaaRecord:
    flags: int
    tag: str
    value: str

    def as_text(self) -> str:
        return f'{self.flags} {self.tag} "{self.value}"'

    def as_dict(self) -> dict[str, Any]:
        return {"flags": self.flags, "tag": self.tag, "value": self.value}


@dataclass(slots=True)
class SaasProvider:
    id: str
    name: str
    category: str
    evidence: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "evidence": self.evidence,
        }


@dataclass(slots=True)
class DnsAnswer:
    name: str
    a: list[str] = field(default_factory=list)
    aaaa: list[str] = field(default_factory=list)
    cname: list[str] = field(default_factory=list)
    txt: list[str] = field(default_factory=list)
    mx: list[MxRecord] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)
    caa: list[CaaRecord] = field(default_factory=list)
    dmarc: list[str] = field(default_factory=list)
    spf: list[str] = field(default_factory=list)
    verification: list[dict[str, str]] = field(default_factory=list)
    saas_providers: list[SaasProvider] = field(default_factory=list)
    ttl: int | None = None
    wildcard: bool = False
    error: str | None = None

    @property
    def addresses(self) -> list[str]:
        return [*self.a, *self.aaaa]

    @property
    def resolved(self) -> bool:
        return bool(
            self.addresses
            or self.cname
            or self.txt
            or self.mx
            or self.ns
            or self.caa
            or self.dmarc
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "A": self.a,
            "AAAA": self.aaaa,
            "CNAME": self.cname,
            "TXT": self.txt,
            "MX": [
                {"preference": record.preference, "exchange": record.exchange}
                for record in self.mx
            ],
            "NS": self.ns,
            "CAA": [record.as_dict() for record in self.caa],
            "DMARC": self.dmarc,
            "SPF": self.spf,
            "verification": self.verification,
            "saas_providers": [provider.as_dict() for provider in self.saas_providers],
            "ttl": self.ttl,
            "wildcard": self.wildcard,
            "resolved": self.resolved,
            "error": self.error,
        }


@dataclass(slots=True)
class WildcardInfo:
    domain: str
    detected: bool
    addresses: set[str] = field(default_factory=set)
    probes: list[str] = field(default_factory=list)


class DnsScanner:
    """Resolver wrapper with bounded concurrency and wildcard awareness."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        resolver: dns.asyncresolver.Resolver | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.resolver = resolver or self._build_resolver()
        self._semaphore = asyncio.Semaphore(self.settings.dns_concurrency)

    def _build_resolver(self) -> dns.asyncresolver.Resolver:
        resolver = dns.asyncresolver.Resolver(
            configure=not bool(self.settings.dns_resolvers)
        )
        resolver.timeout = self.settings.dns_timeout
        resolver.lifetime = self.settings.dns_lifetime
        if self.settings.dns_resolvers:
            resolver.nameservers = list(self.settings.dns_resolvers)
        return resolver

    async def _query(self, name: str, record_type: str) -> tuple[list[Any], int | None, BaseException | None]:
        async with self._semaphore:
            try:
                answer = await self.resolver.resolve(name, record_type, raise_on_no_answer=False)
                if answer.rrset is None:
                    return [], None, None
                return list(answer.rrset), int(getattr(answer.rrset, "ttl", 0) or 0) or None, None
            except (
                dns.resolver.NXDOMAIN,
                dns.resolver.NoAnswer,
                dns.resolver.NoNameservers,
                dns.resolver.LifetimeTimeout,
                dns.exception.Timeout,
            ) as exc:
                return [], None, exc
            except Exception as exc:  # noqa: BLE001 - DNS must never crash a scan
                return [], None, exc

    async def resolve(
        self,
        name: str,
        *,
        wildcard_addresses: set[str] | None = None,
        include_dmarc: bool = False,
    ) -> DnsAnswer:
        normalized = normalize_hostname(name)
        if normalized is None:
            return DnsAnswer(name=name, error="invalid hostname")
        result = DnsAnswer(name=normalized)
        first_error: BaseException | None = None
        record_types = list(RECORD_TYPES)
        queries = await asyncio.gather(
            *(self._query(normalized, record_type) for record_type in record_types)
        )
        dmarc_query = None
        if include_dmarc:
            dmarc_query = await self._query(f"_dmarc.{normalized}", "TXT")
        for record_type, (records, ttl, error) in zip(record_types, queries, strict=True):
            if ttl and result.ttl is None:
                result.ttl = ttl
            if error is not None and first_error is None:
                first_error = error
                if not isinstance(
                    error,
                    (
                        dns.resolver.NXDOMAIN,
                        dns.resolver.NoAnswer,
                        dns.resolver.NoNameservers,
                        dns.resolver.LifetimeTimeout,
                        dns.exception.Timeout,
                    ),
                ):
                    logger.debug("DNS %s %s error: %s", record_type, normalized, error)
            for record in records:
                text = record.to_text().strip()
                if record_type == "A":
                    result.a.append(text)
                elif record_type == "AAAA":
                    result.aaaa.append(text)
                elif record_type == "CNAME":
                    result.cname.append(text.rstrip("."))
                elif record_type == "TXT":
                    cleaned = _clean_txt(text)
                    result.txt.append(cleaned)
                    _classify_txt(cleaned, result)
                elif record_type == "MX":
                    preference = int(getattr(record, "preference", 0) or 0)
                    exchange = str(getattr(record, "exchange", "")).rstrip(".")
                    result.mx.append(MxRecord(preference=preference, exchange=exchange))
                elif record_type == "NS":
                    result.ns.append(text.rstrip("."))
                elif record_type == "CAA":
                    flags = int(getattr(record, "flags", 0) or 0)
                    tag = str(getattr(record, "tag", "") or "").lower()
                    value = str(getattr(record, "value", "") or "")
                    result.caa.append(CaaRecord(flags=flags, tag=tag, value=value))
        if dmarc_query is not None:
            records, ttl, error = dmarc_query
            if ttl and result.ttl is None:
                result.ttl = ttl
            if error is not None and first_error is None:
                first_error = error
            for record in records:
                text = _clean_txt(record.to_text().strip())
                if text.lower().startswith("v=dmarc1"):
                    result.dmarc.append(text)
        result.a = sorted(set(result.a))
        result.aaaa = sorted(set(result.aaaa))
        result.cname = sorted(set(result.cname))
        result.txt = sorted(set(result.txt))
        result.ns = sorted(set(result.ns))
        result.dmarc = sorted(set(result.dmarc))
        result.spf = sorted(set(result.spf))
        result.mx = sorted({(m.preference, m.exchange) for m in result.mx})
        result.mx = [MxRecord(preference=p, exchange=e) for p, e in result.mx]
        caa_seen: set[tuple[int, str, str]] = set()
        caa_unique: list[CaaRecord] = []
        for record in result.caa:
            key = (record.flags, record.tag, record.value)
            if key not in caa_seen:
                caa_seen.add(key)
                caa_unique.append(record)
        result.caa = sorted(caa_unique, key=lambda item: (item.tag, item.value))
        verification_seen: set[tuple[str, str]] = set()
        unique_verification: list[dict[str, str]] = []
        for token in result.verification:
            key = (token["provider"], token["token"])
            if key not in verification_seen:
                verification_seen.add(key)
                unique_verification.append(token)
        result.verification = unique_verification
        result.saas_providers = _detect_saas(result)
        if wildcard_addresses and result.addresses:
            result.wildcard = set(result.addresses).issubset(wildcard_addresses)
        if not result.resolved and isinstance(first_error, dns.resolver.NXDOMAIN):
            result.error = "NXDOMAIN"
        elif not result.resolved and first_error is not None:
            result.error = type(first_error).__name__
        return result

    async def detect_wildcard(self, domain: str, *, checks: int | None = None) -> WildcardInfo:
        target = normalize_domain(domain)
        count = checks if checks is not None else self.settings.dns_wildcard_checks
        addresses: set[str] = set()
        probes: list[str] = []
        for _ in range(max(1, count)):
            label = f"twilight-{secrets.token_hex(8)}"
            probe = f"{label}.{target}"
            probes.append(probe)
            answer = await self.resolve(probe)
            addresses.update(answer.addresses)
        return WildcardInfo(
            domain=target,
            detected=bool(addresses),
            addresses=addresses,
            probes=probes,
        )

    def brute_candidates(self, domain: str, words: list[str] | None = None) -> list[str]:
        target = normalize_domain(domain)
        vocabulary = words or list(BRUTE_WORDLIST)
        candidates: list[str] = []
        for word in vocabulary:
            label = word.strip().lower()
            if not label or any(ch in label for ch in " ./*"):
                continue
            candidate = f"{label}.{target}"
            if candidate not in candidates:
                candidates.append(candidate)
        return candidates

    async def resolve_many(
        self,
        names: list[str],
        *,
        wildcard_addresses: set[str] | None = None,
        dmarc_names: set[str] | None = None,
    ) -> list[DnsAnswer]:
        unique: list[str] = []
        seen: set[str] = set()
        for name in names:
            normalized = normalize_hostname(name)
            if normalized and normalized not in seen:
                seen.add(normalized)
                unique.append(normalized)
        dmarc_names = {value.lower() for value in (dmarc_names or set())}
        return list(
            await asyncio.gather(
                *(
                    self.resolve(
                        name,
                        wildcard_addresses=wildcard_addresses,
                        include_dmarc=name.lower() in dmarc_names,
                    )
                    for name in unique
                )
            )
        )


def _clean_txt(text: str) -> str:
    value = text.strip()
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1].replace('" "', "")
    return value[:1024]


def _classify_txt(value: str, result: DnsAnswer) -> None:
    lowered = value.lower().strip()
    if lowered.startswith("v=spf1"):
        if value not in result.spf:
            result.spf.append(value)
    if lowered.startswith("v=dmarc1"):
        if value not in result.dmarc:
            result.dmarc.append(value)
    for prefix, provider_id, provider_name in VERIFICATION_TOKENS:
        if not lowered.startswith(prefix.lower()):
            continue
        token = value.split("=", 1)[1].strip() if "=" in value else ""
        result.verification.append(
            {
                "provider": provider_id,
                "name": provider_name,
                "tag": prefix,
                "token": token[:256],
            }
        )
    for prefix, provider_id, provider_name in (
        ("_spf.google.com", "google_workspace", "Google Workspace"),
        ("spf.protection.outlook.com", "microsoft365", "Microsoft 365"),
        ("sendgrid.net", "sendgrid", "Twilio SendGrid"),
        ("mailgun.org", "mailgun", "Mailgun"),
    ):
        if prefix in lowered and not any(
            item["provider"] == provider_id for item in result.verification
        ):
            result.verification.append(
                {
                    "provider": provider_id,
                    "name": provider_name,
                    "tag": "spf",
                    "token": "",
                }
            )


def _detect_saas(result: DnsAnswer) -> list[SaasProvider]:
    candidates: list[tuple[str, str]] = []
    candidates.extend(("cname", value) for value in result.cname)
    candidates.extend(("ns", value) for value in result.ns)
    candidates.extend(("mx", record.exchange) for record in result.mx)
    candidates.extend(("spf", value) for value in result.spf)
    candidates.extend(("txt", value) for value in result.txt)
    for token in result.verification:
        candidates.append(("verification", token["tag"]))
    providers: dict[str, SaasProvider] = {}
    for signature in SAAS_SIGNATURES:
        evidence: list[str] = []
        patterns = tuple(str(value).lower() for value in signature["patterns"])
        for kind, value in candidates:
            lowered = value.lower()
            if any(pattern in lowered for pattern in patterns):
                marker = f"{kind}:{value[:160]}"
                if marker not in evidence:
                    evidence.append(marker)
        if evidence:
            providers[signature["id"]] = SaasProvider(
                id=signature["id"],
                name=signature["name"],
                category=signature["category"],
                evidence=evidence[:6],
            )
    for token in result.verification:
        provider_id = token["provider"]
        if not provider_id:
            continue
        existing = providers.get(provider_id)
        marker = f"verification:{token['tag']}"
        if existing is None:
            providers[provider_id] = SaasProvider(
                id=provider_id,
                name=token["name"],
                category="SaaS Verification",
                evidence=[marker],
            )
        elif marker not in existing.evidence:
            existing.evidence.append(marker)
    return sorted(providers.values(), key=lambda item: (item.category, item.name))


async def resolve_hosts(
    names: list[str],
    settings: Settings | None = None,
    *,
    wildcard_addresses: set[str] | None = None,
) -> list[DnsAnswer]:
    scanner = DnsScanner(settings)
    return await scanner.resolve_many(names, wildcard_addresses=wildcard_addresses)


__all__ = [
    "BRUTE_WORDLIST",
    "CaaRecord",
    "DnsAnswer",
    "DnsScanner",
    "MxRecord",
    "SAAS_SIGNATURES",
    "SaasProvider",
    "VERIFICATION_TOKENS",
    "WildcardInfo",
    "resolve_hosts",
]
