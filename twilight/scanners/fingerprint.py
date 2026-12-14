"""Technology fingerprinting and CPE 2.3 generation.

Signatures cover standard HTTP headers, cookies, HTML artefacts, titles and
favicon hashes.  The result is always a syntactically valid CPE 2.3 name that
the NVD client can use for *confirmed* version-range matching; unknown versions
are represented by ``*`` rather than guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from twilight.scanners.http_probe import HttpProbeResult

CPE_PREFIX = "cpe:2.3"
CPE_SAFE = re.compile(r"[A-Za-z0-9._-]")
_VERSION_CLEAN = re.compile(r"^[vV](?=\d)")


def escape_cpe_component(value: str) -> str:
    """Escape a CPE 2.3 formatted-string component."""

    escaped: list[str] = []
    for char in value:
        if char == "\\":
            escaped.append("\\\\")
        elif CPE_SAFE.fullmatch(char):
            escaped.append(char)
        else:
            escaped.append("\\" + char)
    return "".join(escaped)


def make_cpe(
    vendor: str,
    product: str,
    version: str | None = None,
    *,
    part: str = "a",
) -> str:
    """Build ``cpe:2.3:<part>:<vendor>:<product>:<version>:*:*:*:*:*:*:*``."""

    vendor_value = escape_cpe_component(vendor.strip().lower().replace(" ", "_"))
    product_value = escape_cpe_component(product.strip().lower().replace(" ", "_"))
    version_value = escape_cpe_component(_clean_version(version)) if version else "*"
    return (
        f"{CPE_PREFIX}:{part}:{vendor_value}:{product_value}:{version_value}"
        ":*:*:*:*:*:*:*"
    )


def _clean_version(version: str | None) -> str:
    if not version:
        return ""
    value = version.strip()
    value = _VERSION_CLEAN.sub("", value)
    value = re.sub(r"\s+", "", value)
    value = value.strip(".")
    return value[:64]


def is_valid_cpe(cpe: str) -> bool:
    """Validate component count and absence of empty components."""

    if not cpe.startswith("cpe:2.3:"):
        return False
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
    return len(parts) == 13 and all(part != "" for part in parts)


@dataclass(slots=True)
class TechnologyFinding:
    name: str
    vendor: str
    product: str
    version: str | None
    confidence: float
    evidence: list[str] = field(default_factory=list)
    cpe: str = ""

    def __post_init__(self) -> None:
        if not self.cpe:
            self.cpe = make_cpe(self.vendor, self.product, self.version)
        if not is_valid_cpe(self.cpe):
            raise ValueError(f"invalid CPE generated: {self.cpe}")

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "vendor": self.vendor,
            "product": self.product,
            "version": self.version,
            "cpe": self.cpe,
            "confidence": round(self.confidence, 2),
            "evidence": self.evidence,
        }


@dataclass(slots=True)
class Signature:
    key: str
    name: str
    vendor: str
    product: str
    confidence: float
    headers: list[tuple[str, re.Pattern[str], int | None]] = field(default_factory=list)
    cookies: list[re.Pattern[str]] = field(default_factory=list)
    bodies: list[tuple[re.Pattern[str], int | None]] = field(default_factory=list)
    titles: list[re.Pattern[str]] = field(default_factory=list)
    favicons: set[int] = field(default_factory=set)
    tls_patterns: list[re.Pattern[str]] = field(default_factory=list)


def _header(name: str, pattern: str, version_group: int | None = 1) -> tuple[str, re.Pattern[str], int | None]:
    return name.lower(), re.compile(pattern, re.IGNORECASE), version_group


def _body(pattern: str, version_group: int | None = 1) -> tuple[re.Pattern[str], int | None]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL), version_group


def _cookie(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


SIGNATURES: tuple[Signature, ...] = (
    Signature(
        key="nginx",
        name="nginx",
        vendor="nginx",
        product="nginx",
        confidence=0.9,
        headers=[_header("server", r"\bnginx(?:/([\w.]+))?")],
    ),
    Signature(
        key="openresty",
        name="OpenResty",
        vendor="openresty",
        product="openresty",
        confidence=0.92,
        headers=[_header("server", r"\bopenresty(?:/([\w.]+))?")],
    ),
    Signature(
        key="apache_httpd",
        name="Apache HTTP Server",
        vendor="apache",
        product="http_server",
        confidence=0.9,
        headers=[_header("server", r"\bApache(?![- ](?:Coyote|Tomcat))(?:/([\w.]+))?")],
    ),
    Signature(
        key="microsoft_iis",
        name="Microsoft IIS",
        vendor="microsoft",
        product="internet_information_services",
        confidence=0.92,
        headers=[_header("server", r"\bMicrosoft-IIS/([\w.]+)")],
    ),
    Signature(
        key="litespeed",
        name="LiteSpeed Web Server",
        vendor="litespeedtech",
        product="litespeed_web_server",
        confidence=0.9,
        headers=[_header("server", r"\bLiteSpeed(?:/([\w.]+))?")],
    ),
    Signature(
        key="cloudflare",
        name="Cloudflare",
        vendor="cloudflare",
        product="cloudflare",
        confidence=0.85,
        headers=[_header("server", r"\bcloudflare\b", None)],
        tls_patterns=[re.compile(r"CloudFlare Origin SSL Certificate Authority", re.IGNORECASE)],
    ),
    Signature(
        key="caddy",
        name="Caddy",
        vendor="caddyserver",
        product="caddy",
        confidence=0.88,
        headers=[_header("server", r"\bCaddy(?:/([\w.]+))?")],
    ),
    Signature(
        key="gunicorn",
        name="Gunicorn",
        vendor="gunicorn",
        product="gunicorn",
        confidence=0.88,
        headers=[_header("server", r"\bgunicorn(?:/([\w.]+))?")],
    ),
    Signature(
        key="werkzeug",
        name="Werkzeug",
        vendor="palletsprojects",
        product="werkzeug",
        confidence=0.88,
        headers=[_header("server", r"\bWerkzeug(?:/([\w.]+))?")],
    ),
    Signature(
        key="jetty",
        name="Eclipse Jetty",
        vendor="eclipse",
        product="jetty",
        confidence=0.85,
        headers=[_header("server", r"\bJetty\(?([\w.]+)?\)?")],
    ),
    Signature(
        key="tomcat",
        name="Apache Tomcat",
        vendor="apache",
        product="tomcat",
        confidence=0.8,
        headers=[
            _header("server", r"\bApache-Coyote(?:/([\w.]+))?", 1),
            _header("server", r"\bApache Tomcat(?:/([\w.]+))?", 1),
        ],
    ),
    Signature(
        key="varnish",
        name="Varnish Cache",
        vendor="varnish-cache",
        product="varnish",
        confidence=0.75,
        headers=[_header("via", r"\bvarnish\b", None)],
    ),
    Signature(
        key="php",
        name="PHP",
        vendor="php",
        product="php",
        confidence=0.88,
        headers=[_header("x-powered-by", r"\bPHP/([\w.]+)")],
        cookies=[_cookie(r"^PHPSESSID$")],
    ),
    Signature(
        key="aspnet",
        name="ASP.NET",
        vendor="microsoft",
        product="asp.net",
        confidence=0.85,
        headers=[
            _header("x-aspnet-version", r"([\w.]+)"),
            _header("x-powered-by", r"\bASP\.NET\b", None),
        ],
        cookies=[_cookie(r"^ASP\.NET_SessionId$")],
    ),
    Signature(
        key="aspnet_mvc",
        name="ASP.NET MVC",
        vendor="microsoft",
        product="asp.net_mvc",
        confidence=0.8,
        headers=[_header("x-aspnetmvc-version", r"([\w.]+)")],
    ),
    Signature(
        key="express",
        name="Express",
        vendor="expressjs",
        product="express",
        confidence=0.8,
        headers=[_header("x-powered-by", r"^Express$", None)],
    ),
    Signature(
        key="nextjs",
        name="Next.js",
        vendor="vercel",
        product="next.js",
        confidence=0.82,
        headers=[_header("x-powered-by", r"^Next\.js$", None)],
        bodies=[_body(r"/_next/static/", None)],
    ),
    Signature(
        key="nuxt",
        name="Nuxt",
        vendor="nuxtjs",
        product="nuxt",
        confidence=0.8,
        headers=[_header("x-powered-by", r"^Nuxt", None)],
        bodies=[_body(r"__NUXT__", None)],
    ),
    Signature(
        key="wordpress",
        name="WordPress",
        vendor="wordpress",
        product="wordpress",
        confidence=0.86,
        headers=[_header("x-powered-by", r"\bWordPress(?:/([\w.]+))?")],
        cookies=[_cookie(r"^(wordpress_test_cookie|wp-settings-)")],
        bodies=[
            _body(r"/wp-content/", None),
            _body(r"/wp-includes/", None),
            _body(
                r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']WordPress\s+([\w.]+)",
                1,
            ),
            _body(
                r"<meta[^>]+content=[\"']WordPress\s+([\w.]+)[\"'][^>]+name=[\"']generator[\"']",
                1,
            ),
        ],
    ),
    Signature(
        key="drupal",
        name="Drupal",
        vendor="drupal",
        product="drupal",
        confidence=0.82,
        headers=[
            _header("x-generator", r"\bDrupal\s*([\w.]*)", 1),
            _header("x-drupal-cache", r".+", None),
        ],
        bodies=[_body(r"Drupal\.settings|drupalSettings|/sites/default/files/", None)],
    ),
    Signature(
        key="joomla",
        name="Joomla",
        vendor="joomla",
        product="joomla",
        confidence=0.8,
        headers=[_header("x-generator", r"\bJoomla!?\s*([\w.]*)", 1)],
        bodies=[
            _body(r"/media/system/js/", None),
            _body(
                r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']Joomla!?\s*([\w.]+)",
                1,
            ),
        ],
    ),
    Signature(
        key="jquery",
        name="jQuery",
        vendor="jquery",
        product="jquery",
        confidence=0.8,
        bodies=[
            _body(r"jquery[-.](\d+(?:\.\d+)+)(?:\.min)?\.js", 1),
            _body(r"jQuery\s+v?(\d+(?:\.\d+)+)", 1),
        ],
    ),
    Signature(
        key="bootstrap",
        name="Bootstrap",
        vendor="getbootstrap",
        product="bootstrap",
        confidence=0.78,
        bodies=[
            _body(r"bootstrap(?:\.min)?\.(?:css|js)(?:\?v=|=|/)?(\d+(?:\.\d+)+)?", 1),
            _body(r"bootstrap/(\d+(?:\.\d+)+)/", 1),
        ],
    ),
    Signature(
        key="react",
        name="React",
        vendor="reactjs",
        product="react",
        confidence=0.7,
        bodies=[_body(r"data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__|_reactRootContainer", None)],
    ),
    Signature(
        key="vue",
        name="Vue.js",
        vendor="vuejs",
        product="vue",
        confidence=0.7,
        bodies=[_body(r"data-v-[a-f0-9]{6,}|__VUE__", None)],
    ),
    Signature(
        key="angular",
        name="Angular",
        vendor="angular",
        product="angular",
        confidence=0.75,
        bodies=[_body(r"ng-version=[\"'](\d+(?:\.\d+)+)", 1)],
    ),
    Signature(
        key="jenkins",
        name="Jenkins",
        vendor="jenkins",
        product="jenkins",
        confidence=0.9,
        headers=[_header("x-jenkins", r"([\w.]+)")],
        titles=[re.compile(r"\bJenkins\b", re.IGNORECASE)],
        favicons={81586312},
    ),
    Signature(
        key="grafana",
        name="Grafana",
        vendor="grafana",
        product="grafana",
        confidence=0.85,
        cookies=[_cookie(r"^grafana_session")],
        titles=[re.compile(r"^Grafana$", re.IGNORECASE)],
        bodies=[_body(r"grafana-app|public/build/grafana", None)],
    ),
    Signature(
        key="gitlab",
        name="GitLab",
        vendor="gitlab",
        product="gitlab",
        confidence=0.82,
        cookies=[_cookie(r"^_gitlab_session$")],
        titles=[re.compile(r"\bGitLab\b", re.IGNORECASE)],
        bodies=[_body(r"gon\.gitlab_url|gitlab-rails", None)],
    ),
    Signature(
        key="phpmyadmin",
        name="phpMyAdmin",
        vendor="phpmyadmin",
        product="phpmyadmin",
        confidence=0.88,
        titles=[re.compile(r"\bphpMyAdmin\b", re.IGNORECASE)],
        bodies=[_body(r"phpMyAdmin", None)],
    ),
    Signature(
        key="laravel",
        name="Laravel",
        vendor="laravel",
        product="laravel",
        confidence=0.8,
        cookies=[_cookie(r"^laravel_session$")],
    ),
    Signature(
        key="codeigniter",
        name="CodeIgniter",
        vendor="codeigniter",
        product="codeigniter",
        confidence=0.7,
        cookies=[_cookie(r"^ci_session")],
    ),
    Signature(
        key="magento",
        name="Magento",
        vendor="magento",
        product="magento",
        confidence=0.78,
        cookies=[_cookie(r"^mage-cache-|^adminhtml")],
        bodies=[_body(r"/static/version\d+/frontend/|Magento", None)],
    ),
    Signature(
        key="prestashop",
        name="PrestaShop",
        vendor="prestashop",
        product="prestashop",
        confidence=0.78,
        cookies=[_cookie(r"^PrestaShop-")],
        bodies=[_body(r"prestashop", None)],
    ),
    Signature(
        key="shopify",
        name="Shopify",
        vendor="shopify",
        product="shopify",
        confidence=0.75,
        headers=[_header("x-shopid", r".+", None)],
        bodies=[_body(r"cdn\.shopify\.com", None)],
    ),
    Signature(
        key="aws_cloudfront",
        name="Amazon CloudFront",
        vendor="amazon",
        product="cloudfront",
        confidence=0.8,
        headers=[
            _header("x-amz-cf-id", r".+", None),
            _header("via", r"cloudfront", None),
        ],
    ),
    Signature(
        key="vercel_edge",
        name="Vercel",
        vendor="vercel",
        product="vercel",
        confidence=0.83,
        headers=[
            _header("x-vercel-id", r".+", None),
            _header("server", r"\bVercel\b", None),
        ],
    ),
    Signature(
        key="netlify_edge",
        name="Netlify",
        vendor="netlify",
        product="netlify",
        confidence=0.82,
        headers=[
            _header("x-nf-request-id", r".+", None),
            _header("server", r"\bNetlify\b", None),
        ],
    ),
    Signature(
        key="github_pages_edge",
        name="GitHub Pages",
        vendor="github",
        product="pages",
        confidence=0.8,
        headers=[
            _header("x-github-request-id", r".+", None),
            _header("server", r"GitHub\.com", None),
        ],
    ),
    Signature(
        key="azure_front_door",
        name="Azure Front Door",
        vendor="microsoft",
        product="azure_front_door",
        confidence=0.8,
        headers=[
            _header("x-azure-ref", r".+", None),
            _header("server", r"Microsoft-Azure-Application-Gateway", None),
        ],
    ),
    Signature(
        key="google_frontend",
        name="Google Frontend",
        vendor="google",
        product="frontend",
        confidence=0.76,
        headers=[
            _header("server", r"Google Frontend", None),
            _header("via", r"google", None),
        ],
    ),
    Signature(
        key="akamai_ghost",
        name="AkamaiGHost",
        vendor="akamai",
        product="ghost",
        confidence=0.82,
        headers=[
            _header("server", r"AkamaiGHost", None),
            _header("x-akamai-transformed", r".+", None),
        ],
    ),
    Signature(
        key="fastly_edge",
        name="Fastly",
        vendor="fastly",
        product="fastly",
        confidence=0.8,
        headers=[
            _header("x-fastly-request-id", r".+", None),
            _header("x-served-by", r"cache-.*fastly", None),
            _header("via", r"varnish.*fastly", None),
        ],
    ),
    Signature(
        key="django",
        name="Django",
        vendor="djangoproject",
        product="django",
        confidence=0.72,
        cookies=[_cookie(r"^csrftoken$"), _cookie(r"^sessionid$")],
        headers=[_header("x-frame-options", r"DENY", None)],
    ),
    Signature(
        key="flask",
        name="Flask",
        vendor="palletsprojects",
        product="flask",
        confidence=0.7,
        headers=[_header("server", r"Werkzeug", None)],
    ),
    Signature(
        key="fastapi",
        name="FastAPI",
        vendor="tiangolo",
        product="fastapi",
        confidence=0.68,
        bodies=[_body(r'"openapi"\s*:\s*"3\.', None)],
        headers=[_header("server", r"uvicorn", None)],
    ),
    Signature(
        key="rails",
        name="Ruby on Rails",
        vendor="rubyonrails",
        product="rails",
        confidence=0.75,
        cookies=[_cookie(r"^_session_id$")],
        headers=[_header("x-runtime", r".+", None)],
    ),
    Signature(
        key="spring_boot",
        name="Spring Boot",
        vendor="vmware",
        product="spring_boot",
        confidence=0.72,
        headers=[_header("x-application-context", r".+", None)],
    ),
    Signature(
        key="kubernetes",
        name="Kubernetes",
        vendor="kubernetes",
        product="kubernetes",
        confidence=0.7,
        headers=[_header("server", r"envoy", None)],
        bodies=[_body(r"kubernetes\.default\.svc", None)],
    ),
)

FAVICON_INDEX: dict[int, Signature] = {
    hash_value: signature for signature in SIGNATURES for hash_value in signature.favicons
}


class Fingerprinter:
    """Apply the signature database to a probe result."""

    def fingerprint(self, result: HttpProbeResult) -> list[TechnologyFinding]:
        return fingerprint(
            headers=result.headers,
            body=result.body_sample,
            title=result.title or "",
            cookies=result.cookies,
            favicon=result.favicon_hash,
            tls=result.tls.as_dict() if result.tls else None,
        )


def fingerprint(
    *,
    headers: Mapping[str, str] | None = None,
    body: str = "",
    title: str = "",
    cookies: Mapping[str, str] | None = None,
    favicon: int | None = None,
    tls: Mapping[str, Any] | None = None,
) -> list[TechnologyFinding]:
    """Return merged technology findings with CPE 2.3 identifiers."""

    normalized_headers = {str(key).lower(): str(value) for key, value in (headers or {}).items()}
    cookie_names = " ".join(str(name) for name in (cookies or {}).keys())
    html = body or ""
    page_title = title or ""
    found: dict[str, TechnologyFinding] = {}
    evidence: dict[str, list[str]] = {}

    def add(signature: Signature, version: str | None, reason: str) -> None:
        clean_version = _clean_version(version) if version else None
        if clean_version and (len(clean_version) > 32 or not re.search(r"\d", clean_version)):
            clean_version = None
        current = found.get(signature.key)
        if current is None:
            current = TechnologyFinding(
                name=signature.name,
                vendor=signature.vendor,
                product=signature.product,
                version=clean_version,
                confidence=signature.confidence,
                evidence=[],
            )
            found[signature.key] = current
            evidence[signature.key] = []
        else:
            if clean_version and not current.version:
                current.version = clean_version
                current.cpe = make_cpe(current.vendor, current.product, current.version)
            current.confidence = min(0.99, max(current.confidence, signature.confidence) + 0.03)
        if reason not in evidence[signature.key]:
            evidence[signature.key].append(reason)
        current.evidence = evidence[signature.key]

    for signature in SIGNATURES:
        for header_name, pattern, version_group in signature.headers:
            header_value = normalized_headers.get(header_name)
            if not header_value:
                continue
            match = pattern.search(header_value)
            if match:
                version = match.group(version_group) if version_group and match.lastindex else None
                add(signature, version, f"header:{header_name}={header_value[:160]}")
        for cookie_pattern in signature.cookies:
            match = cookie_pattern.search(cookie_names)
            if match:
                add(signature, None, f"cookie:{match.group(0)}")
        for pattern, version_group in signature.bodies:
            match = pattern.search(html)
            if match:
                version = match.group(version_group) if version_group and match.lastindex else None
                add(signature, version, f"html:{match.group(0)[:120]}")
        for title_pattern in signature.titles:
            if title_pattern.search(page_title):
                add(signature, None, f"title:{page_title[:120]}")
        if favicon is not None and favicon in signature.favicons:
            add(signature, None, f"favicon:{favicon}")
    if tls:
        certificate = tls.get("certificate") or {}
        tls_text = " ".join(
            str(value)
            for value in (
                tls.get("version"),
                tls.get("cipher"),
                certificate.get("subject"),
                certificate.get("issuer"),
                " ".join(certificate.get("sans") or []),
            )
            if value
        )
        for signature in SIGNATURES:
            for pattern in signature.tls_patterns:
                if tls_text and pattern.search(tls_text):
                    add(signature, None, f"tls:{pattern.pattern[:100]}")
    findings = list(found.values())
    findings.sort(key=lambda item: (-item.confidence, item.name.lower()))
    return findings


def fingerprint_service(result: HttpProbeResult) -> list[TechnologyFinding]:
    return Fingerprinter().fingerprint(result)


__all__ = [
    "FAVICON_INDEX",
    "Fingerprinter",
    "SIGNATURES",
    "TechnologyFinding",
    "escape_cpe_component",
    "fingerprint",
    "fingerprint_service",
    "is_valid_cpe",
    "make_cpe",
]
