from __future__ import annotations

import httpx
import pytest
import respx

from twilight.core.config import Settings
from twilight.scanners.dns_resolver import DnsAnswer
from twilight.scanners.posture import PostureScanner


class FakePostureDns:
    def __init__(self, answers: dict[str, DnsAnswer] | None = None) -> None:
        self.answers = answers or {}

    async def resolve(self, name: str, **_: object) -> DnsAnswer:
        return self.answers.get(name, DnsAnswer(name=name, error="NXDOMAIN"))


@pytest.mark.asyncio
@respx.mock
async def test_posture_headers_tls_email_and_dangling_cname(settings: Settings):
    posture_settings = settings.model_copy(update={"posture_enabled": True})
    respx.get("https://example.com/.well-known/security.txt").mock(
        return_value=httpx.Response(
            200,
            text="Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00Z\n",
        )
    )
    respx.get("https://example.com/robots.txt").mock(
        return_value=httpx.Response(200, text="User-agent: *\nDisallow: /private\n")
    )
    respx.get("https://example.com/sitemap.xml").mock(
        return_value=httpx.Response(
            200, text="<urlset><url><loc>https://example.com/</loc></url></urlset>"
        )
    )
    client = httpx.AsyncClient()
    scanner = PostureScanner(
        posture_settings,
        client=client,
        dns=FakePostureDns(
            {"old-app.herokuapp.com": DnsAnswer(name="old-app.herokuapp.com", error="NXDOMAIN")}
        ),
    )
    report = await scanner.audit(
        "example.com",
        subdomains=[
            {
                "name": "example.com",
                "dns": {
                    "SPF": ["v=spf1 include:_spf.google.com -all"],
                    "DMARC": ["v=DMARC1; p=none; rua=mailto:dmarc@example.com"],
                    "CAA": [],
                    "CNAME": ["old-app.herokuapp.com"],
                },
            }
        ],
        services=[
            {
                "subdomain": "example.com",
                "port": 443,
                "url": "https://example.com/",
                "headers": {
                    "strict-transport-security": "max-age=31536000",
                    "content-security-policy": "default-src 'self'",
                },
                "tls": {
                    "enabled": True,
                    "version": "TLSv1.1",
                    "certificate": {"days_remaining": 12, "expired": False},
                },
            }
        ],
    )
    await scanner.close()
    await client.aclose()

    data = report.as_dict()
    assert data["headers"]["missing"] == [
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
    ]
    assert data["tls"]["expiring_soon"]
    assert data["tls"]["weak_protocols"]
    assert data["email"]["dmarc_policy"] == "none"
    assert data["web"]["security_txt"]["present"] is True
    assert data["web"]["security_txt"]["contact"] == ["mailto:security@example.com"]
    assert data["web"]["robots_txt"]["present"] is True
    assert data["web"]["sitemap_xml"]["present"] is True
    assert data["dns"]["dangling_cnames"][0]["provider"] == "Heroku"
    assert data["stats"]["high"] >= 2
    assert data["score"] < 100
    assert any(finding["id"] == "posture:dmarc-none" for finding in data["findings"])


@pytest.mark.asyncio
@respx.mock
async def test_posture_reports_missing_security_txt_and_dmarc(settings: Settings):
    posture_settings = settings.model_copy(update={"posture_enabled": True})
    respx.get(url__regex=r"https://example\.com/.*").mock(
        return_value=httpx.Response(404)
    )
    scanner = PostureScanner(
        posture_settings,
        dns=FakePostureDns(),
    )
    try:
        report = await scanner.audit(
            "example.com",
            subdomains=[{"name": "example.com", "dns": {}}],
            services=[],
        )
    finally:
        await scanner.close()

    ids = {finding.id for finding in report.findings}
    assert "posture:security-txt" in ids
    assert "posture:dmarc-missing" in ids
    assert "posture:spf" in ids
    assert "posture:caa" in ids
    assert report.email["dmarc_policy"] == "none"
