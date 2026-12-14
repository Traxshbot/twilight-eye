from __future__ import annotations

import pytest

from tests.helpers import FakeResolver
from twilight.core.config import Settings
from twilight.scanners.dns_resolver import DnsScanner


@pytest.mark.asyncio
async def test_dns_collects_all_record_types_and_cleans_txt(settings: Settings):
    resolver = FakeResolver(
        {
            ("api.example.com", "A"): ["203.0.113.10"],
            ("api.example.com", "AAAA"): ["2001:db8::10"],
            ("api.example.com", "CNAME"): ["edge.example.net."],
            ("api.example.com", "TXT"): ['"v=spf1 -all"'],
            ("api.example.com", "MX"): ["10 mail.example.com."],
        },
        wildcard_ip="203.0.113.250",
    )
    scanner = DnsScanner(settings, resolver=resolver)  # type: ignore[arg-type]
    answer = await scanner.resolve("api.example.com")
    assert answer.a == ["203.0.113.10"]
    assert answer.aaaa == ["2001:db8::10"]
    assert answer.cname == ["edge.example.net"]
    assert answer.txt == ["v=spf1 -all"]
    assert answer.mx[0].preference == 10
    assert answer.mx[0].exchange == "mail.example.com"
    assert answer.resolved
    assert not answer.wildcard


@pytest.mark.asyncio
async def test_dns_wildcard_detection_marks_only_wildcard_hosts(settings: Settings):
    resolver = FakeResolver(
        {
            ("example.com", "A"): ["203.0.113.10"],
            ("real.example.com", "A"): ["203.0.113.20"],
        },
        wildcard_ip="203.0.113.250",
    )
    scanner = DnsScanner(settings, resolver=resolver)  # type: ignore[arg-type]
    wildcard = await scanner.detect_wildcard("example.com", checks=2)
    assert wildcard.detected
    assert wildcard.addresses == {"203.0.113.250"}
    assert len(wildcard.probes) == 2

    fake_host = await scanner.resolve("nothing.example.com", wildcard_addresses=wildcard.addresses)
    assert fake_host.a == ["203.0.113.250"]
    assert fake_host.wildcard
    real_host = await scanner.resolve("real.example.com", wildcard_addresses=wildcard.addresses)
    assert not real_host.wildcard


@pytest.mark.asyncio
async def test_dns_brute_candidates_are_bounded(settings: Settings):
    scanner = DnsScanner(settings, resolver=FakeResolver())  # type: ignore[arg-type]
    candidates = scanner.brute_candidates("example.com")
    assert "www.example.com" in candidates
    assert "api.example.com" in candidates
    assert all(candidate.endswith(".example.com") for candidate in candidates)
    assert len(candidates) == len(set(candidates))


@pytest.mark.asyncio
async def test_dns_no_wildcard(settings: Settings):
    scanner = DnsScanner(settings, resolver=FakeResolver())  # type: ignore[arg-type]
    wildcard = await scanner.detect_wildcard("example.com", checks=1)
    assert not wildcard.detected
    assert wildcard.addresses == set()


@pytest.mark.asyncio
async def test_dns_detects_saas_caa_spf_and_dmarc(settings: Settings):
    resolver = FakeResolver(
        {
            ("example.com", "A"): ["203.0.113.10"],
            ("example.com", "NS"): ["ns1.cloudflare.com.", "ns2.cloudflare.com."],
            ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
            ("example.com", "TXT"): [
                '"v=spf1 include:_spf.google.com include:sendgrid.net ~all"',
                '"google-site-verification=token-123"',
            ],
            ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"'],
        }
    )
    scanner = DnsScanner(settings, resolver=resolver)  # type: ignore[arg-type]
    answer = await scanner.resolve("example.com", include_dmarc=True)

    assert answer.ns == ["ns1.cloudflare.com", "ns2.cloudflare.com"]
    assert answer.caa[0].tag == "issue"
    assert answer.caa[0].value == "letsencrypt.org"
    assert any("_spf.google.com" in item for item in answer.spf)
    assert answer.dmarc and "p=reject" in answer.dmarc[0]
    assert {token["provider"] for token in answer.verification} >= {
        "google",
        "google_workspace",
        "sendgrid",
    }
    providers = {provider.id for provider in answer.saas_providers}
    assert "cloudflare" in providers
    assert "google_workspace" in providers
    assert "sendgrid" in providers
