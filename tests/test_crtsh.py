from __future__ import annotations

import httpx
import pytest
import respx

from twilight.core.config import Settings
from twilight.core.validation import (
    TargetValidationError,
    all_addresses_public,
    is_public_address,
    is_within_domain,
    normalize_domain,
)
from twilight.scanners.crtsh import CrtShError, CrtShScanner

CRT_PAYLOAD = [
    {
        "id": 1,
        "name_value": "example.com\nwww.example.com\n*.api.example.com",
        "common_name": "www.example.com",
        "issuer_name": "Test CA",
        "not_before": "2024-01-01T00:00:00",
        "not_after": "2025-01-01T00:00:00",
    },
    {
        "id": 2,
        "name_value": "evil-example.com\nwww.example.com\nexample.com.attacker.net",
        "common_name": "attacker.net",
        "issuer_name": "Test CA",
        "not_before": "2024-01-01T00:00:00",
        "not_after": "2025-01-01T00:00:00",
    },
]


@pytest.mark.asyncio
@respx.mock
async def test_crtsh_normalizes_and_enforces_domain_boundary(settings: Settings):
    route = respx.get("https://crt.sh/").mock(
        return_value=httpx.Response(200, json=CRT_PAYLOAD, headers={"content-type": "application/json"})
    )
    scanner = CrtShScanner(settings)
    result = await scanner.discover("EXAMPLE.com")
    await scanner.close()

    assert result.domain == "example.com"
    assert result.subdomains == sorted(
        {"example.com", "www.example.com", "api.example.com"},
        key=lambda item: (item.count("."), item),
    )
    assert "evil-example.com" not in result.subdomains
    assert "example.com.attacker.net" not in result.subdomains
    assert result.wildcard_hosts == ["api.example.com"]
    assert result.certificates
    assert route.called


@pytest.mark.asyncio
@respx.mock
async def test_crtsh_non_json_response_raises(settings: Settings):
    respx.get("https://crt.sh/").mock(
        return_value=httpx.Response(200, text="<html>rate limited</html>", headers={"content-type": "text/html"})
    )
    scanner = CrtShScanner(settings, max_retries=0)
    with pytest.raises(CrtShError):
        await scanner.discover("example.com")
    await scanner.close()


@pytest.mark.asyncio
@respx.mock
async def test_certspotter_merges_names_and_sources(settings: Settings):
    cert_settings = settings.model_copy(update={"certspotter_enabled": True})
    respx.get(settings.crtsh_url).mock(
        return_value=httpx.Response(200, json=CRT_PAYLOAD)
    )
    respx.get(cert_settings.certspotter_url).mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    "id": 9001,
                    "dns_names": ["api.example.com", "new.example.com"],
                    "common_name": "new.example.com",
                    "issuer": "CertSpotter CA",
                    "not_before": "2024-02-01T00:00:00",
                    "not_after": "2025-02-01T00:00:00",
                }
            ],
        )
    )
    scanner = CrtShScanner(cert_settings)
    result = await scanner.discover("example.com")
    await scanner.close()

    assert "new.example.com" in result.subdomains
    assert result.source_counts["crt.sh"] == len(CRT_PAYLOAD)
    assert result.source_counts["certspotter"] == 1
    assert any(cert.common_name == "new.example.com" for cert in result.certificates)


@pytest.mark.asyncio
@respx.mock
async def test_crtsh_limits_results(settings: Settings):
    payload = [{"name_value": f"h{i}.example.com"} for i in range(20)]
    respx.get("https://crt.sh/").mock(return_value=httpx.Response(200, json=payload))
    scanner = CrtShScanner(settings)
    result = await scanner.discover("example.com", limit=5)
    await scanner.close()
    assert len(result.subdomains) <= 5


def test_domain_boundary_and_validation():
    assert is_within_domain("a.example.com", "example.com")
    assert not is_within_domain("badexample.com", "example.com")
    assert normalize_domain("https://WWW.Example.com/path") == "www.example.com"
    assert normalize_domain("*.example.com") == "example.com"
    with pytest.raises(TargetValidationError):
        normalize_domain("127.0.0.1")
    with pytest.raises(TargetValidationError):
        normalize_domain("not-a-domain")


def test_public_address_guard_blocks_ssrf_ranges():
    assert is_public_address("8.8.8.8")
    assert is_public_address("2606:4700:4700::1111")
    assert not is_public_address("127.0.0.1")
    assert not is_public_address("10.0.0.1")
    assert not is_public_address("192.168.1.1")
    assert not is_public_address("169.254.169.254")
    assert not is_public_address("100.64.0.1")
    assert not is_public_address("::1")
    assert not is_public_address("fd00::1")
    assert not is_public_address("not-an-ip")
    assert all_addresses_public(["8.8.8.8", "1.1.1.1"])
    assert not all_addresses_public(["8.8.8.8", "10.0.0.1"])
    assert not all_addresses_public([])
