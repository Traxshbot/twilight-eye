from __future__ import annotations

import httpx
import pytest
import respx

from twilight.core.config import Settings
from twilight.scanners.passive_osint import PassiveOsintScanner


@pytest.mark.asyncio
@respx.mock
async def test_passive_osint_merges_open_sources(settings: Settings):
    respx.get(
        "https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns"
    ).mock(
        return_value=httpx.Response(
            200,
            json={
                "passive_dns": [
                    {"hostname": "api.example.com"},
                    {"hostname": "evil-example.com"},
                ]
            },
        )
    )
    respx.get(url__regex=r"https://otx\.alienvault\.com/api/v1/indicators/domain/example\.com/url_list.*").mock(
        return_value=httpx.Response(
            200,
            json={"url_list": [{"url": "https://app.example.com/login"}]},
        )
    )
    respx.get(url__regex=r"https://api\.hackertarget\.com/hostsearch/.*").mock(
        return_value=httpx.Response(
            200,
            text="www.example.com,203.0.113.10\napi.example.com,203.0.113.11",
        )
    )
    respx.get("https://jldc.me/anubis/subdomains/example.com").mock(
        return_value=httpx.Response(200, json=["dev.example.com"])
    )
    respx.get(url__regex=r"https://web\.archive\.org/cdx/search/cdx.*").mock(
        return_value=httpx.Response(
            200,
            json=[
                ["original"],
                ["https://legacy.example.com/old"],
                ["https://example.com/path"],
            ],
        )
    )

    scanner = PassiveOsintScanner(settings)
    result = await scanner.discover("example.com")
    await scanner.close()

    assert "api.example.com" in result.subdomains
    assert "www.example.com" in result.subdomains
    assert "dev.example.com" in result.subdomains
    assert "legacy.example.com" in result.subdomains
    assert "evil-example.com" not in result.subdomains
    assert any(entry["url"].endswith("/login") for entry in result.urls)
    assert any(entry["source"] == "wayback" for entry in result.urls)
    assert result.errors == []
    assert result.source_counts["wayback"] == 2


@pytest.mark.asyncio
@respx.mock
async def test_passive_osint_survives_provider_failures(settings: Settings):
    respx.get(
        "https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns"
    ).mock(return_value=httpx.Response(503))
    respx.get(url__regex=r"https://otx\.alienvault\.com/api/v1/indicators/domain/example\.com/url_list.*").mock(
        return_value=httpx.Response(200, json={"url_list": []})
    )
    respx.get(url__regex=r"https://api\.hackertarget\.com/hostsearch/.*").mock(
        return_value=httpx.Response(200, text="www.example.com,203.0.113.10")
    )
    respx.get("https://jldc.me/anubis/subdomains/example.com").mock(
        return_value=httpx.Response(200, json=[])
    )
    respx.get(url__regex=r"https://web\.archive\.org/cdx/search/cdx.*").mock(
        return_value=httpx.Response(200, text="")
    )

    scanner = PassiveOsintScanner(settings)
    result = await scanner.discover("example.com")
    await scanner.close()

    assert "www.example.com" in result.subdomains
    assert any(error.startswith("otx:") for error in result.errors)
    assert result.source_counts["hackertarget"] == 1
