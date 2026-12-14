from __future__ import annotations

import httpx
import pytest
import respx

from twilight.core.config import Settings
from twilight.scanners.enrichment import EnrichmentScanner


@pytest.mark.asyncio
@respx.mock
async def test_enrichment_rdap_asn_and_internetdb(settings: Settings):
    respx.get("https://rdap.org/domain/example.com").mock(
        return_value=httpx.Response(
            200,
            json={
                "ldhName": "EXAMPLE.COM",
                "status": ["client transfer prohibited"],
                "events": [
                    {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                    {"eventAction": "expiration", "eventDate": "2030-08-13T04:00:00Z"},
                ],
                "entities": [
                    {
                        "roles": ["registrar"],
                        "vcardArray": [
                            "vcard",
                            [["fn", {}, "text", "Example Registrar Inc."]],
                        ],
                    }
                ],
                "nameservers": [{"ldhName": "NS1.EXAMPLE.NET"}],
            },
        )
    )
    respx.get(url__regex=r"https://stat\.ripe\.net/data/network-info/data\.json.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "status": "ok",
                "data": {
                    "asns": [13335],
                    "prefix": "203.0.113.0/24",
                    "origin": "AS13335",
                },
            },
        )
    )
    respx.get(url__regex=r"https://stat\.ripe\.net/data/as-overview/data\.json.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "status": "ok",
                "data": {"asn": "AS13335", "holder": "CLOUDFLARENET, US"},
            },
        )
    )
    respx.get("https://internetdb.shodan.io/203.0.113.10").mock(
        return_value=httpx.Response(
            200,
            json={
                "ports": [443, 80],
                "hostnames": ["www.example.com"],
                "tags": ["cdn", "cloud"],
                "cpes": ["cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"],
                "vulns": ["CVE-2024-0001"],
            },
        )
    )

    scanner = EnrichmentScanner(settings)
    result = await scanner.enrich_domain("example.com", ["203.0.113.10"])
    await scanner.close()

    assert result.rdap["registrar"] == "Example Registrar Inc."
    assert result.rdap["created"] == "1995-08-14T04:00:00Z"
    assert result.ips["203.0.113.10"]["asn"] == "13335"
    assert result.ips["203.0.113.10"]["asn_name"] == "CLOUDFLARENET, US"
    assert result.ips["203.0.113.10"]["ports"] == [80, 443]
    assert "cdn" in result.ips["203.0.113.10"]["tags"]
    assert "CVE-2024-0001" in result.ips["203.0.113.10"]["vulns"]
    assert result.errors == []
    assert result.source_counts["internetdb"] == 1
    assert result.source_counts["asn"] == 1


@pytest.mark.asyncio
@respx.mock
async def test_enrichment_degrades_on_provider_errors(settings: Settings):
    respx.get("https://rdap.org/domain/example.com").mock(
        return_value=httpx.Response(503)
    )
    respx.get(url__regex=r"https://stat\.ripe\.net/data/network-info/data\.json.*").mock(
        return_value=httpx.Response(503)
    )
    respx.get("https://internetdb.shodan.io/203.0.113.10").mock(
        return_value=httpx.Response(404)
    )

    scanner = EnrichmentScanner(settings)
    result = await scanner.enrich_domain("example.com", ["203.0.113.10"])
    await scanner.close()

    assert result.rdap == {}
    assert result.ips["203.0.113.10"]["errors"]
    assert result.errors
