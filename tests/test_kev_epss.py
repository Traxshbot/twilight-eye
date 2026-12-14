from __future__ import annotations

import gzip

import httpx
import pytest
import respx

from twilight.core.config import Settings
from twilight.intel.cache import IntelCache
from twilight.intel.epss import EpssClient
from twilight.intel.kev import KevClient

KEV_PAYLOAD = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2024.06.01",
    "dateReleased": "2024-06-01T00:00:00.000Z",
    "count": 2,
    "vulnerabilities": [
        {
            "cveID": "CVE-2024-0001",
            "vendorProject": "nginx",
            "product": "nginx",
            "vulnerabilityName": "Test KEV",
            "dateAdded": "2024-05-01",
            "shortDescription": "Exploited in the wild.",
            "requiredAction": "Apply updates.",
            "dueDate": "2024-06-30",
            "knownRansomwareCampaignUse": "Known",
            "notes": "",
            "cwes": ["CWE-78"],
        },
        {
            "cveID": "CVE-2024-0002",
            "vendorProject": "vendor",
            "product": "product",
            "vulnerabilityName": "Second",
            "dateAdded": "2024-05-02",
            "shortDescription": "Test.",
            "requiredAction": "Patch.",
            "dueDate": "2024-07-01",
            "knownRansomwareCampaignUse": "Unknown",
            "notes": "",
            "cwes": [],
        },
    ],
}

EPSS_PAYLOAD = {
    "status": "OK",
    "status-code": 200,
    "version": "2024-06-01",
    "access": "public",
    "total": 2,
    "offset": 0,
    "limit": 100,
    "data": [
        {"cve": "CVE-2024-0001", "epss": "0.97000", "percentile": "0.99900", "date": "2024-06-01"},
        {"cve": "CVE-2024-0002", "epss": "0.01230", "percentile": "0.50000", "date": "2024-06-01"},
    ],
}


@pytest.mark.asyncio
@respx.mock
async def test_kev_catalog_and_cache(settings: Settings, cache: IntelCache):
    route = respx.get(settings.kev_url).mock(
        return_value=httpx.Response(200, json=KEV_PAYLOAD)
    )
    client = KevClient(settings, cache=cache)
    await client.sync()
    assert client.available
    assert client.is_known("CVE-2024-0001")
    assert "CVE-2024-0002" in client
    entry = client.get_entry("cve-2024-0001")
    assert entry is not None
    assert entry.due_date == "2024-06-30"
    assert entry.required_action == "Apply updates."
    assert client.catalog_version == "2024.06.01"
    assert route.call_count == 1
    await client.close()

    cached = KevClient(settings, cache=cache)
    await cached.sync()
    assert cached.is_known("CVE-2024-0001")
    assert route.call_count == 1
    await cached.close()


@pytest.mark.asyncio
@respx.mock
async def test_kev_stale_cache_fallback(settings: Settings, cache: IntelCache, monkeypatch):
    route = respx.get(settings.kev_url).mock(
        return_value=httpx.Response(200, json=KEV_PAYLOAD)
    )
    client = KevClient(settings, cache=cache)
    await client.sync()
    await client.close()
    route.mock(side_effect=httpx.ConnectError("offline"))
    fallback = KevClient(settings, cache=cache)
    entries = await fallback.sync(force=True)
    assert entries
    assert fallback.is_known("CVE-2024-0001")
    await fallback.close()


@pytest.mark.asyncio
@respx.mock
async def test_epss_batch_and_cache(settings: Settings, cache: IntelCache):
    route = respx.get(settings.epss_api_base).mock(
        return_value=httpx.Response(200, json=EPSS_PAYLOAD)
    )
    client = EpssClient(settings, cache=cache)
    scores = await client.fetch_scores(["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0001"])
    assert scores["CVE-2024-0001"].epss == pytest.approx(0.97)
    assert scores["CVE-2024-0001"].percentile == pytest.approx(0.999)
    assert scores["CVE-2024-0002"].epss == pytest.approx(0.0123)
    assert route.call_count == 1
    await client.close()

    cached = EpssClient(settings, cache=cache)
    again = await cached.fetch_scores(["CVE-2024-0001"])
    assert again["CVE-2024-0001"].epss == pytest.approx(0.97)
    assert route.call_count == 1
    await cached.close()


@pytest.mark.asyncio
@respx.mock
async def test_epss_failure_degrades_gracefully(settings: Settings, cache: IntelCache):
    respx.get(settings.epss_api_base).mock(side_effect=httpx.ConnectError("offline"))
    client = EpssClient(settings, cache=cache)
    assert await client.fetch_scores(["CVE-2024-0001"]) == {}
    await client.close()


@pytest.mark.asyncio
@respx.mock
async def test_epss_catalog_sync_preloads_cache(settings: Settings, cache: IntelCache):
    catalog_settings = settings.model_copy(
        update={
            "epss_catalog_url": "https://epss.test/epss_scores-current.csv.gz",
            "epss_catalog_limit": 100,
        }
    )
    csv = (
        "# model_version: test, score_date: 2026-01-01\n"
        "cve,epss,percentile\n"
        "CVE-2024-0001,0.91,0.99\n"
        "CVE-2024-0002,0.04,0.60\n"
    ).encode()
    respx.get("https://epss.test/epss_scores-current.csv.gz").mock(
        return_value=httpx.Response(200, content=gzip.compress(csv))
    )
    client = EpssClient(catalog_settings, cache=cache)
    result = await client.sync_catalog()
    assert result["entries"] == 2
    scores = await client.fetch_scores(["CVE-2024-0001", "CVE-2024-0002"])
    assert scores["CVE-2024-0001"].epss == pytest.approx(0.91)
    assert scores["CVE-2024-0002"].percentile == pytest.approx(0.60)
    await client.close()
