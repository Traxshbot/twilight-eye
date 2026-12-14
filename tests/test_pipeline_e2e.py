from __future__ import annotations

import httpx
import pytest
import respx

from tests.helpers import FakeDnsScanner
from twilight.core.config import Settings
from twilight.core.database import Database
from twilight.core.events import EventBus
from twilight.core.pipeline import ScanPipeline
from twilight.core.ratelimit import TokenBucket
from twilight.core.repository import Repository
from twilight.intel.cve_lookup import CveLookupService
from twilight.intel.epss import EpssClient
from twilight.intel.kev import KevClient
from twilight.intel.nvd import NVDClient
from twilight.scanners.http_probe import HttpProbe

CRT_PAYLOAD = [
    {"id": 1, "name_value": "example.com\nwww.example.com\nbad-example.com"},
]

NVD_RESPONSE = {
    "resultsPerPage": 1,
    "startIndex": 0,
    "totalResults": 1,
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2024-9000",
                "descriptions": [{"lang": "en", "value": "Critical nginx issue"}],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "type": "Primary",
                            "cvssData": {
                                "baseScore": 9.8,
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                "baseSeverity": "CRITICAL",
                            },
                        }
                    ]
                },
                "published": "2024-01-01T00:00:00",
                "lastModified": "2024-01-02T00:00:00",
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                                        "versionStartIncluding": "1.20.0",
                                        "versionEndExcluding": "1.25.0",
                                        "matchCriteriaId": "E2E",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        }
    ],
}

KEV_RESPONSE = {
    "catalogVersion": "e2e",
    "dateReleased": "2024-06-01",
    "vulnerabilities": [
        {
            "cveID": "CVE-2024-9000",
            "vendorProject": "nginx",
            "product": "nginx",
            "vulnerabilityName": "E2E KEV",
            "dateAdded": "2024-05-01",
            "shortDescription": "Exploited.",
            "requiredAction": "Patch nginx.",
            "dueDate": "2024-06-30",
            "knownRansomwareCampaignUse": "Known",
            "notes": "",
            "cwes": [],
        }
    ],
}

EPSS_RESPONSE = {
    "status": "OK",
    "data": [{"cve": "CVE-2024-9000", "epss": "0.9", "percentile": "0.99", "date": "2024-06-01"}],
}


def _nvd_handler(request: httpx.Request) -> httpx.Response:
    virtual = request.url.params.get("virtualMatchString", "")
    if "nginx" in virtual:
        return httpx.Response(200, json=NVD_RESPONSE)
    return httpx.Response(200, json={"totalResults": 0, "resultsPerPage": 100, "vulnerabilities": []})


@pytest.mark.asyncio
@respx.mock
async def test_full_pipeline_e2e_with_mocked_sources(
    settings: Settings,
    database: Database,
    repository: Repository,
    cache,
):
    respx.get(settings.crtsh_url).mock(
        return_value=httpx.Response(200, json=CRT_PAYLOAD)
    )
    respx.get(settings.nvd_api_base).mock(side_effect=_nvd_handler)
    respx.get(settings.kev_url).mock(return_value=httpx.Response(200, json=KEV_RESPONSE))
    respx.get(settings.epss_api_base).mock(
        return_value=httpx.Response(200, json=EPSS_RESPONSE)
    )
    page = (
        "<html><head><title>Acme</title>"
        '<meta name="generator" content="WordPress 6.5.2"></head>'
        "<body>hello</body></html>"
    )
    for host in ("example.com", "www.example.com"):
        respx.head(f"http://{host}/").mock(
            return_value=httpx.Response(200, headers={"server": "nginx/1.24.0"})
        )
        respx.get(f"http://{host}/").mock(
            return_value=httpx.Response(200, html=page, headers={"content-type": "text/html"})
        )
        respx.get(f"http://{host}/favicon.ico").mock(return_value=httpx.Response(404))

    external = httpx.AsyncClient()
    probe = HttpProbe(settings, limiter=TokenBucket(10_000), client=external)
    nvd = NVDClient(settings, cache=cache, client=external, min_interval=0)
    kev = KevClient(settings, cache=cache, client=external)
    epss = EpssClient(settings, cache=cache, client=external)
    cve_service = CveLookupService(settings, cache=cache, nvd=nvd, kev=kev, epss=epss)
    dns = FakeDnsScanner(
        {"example.com": ["203.0.113.10"], "www.example.com": ["203.0.113.10"]}
    )
    scan = await repository.create_scan("example.com", exposure="external")
    scan_id = scan["id"]
    pipeline = ScanPipeline(
        settings,
        database=database,
        repository=repository,
        event_bus=EventBus(),
        dns=dns,  # type: ignore[arg-type]
        http=probe,
        cache=cache,
        cve_service=cve_service,
    )
    try:
        result = await pipeline.run(scan_id)
    finally:
        await external.aclose()

    assert result.status == "completed", result.error
    assert result.stats["subdomains"] == 2
    assert result.stats["services"] == 2
    assert result.stats["technologies"] >= 2
    assert result.stats["vulnerabilities"] == 1
    assert result.stats["kev"] == 1
    assert result.stats["max_tri"] >= 8.0

    persisted = await repository.get_scan(scan_id)
    assert persisted is not None
    assert persisted["status"] == "completed"

    assets = await repository.get_scan_assets(scan_id)
    assert assets is not None
    names = {subdomain["name"] for subdomain in assets["subdomains"]}
    assert names == {"example.com", "www.example.com"}
    technologies = {
        tech["cpe"]
        for subdomain in assets["subdomains"]
        for service in subdomain["services"]
        for tech in service["technologies"]
    }
    assert "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*" in technologies

    vulns = await repository.get_scan_vulnerabilities(scan_id)
    assert vulns is not None
    assert vulns["items"][0]["cve_id"] == "CVE-2024-9000"
    assert vulns["items"][0]["kev"] is True
    assert vulns["items"][0]["tri"] >= 8.0
    assert vulns["items"][0]["match_evidence"]

    diff = await repository.scan_diff(scan_id)
    assert diff is not None
    assert diff["previous_scan_id"] is None

    from twilight.core.graph import build_asset_graph

    graph = build_asset_graph("example.com", assets["subdomains"], vulns["items"])
    assert "cve:CVE-2024-9000" in graph
