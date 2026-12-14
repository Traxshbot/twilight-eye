from __future__ import annotations

import httpx
import pytest
import respx

from twilight.core.config import Settings
from twilight.intel.cache import IntelCache
from twilight.intel.cve_v5 import CVEV5Client, CVEV5Error, parse_cve_v5

CVE_RECORD = {
    "dataType": "CVE_RECORD",
    "dataVersion": "5.0",
    "cveMetadata": {
        "cveId": "CVE-2024-1234",
        "assignerOrgId": "acme",
        "assignerShortName": "Acme PSIRT",
        "state": "PUBLISHED",
        "datePublished": "2024-02-01T10:00:00.000Z",
        "dateUpdated": "2024-02-02T11:00:00.000Z",
    },
    "containers": {
        "cna": {
            "providerMetadata": {"orgId": "acme", "shortName": "Acme PSIRT"},
            "title": "Acme Widget command injection",
            "descriptions": [
                {"lang": "fr", "value": "Description française."},
                {
                    "lang": "en",
                    "value": "Acme Widget before 1.2.3 allows authenticated command injection.",
                },
            ],
            "metrics": [
                {
                    "cvssV3_1": {
                        "version": "3.1",
                        "baseScore": 8.8,
                        "baseSeverity": "HIGH",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                    }
                },
                {
                    "cvssV4_0": {
                        "version": "4.0",
                        "baseScore": 9.3,
                        "baseSeverity": "CRITICAL",
                        "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                    }
                },
            ],
            "problemTypes": [
                {
                    "descriptions": [
                        {
                            "cweId": "CWE-78",
                            "description": "Improper Neutralization of Special Elements used in an OS Command",
                            "lang": "en",
                            "type": "CWE",
                        }
                    ]
                }
            ],
            "references": [
                {
                    "url": "https://acme.example/security/CVE-2024-1234",
                    "name": "Vendor advisory",
                    "tags": ["vendor-advisory", "patch"],
                }
            ],
            "affected": [
                {
                    "vendor": "acme",
                    "product": "widget",
                    "packageName": "acme-widget",
                    "collectionURL": "https://registry.example/acme",
                    "defaultStatus": "unaffected",
                    "cpes": ["cpe:2.3:a:acme:widget:1.0.0:*:*:*:*:*:*:*"],
                    "versions": [
                        {
                            "version": "0",
                            "status": "affected",
                            "versionType": "semver",
                            "lessThan": "1.2.3",
                        },
                        {
                            "version": "1.2.3",
                            "status": "unaffected",
                        },
                    ],
                }
            ],
        }
    },
}


def test_parse_cve_v5_extracts_cna_metrics_and_version_ranges():
    record = parse_cve_v5(CVE_RECORD)

    assert record.cve_id == "CVE-2024-1234"
    assert record.assigner == "Acme PSIRT"
    assert record.description.startswith("Acme Widget before 1.2.3")
    assert record.cvss_score == pytest.approx(9.3)
    assert record.cvss_version == "4.0"
    assert record.cvss_severity == "critical"
    assert record.cvss_vector.startswith("CVSS:4.0/")
    assert record.cwe == ["CWE-78"]
    assert record.references == ["https://acme.example/security/CVE-2024-1234"]
    assert record.reference_tags[0]["tags"] == ["vendor-advisory", "patch"]
    assert record.affected[0].vendor == "acme"
    assert record.affected[0].product == "widget"
    assert record.affected[0].cpes == ["cpe:2.3:a:acme:widget:1.0.0:*:*:*:*:*:*:*"]
    assert record.affected[0].versions[0].less_than == "1.2.3"
    assert record.affected[0].versions[1].status == "unaffected"
    payload = record.as_dict()
    assert payload["cna_cvss"] == pytest.approx(9.3)
    assert payload["source"] == "CVE Services"
    assert payload["affected"][0]["version_ranges"][0]["less_than"] == "1.2.3"


@pytest.mark.asyncio
@respx.mock
async def test_cve_v5_client_fetches_and_caches(
    settings: Settings, cache: IntelCache
):
    route = respx.get(
        f"{settings.cve_services_base}/CVE-2024-1234"
    ).mock(return_value=httpx.Response(200, json=CVE_RECORD))
    client = CVEV5Client(settings, cache=cache)
    try:
        first = await client.fetch("cve-2024-1234")
        second = await client.fetch("CVE-2024-1234")
    finally:
        await client.close()

    assert first is not None and second is not None
    assert first.cve_id == "CVE-2024-1234"
    assert second.cvss_score == pytest.approx(9.3)
    assert route.call_count == 1


@pytest.mark.asyncio
@respx.mock
async def test_cve_v5_client_returns_none_on_404(settings: Settings):
    respx.get(f"{settings.cve_services_base}/CVE-2024-9999").mock(
        return_value=httpx.Response(404)
    )
    client = CVEV5Client(settings)
    try:
        assert await client.fetch("CVE-2024-9999") is None
    finally:
        await client.close()


@pytest.mark.asyncio
@respx.mock
async def test_cve_v5_client_rejects_invalid_payload(settings: Settings):
    respx.get(f"{settings.cve_services_base}/CVE-2024-7777").mock(
        return_value=httpx.Response(200, json=[])
    )
    client = CVEV5Client(settings)
    try:
        with pytest.raises(CVEV5Error):
            await client.fetch("CVE-2024-7777")
    finally:
        await client.close()
