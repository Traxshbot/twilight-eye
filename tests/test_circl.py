from __future__ import annotations

import httpx
import pytest
import respx

from twilight.core.config import Settings
from twilight.intel.cache import IntelCache
from twilight.intel.circl import CIRCLClient, CIRCLError, parse_circl

CIRCL_RECORD = {
    "cveMetadata": {
        "cveId": "CVE-2024-1234",
        "state": "PUBLISHED",
        "datePublished": "2024-02-01T10:00:00.000Z",
        "dateUpdated": "2024-02-02T11:00:00.000Z",
    },
    "containers": {
        "cna": {
            "descriptions": [
                {
                    "lang": "en",
                    "value": "Acme Widget command injection before 1.2.3.",
                }
            ],
            "metrics": [
                {
                    "cvssV3_1": {
                        "version": "3.1",
                        "baseScore": 8.8,
                        "baseSeverity": "HIGH",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                    }
                }
            ],
            "problemTypes": [
                {"descriptions": [{"cweId": "CWE-78", "lang": "en", "type": "CWE"}]}
            ],
            "references": [{"url": "https://acme.example/advisory"}],
            "affected": [
                {
                    "vendor": "acme",
                    "product": "widget",
                    "versions": [{"version": "0", "status": "affected", "lessThan": "1.2.3"}],
                }
            ],
        }
    },
    "euvd": {"id": "EUVD-2024-1234"},
    "gcve": ["GCVE-0-2024-1234"],
    "aliases": ["GHSA-1234-5678-9012"],
    "related": [
        {
            "id": "CERTFR-2024-AVI-0001",
            "url": "https://www.cert.ssi.gouv.fr/avis/CERTFR-2024-AVI-0001/",
            "title": "CERT-FR advisory",
            "source": "CERT-FR",
        }
    ],
}


def test_parse_circl_extracts_european_identifiers_and_bulletins():
    record = parse_circl(CIRCL_RECORD)

    assert record.cve_id == "CVE-2024-1234"
    assert record.euvd_ids == ["EUVD-2024-1234"]
    assert record.gcve_ids == ["GCVE-0-2024-1234"]
    assert "EUVD-2024-1234" in record.aliases
    assert "GCVE-0-2024-1234" in record.aliases
    assert "GHSA-1234-5678-9012" in record.aliases
    assert record.cvss_score == pytest.approx(8.8)
    assert record.cvss_severity == "high"
    assert record.cwe == ["CWE-78"]
    assert record.affected[0]["vendor"] == "acme"
    bulletin_ids = {item["id"] for item in record.bulletins}
    assert "CERTFR-2024-AVI-0001" in bulletin_ids
    assert "EUVD-2024-1234" in bulletin_ids
    assert "GCVE-0-2024-1234" in bulletin_ids
    payload = record.as_dict()
    assert payload["euvd_id"] == "EUVD-2024-1234"
    assert "EUVD" in payload["sources"]


@pytest.mark.asyncio
@respx.mock
async def test_circl_client_fetches_and_caches(settings: Settings, cache: IntelCache):
    route = respx.get(
        f"{settings.circl_vulnerability_base}/cve/CVE-2024-1234"
    ).mock(
        return_value=httpx.Response(
            200, json={"data": CIRCL_RECORD}
        )
    )
    client = CIRCLClient(settings, cache=cache)
    try:
        first = await client.fetch("CVE-2024-1234")
        second = await client.fetch("cve-2024-1234")
    finally:
        await client.close()

    assert first is not None and second is not None
    assert first.cve_id == "CVE-2024-1234"
    assert second.euvd_ids == ["EUVD-2024-1234"]
    assert route.call_count == 1


@pytest.mark.asyncio
@respx.mock
async def test_circl_last_feed_returns_normalized_records(
    settings: Settings, cache: IntelCache
):
    second = {
        "cveMetadata": {"cveId": "CVE-2024-5678"},
        "containers": {"cna": {"descriptions": [{"lang": "en", "value": "Second"}]}},
    }
    route = respx.get(f"{settings.circl_vulnerability_base}/last/5").mock(
        return_value=httpx.Response(200, json={"data": [CIRCL_RECORD, second]})
    )
    client = CIRCLClient(settings, cache=cache)
    try:
        records = await client.last(5)
        cached = await client.last(5)
    finally:
        await client.close()

    assert [record.cve_id for record in records] == [
        "CVE-2024-1234",
        "CVE-2024-5678",
    ]
    assert cached[0].euvd_ids == ["EUVD-2024-1234"]
    assert route.call_count == 1


@pytest.mark.asyncio
@respx.mock
async def test_circl_last_feed_handles_osv_and_csaf_records(settings: Settings):
    osv_record = {
        "id": "PYSEC-2025-19",
        "aliases": ["CVE-2025-1889", "GHSA-769v-p64c-89pr"],
        "details": "picklescan issue",
        "published": "2025-03-03T19:15:34+00:00",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "picklescan"},
                "versions": ["0.0.21"],
            }
        ],
    }
    csaf_record = {
        "document": {
            "title": "Red Hat advisory",
            "tracking": {"id": "RHSA-2026:0001"},
            "notes": [{"category": "summary", "text": "BIND security update"}],
            "references": [{"url": "https://access.redhat.com/errata/RHSA-2026:0001"}],
        },
        "vulnerabilities": [{"cve": "CVE-2026-3039"}],
    }
    respx.get(f"{settings.circl_vulnerability_base}/last/50").mock(
        return_value=httpx.Response(200, json=[osv_record, csaf_record])
    )
    client = CIRCLClient(settings)
    try:
        records = await client.last(50)
    finally:
        await client.close()

    assert [record.cve_id for record in records] == [
        "CVE-2025-1889",
        "CVE-2026-3039",
    ]
    assert "PYSEC-2025-19" in records[0].aliases
    assert {item["id"] for item in records[1].bulletins} == {"RHSA-2026:0001"}
    assert records[1].description == "BIND security update"


@pytest.mark.asyncio
@respx.mock
async def test_circl_client_degrades_on_404_and_http_error(settings: Settings):
    respx.get(f"{settings.circl_vulnerability_base}/cve/CVE-2024-9999").mock(
        return_value=httpx.Response(404)
    )
    respx.get(f"{settings.circl_vulnerability_base}/cve/CVE-2024-0001").mock(
        return_value=httpx.Response(503)
    )
    client = CIRCLClient(settings)
    try:
        assert await client.fetch("CVE-2024-9999") is None
        with pytest.raises(CIRCLError):
            await client.fetch("CVE-2024-0001")
    finally:
        await client.close()
