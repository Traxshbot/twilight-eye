from __future__ import annotations

import httpx
import pytest
import respx

from twilight.core.config import Settings
from twilight.intel.ghsa import GhsaClient
from twilight.intel.osv import OsvClient


@pytest.mark.asyncio
@respx.mock
async def test_osv_package_query_normalizes_aliases_and_fixes(settings: Settings):
    respx.post("https://api.osv.dev/v1/query").mock(
        return_value=httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "OSV-2024-1",
                        "aliases": ["CVE-2024-1111", "GHSA-aaaa-bbbb-cccc"],
                        "summary": "Example package vulnerability",
                        "details": "A vulnerable package version.",
                        "modified": "2024-06-01T00:00:00Z",
                        "severity": [
                            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                        ],
                        "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-79"]},
                        "affected": [
                            {
                                "package": {"name": "example", "ecosystem": "PyPI"},
                                "ranges": [
                                    {
                                        "type": "ECOSYSTEM",
                                        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                                    }
                                ],
                            }
                        ],
                        "references": [{"type": "ADVISORY", "url": "https://osv.dev/OSV-2024-1"}],
                    }
                ]
            },
        )
    )
    client = OsvClient(settings)
    items = await client.query_package("example", "1.0.0", "PyPI")
    await client.close()

    assert len(items) == 1
    item = items[0]
    assert item.id == "OSV-2024-1"
    assert item.cve_id == "CVE-2024-1111"
    assert item.cwe == ["CWE-79"]
    assert item.fixed_versions == ["2.0.0"]
    assert item.severity == "critical"
    assert item.as_dict()["aliases"][1] == "GHSA-aaaa-bbbb-cccc"


@pytest.mark.asyncio
@respx.mock
async def test_osv_direct_lookup(settings: Settings):
    respx.get("https://api.osv.dev/v1/vulns/OSV-2024-2").mock(
        return_value=httpx.Response(
            200,
            json={
                "id": "OSV-2024-2",
                "aliases": ["CVE-2024-2222"],
                "summary": "Direct advisory",
                "affected": [{"package": {"name": "pkg", "ecosystem": "npm"}}],
            },
        )
    )
    client = OsvClient(settings)
    item = await client.get_vulnerability("OSV-2024-2")
    await client.close()
    assert item is not None
    assert item.cve_id == "CVE-2024-2222"


@pytest.mark.asyncio
@respx.mock
async def test_ghsa_advisory_and_cve_lookup(settings: Settings):
    advisory = {
        "ghsa_id": "GHSA-1234-5678-9012",
        "cve_id": "CVE-2024-3333",
        "summary": "GHSA example",
        "description": "A verified advisory.",
        "severity": "high",
        "cvss": {"score": 8.1, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"},
        "cwes": [{"cwe_id": "CWE-89", "name": "SQL Injection"}],
        "references": [{"url": "https://github.com/advisories/GHSA-1234-5678-9012"}],
        "vulnerabilities": [
            {
                "package": {"ecosystem": "npm", "name": "example"},
                "vulnerable_version_range": "< 2.0.0",
                "first_patched_version": {"identifier": "2.0.0"},
            }
        ],
        "published_at": "2024-06-01T00:00:00Z",
        "updated_at": "2024-06-02T00:00:00Z",
    }
    respx.get("https://api.github.com/advisories/GHSA-1234-5678-9012").mock(
        return_value=httpx.Response(200, json=advisory)
    )
    respx.get(
        url__regex=r"https://api\.github\.com/advisories\?cve_id=CVE-2024-3333.*"
    ).mock(return_value=httpx.Response(200, json=[advisory]))

    client = GhsaClient(settings)
    direct = await client.get_advisory("GHSA-1234-5678-9012")
    found = await client.search_cve("CVE-2024-3333")
    await client.close()

    assert direct is not None
    assert direct.cvss_score == 8.1
    assert direct.cwe == ["CWE-89"]
    assert direct.patched_versions == ["2.0.0"]
    assert found and found[0].cve_id == "CVE-2024-3333"
