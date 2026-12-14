from __future__ import annotations

from typing import Any

import pytest

from twilight.core.config import Settings
from twilight.intel.cve_lookup import GlobalSearchService
from twilight.intel.epss import EpssScore
from twilight.intel.ghsa import GHSAAVulnerability
from twilight.intel.kev import KevEntry
from twilight.intel.nvd import NVDVulnerability
from twilight.intel.osv import OSVVulnerability


class FakeRepository:
    async def search_cve_catalog(self, **kwargs: Any) -> dict[str, Any]:
        return {
            "items": [
                {
                    "cve_id": "CVE-2024-0001",
                    "description": "Local nginx finding",
                    "severity": "critical",
                    "cvss_score": 9.8,
                    "epss": 0.4,
                    "kev": False,
                    "tri": 9.0,
                    "cwe": ["CWE-78"],
                    "affected": [{"technology": "nginx", "subdomain": "www.example.com"}],
                    "ai_verdict": "confirmed",
                }
            ],
            "total": 1,
        }


class FakeNvd:
    async def fetch_cve(self, cve_id: str):
        return NVDVulnerability(
            cve_id=cve_id,
            description="Live NVD record",
            cvss_score=9.8,
            cvss_severity="critical",
            cwe=["CWE-78"],
            references=["https://example.test/patch"],
            reference_tags=[{"url": "https://example.test/exploit", "tags": ["Exploit"]}],
            has_public_poc_ref=True,
        )

    async def search_keyword(self, query: str, *, limit: int = 50):
        return []

    async def search_cwe(self, cwe_id: str, *, limit: int = 50):
        return []

    async def lookup_cpe(self, *args: Any, **kwargs: Any):
        return []

    async def close(self):
        return None


class FakeOsv:
    async def get_vulnerability(self, vuln_id: str):
        return OSVVulnerability(
            id="OSV-2024-1",
            aliases=["CVE-2024-0001"],
            summary="OSV record",
            severity="critical",
            cwe=["CWE-78"],
            fixed_versions=["1.25.0"],
        )

    async def query_package(self, *args: Any, **kwargs: Any):
        return []

    async def close(self):
        return None


class FakeGhsa:
    async def search_cve(self, cve_id: str):
        return [
            GHSAAVulnerability(
                ghsa_id="GHSA-1234-5678-9012",
                cve_id=cve_id,
                summary="GHSA record",
                severity="high",
                cvss_score=8.1,
                patched_versions=["1.25.0"],
            )
        ]

    async def get_advisory(self, ghsa_id: str):
        return None

    async def search(self, query: str, *, limit: int = 50):
        return []

    async def close(self):
        return None


class FakeKev:
    async def sync(self, **kwargs: Any):
        return []

    def get_entry(self, cve_id: str):
        if cve_id == "CVE-2024-0001":
            return KevEntry(
                cve_id=cve_id,
                due_date="2024-06-30",
                required_action="Patch.",
            )
        return None

    async def close(self):
        return None


class FakeEpss:
    async def fetch_scores(self, cve_ids):
        return {
            "CVE-2024-0001": EpssScore(
                cve_id="CVE-2024-0001", epss=0.97, percentile=0.999
            )
        }

    async def close(self):
        return None


@pytest.mark.asyncio
async def test_global_search_merges_local_nvd_osv_ghsa_kev_epss(settings: Settings):
    service = GlobalSearchService(
        settings,
        repository=FakeRepository(),
        nvd=FakeNvd(),  # type: ignore[arg-type]
        osv=FakeOsv(),  # type: ignore[arg-type]
        ghsa=FakeGhsa(),  # type: ignore[arg-type]
        kev=FakeKev(),  # type: ignore[arg-type]
        epss=FakeEpss(),  # type: ignore[arg-type]
    )
    result = await service.search("CVE-2024-0001", live=True, limit=20)
    await service.close()

    assert result["live"] is True
    assert result["total"] == 1
    item = result["items"][0]
    assert item["cve_id"] == "CVE-2024-0001"
    assert item["kev"] is True
    assert item["has_public_poc_ref"] is True
    assert item["epss"] == 0.97
    assert item["tri"] >= 8.0
    assert {"LOCAL DB", "NVD", "OSV", "GHSA"} <= set(item["sources"])
    assert item["patched_versions"] == ["1.25.0"]
    assert result["stats"]["public_poc"] == 1


@pytest.mark.asyncio
async def test_global_search_local_only(settings: Settings):
    service = GlobalSearchService(
        settings,
        repository=FakeRepository(),
        nvd=FakeNvd(),  # type: ignore[arg-type]
        osv=FakeOsv(),  # type: ignore[arg-type]
        ghsa=FakeGhsa(),  # type: ignore[arg-type]
        kev=FakeKev(),  # type: ignore[arg-type]
        epss=FakeEpss(),  # type: ignore[arg-type]
    )
    result = await service.search("nginx", live=False, limit=20)
    await service.close()

    assert result["total"] == 1
    assert result["items"][0]["sources"] == ["LOCAL DB"]
    assert result["live"] is False
