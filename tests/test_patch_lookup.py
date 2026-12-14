from __future__ import annotations

import pytest

from twilight.core.config import Settings
from twilight.intel.epss import EpssScore
from twilight.intel.fresh import watchlist_matches
from twilight.intel.kev import KevEntry
from twilight.intel.nvd import NVDVulnerability
from twilight.intel.patch_lookup import PatchLookupService


class FakePatchNvd:
    async def fetch_cve(self, cve_id):
        return NVDVulnerability(
            cve_id=cve_id,
            description="Patch-related vulnerability",
            cvss_score=8.8,
            cvss_severity="high",
            nvd_cvss=8.8,
            cna_cvss=7.2,
        )

    async def search_keyword(self, query, *, limit=50):
        return []

    async def close(self):
        return None


class FakePatchOsv:
    async def get_vulnerability(self, vuln_id):
        return None

    async def query_package(self, *args, **kwargs):
        return []

    async def close(self):
        return None


class FakePatchGhsa:
    async def search_cve(self, cve_id):
        return []

    async def search(self, query, *, limit=50):
        return []

    async def search_affects(self, package):
        return []

    async def close(self):
        return None


class FakePatchKev:
    async def sync(self, **kwargs):
        return []

    def get_entry(self, cve_id):
        return KevEntry(cve_id=cve_id, due_date="2024-06-30")

    async def close(self):
        return None


class FakePatchEpss:
    async def fetch_scores(self, cve_ids):
        return {
            cve: EpssScore(cve_id=cve, epss=0.4, percentile=0.9, spike=True)
            for cve in cve_ids
        }

    async def close(self):
        return None


@pytest.mark.asyncio
async def test_patch_lookup_merges_live_sources(settings: Settings):
    service = PatchLookupService(
        settings,
        nvd=FakePatchNvd(),  # type: ignore[arg-type]
        osv=FakePatchOsv(),  # type: ignore[arg-type]
        ghsa=FakePatchGhsa(),  # type: ignore[arg-type]
        kev=FakePatchKev(),  # type: ignore[arg-type]
        epss=FakePatchEpss(),  # type: ignore[arg-type]
    )
    try:
        result = await service.lookup("CVE-2024-1234")
    finally:
        await service.close()
    assert result["total"] == 1
    item = result["items"][0]
    assert item["cve_id"] == "CVE-2024-1234"
    assert item["kev"] is True
    assert item["epss"] == 0.4
    assert item["epss_spike"] is True
    assert item["tri"] >= 8.0
    assert "NVD" in item["sources"]


def test_watchlist_matching_product_and_cwe():
    item = {
        "cve_id": "CVE-2024-9999",
        "cwe": ["CWE-89"],
        "affected": [{"product": "example", "vendor": "acme"}],
    }
    assert watchlist_matches(
        item, {"query_type": "product", "query_value": "example"}
    )
    assert watchlist_matches(item, {"query_type": "cwe", "query_value": "CWE-89"})
    assert not watchlist_matches(
        item, {"query_type": "product", "query_value": "other"}
    )
