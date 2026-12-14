from __future__ import annotations

from datetime import datetime, timezone

import pytest

from twilight.core.config import Settings
from twilight.intel.cve_lookup import CveLookupService, TechnologyRef
from twilight.intel.epss import EpssScore
from twilight.intel.nvd import NVDVulnerability


class FakeStrictNvd:
    def __init__(self, rows):
        self.rows = rows

    async def find_vulnerabilities(self, vendor, product, version, *, limit=None):
        return list(self.rows)[:limit]

    async def close(self):
        return None


class FakeNoKev:
    async def sync(self, **kwargs):
        return []

    def get_entry(self, cve_id):
        return None

    async def close(self):
        return None


class FakeSpikeEpss:
    async def fetch_scores(self, cve_ids):
        return {
            cve: EpssScore(cve_id=cve, epss=0.5, percentile=0.99, spike=True)
            for cve in cve_ids
        }

    async def close(self):
        return None


def _row(cve_id: str, published: str) -> NVDVulnerability:
    return NVDVulnerability(
        cve_id=cve_id,
        description="test",
        cvss_score=9.8,
        cvss_severity="critical",
        published=published,
        nvd_cvss=9.8,
        cna_cvss=8.8,
    )


@pytest.mark.asyncio
async def test_unversioned_old_cves_are_suppressed_and_risk_reduced(settings: Settings):
    nvd = FakeStrictNvd(
        [
            _row("CVE-2024-1000", datetime.now(timezone.utc).isoformat()),
            _row("CVE-2007-1000", "2007-01-01T00:00:00Z"),
        ]
    )
    service = CveLookupService(
        settings,
        nvd=nvd,  # type: ignore[arg-type]
        kev=FakeNoKev(),  # type: ignore[arg-type]
        epss=FakeSpikeEpss(),  # type: ignore[arg-type]
    )
    try:
        enriched = await service.enrich_technologies(
            [
                TechnologyRef(
                    id=1,
                    name="wordpress",
                    vendor="wordpress",
                    product="wordpress",
                    version=None,
                    cpe="cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*",
                )
            ]
        )
    finally:
        await service.close()
    assert [item.cve_id for item in enriched] == ["CVE-2024-1000"]
    item = enriched[0]
    assert item.match_confidence == "unversioned"
    assert item.epss_spike is True
    assert item.tri < 4.0


@pytest.mark.asyncio
async def test_versioned_match_keeps_confirmed_confidence(settings: Settings):
    nvd = FakeStrictNvd([_row("CVE-2024-1000", "2024-01-01T00:00:00Z")])
    service = CveLookupService(
        settings,
        nvd=nvd,  # type: ignore[arg-type]
        kev=FakeNoKev(),  # type: ignore[arg-type]
        epss=FakeSpikeEpss(),  # type: ignore[arg-type]
    )
    try:
        enriched = await service.enrich_technologies(
            [
                TechnologyRef(
                    id=1,
                    name="nginx",
                    vendor="nginx",
                    product="nginx",
                    version="1.24.0",
                    cpe="cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
                )
            ]
        )
    finally:
        await service.close()
    assert enriched[0].match_confidence == "confirmed"
    assert enriched[0].tri >= 7.0
