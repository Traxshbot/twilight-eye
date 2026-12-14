from __future__ import annotations

import pytest

from twilight.intel.cve_lookup import CveLookupService, TechnologyRef
from twilight.intel.epss import EpssScore
from twilight.intel.nvd import CpeMatch, NVDVulnerability


class FakeNvd:
    def __init__(self) -> None:
        self.calls = 0

    async def find_vulnerabilities(self, vendor, product, version, *, limit=None):
        self.calls += 1
        return [
            NVDVulnerability(
                cve_id="CVE-2024-1234",
                description="test",
                cvss_score=9.8,
                cvss_severity="critical",
                cpe_matches=[
                    CpeMatch(
                        criteria="cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                        version_start_including="1.20.0",
                        version_end_excluding="1.25.0",
                    )
                ],
            )
        ]

    async def close(self) -> None:
        return None


class FakeKev:
    async def sync(self, *, force: bool = False):
        return []

    def get_entry(self, cve_id):
        return None

    async def close(self) -> None:
        return None


class FakeEpss:
    async def fetch_scores(self, cve_ids, *, force: bool = False):
        return {cve: EpssScore(cve_id=cve, epss=0.5, percentile=0.95) for cve in cve_ids}

    async def close(self) -> None:
        return None


@pytest.mark.asyncio
async def test_cve_lookup_links_same_technology_on_multiple_services(settings):
    service = CveLookupService(
        settings,
        nvd=FakeNvd(),  # type: ignore[arg-type]
        kev=FakeKev(),  # type: ignore[arg-type]
        epss=FakeEpss(),  # type: ignore[arg-type]
    )
    techs = [
        TechnologyRef(1, "nginx", "nginx", "nginx", "1.24.0"),
        TechnologyRef(2, "nginx", "nginx", "nginx", "1.24.0"),
    ]
    enriched = await service.enrich_technologies(techs)
    assert len(enriched) == 2
    assert {item.technology_id for item in enriched} == {1, 2}
    assert all(item.cve_id == "CVE-2024-1234" for item in enriched)
    assert all(item.tri >= 7.5 for item in enriched)
    assert all(item.matched_criteria for item in enriched)
