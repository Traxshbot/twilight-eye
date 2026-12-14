from __future__ import annotations

from typing import Any

import pytest

from twilight.core.config import Settings
from twilight.intel.circl import CIRCLVulnerability
from twilight.intel.cve_lookup import CveLookupService, GlobalSearchService, TechnologyRef
from twilight.intel.cve_v5 import CVEV5Vulnerability
from twilight.intel.epss import EpssScore
from twilight.intel.kev import KevEntry
from twilight.intel.nvd import NVDVulnerability


class NoNvd:
    async def fetch_cve(self, cve_id: str):
        return None

    async def search_keyword(self, query: str, *, limit: int = 50):
        return []

    async def search_cwe(self, cwe_id: str, *, limit: int = 50):
        return []

    async def lookup_cpe(self, *args: Any, **kwargs: Any):
        return []

    async def find_vulnerabilities(self, *args: Any, **kwargs: Any):
        return [
            NVDVulnerability(
                cve_id="CVE-2024-1234",
                description="",
                cvss_score=None,
                cvss_severity="none",
                published="2024-02-01T10:00:00Z",
            )
        ]

    async def close(self) -> None:
        return None


class NoOsv:
    async def get_vulnerability(self, vuln_id: str):
        return None

    async def query_package(self, *args: Any, **kwargs: Any):
        return []

    async def close(self) -> None:
        return None


class NoGhsa:
    async def search_cve(self, cve_id: str):
        return []

    async def get_advisory(self, ghsa_id: str):
        return None

    async def search(self, query: str, *, limit: int = 50):
        return []

    async def close(self) -> None:
        return None


class FakeCveV5:
    def __init__(self, record: CVEV5Vulnerability) -> None:
        self.record = record

    async def fetch(self, cve_id: str):
        return self.record if cve_id.upper() == self.record.cve_id else None

    async def fetch_many(self, cve_ids):
        return {
            cve_id: self.record
            for cve_id in cve_ids
            if cve_id.upper() == self.record.cve_id
        }

    async def close(self) -> None:
        return None


class FakeCircl:
    def __init__(self, record: CIRCLVulnerability) -> None:
        self.record = record

    async def fetch(self, cve_id: str):
        return self.record if cve_id.upper() == self.record.cve_id else None

    async def fetch_many(self, cve_ids):
        return {
            cve_id: self.record
            for cve_id in cve_ids
            if cve_id.upper() == self.record.cve_id
        }

    async def close(self) -> None:
        return None


class FakeKev:
    async def sync(self, **kwargs: Any):
        return []

    def get_entry(self, cve_id: str):
        return KevEntry(cve_id=cve_id) if cve_id == "CVE-2024-1234" else None

    async def close(self) -> None:
        return None


class FakeEpss:
    async def fetch_scores(self, cve_ids):
        return {
            cve_id: EpssScore(cve_id=cve_id, epss=0.8, percentile=0.99)
            for cve_id in cve_ids
        }

    async def close(self) -> None:
        return None


def _v5_record() -> CVEV5Vulnerability:
    return CVEV5Vulnerability(
        cve_id="CVE-2024-1234",
        state="PUBLISHED",
        assigner="Acme PSIRT",
        title="Acme Widget command injection",
        description="CNA description published before NVD enrichment.",
        cvss_score=9.3,
        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N",
        cvss_version="4.0",
        cvss_severity="critical",
        published="2024-02-01T10:00:00Z",
        cwe=["CWE-78"],
        references=["https://acme.example/security/CVE-2024-1234"],
    )


def _circl_record() -> CIRCLVulnerability:
    return CIRCLVulnerability(
        cve_id="CVE-2024-1234",
        euvd_ids=["EUVD-2024-1234"],
        gcve_ids=["GCVE-0-2024-1234"],
        aliases=[
            "CVE-2024-1234",
            "EUVD-2024-1234",
            "GCVE-0-2024-1234",
        ],
        title="Acme Widget command injection",
        description="CIRCL EUVD record.",
        cvss_score=9.3,
        cvss_severity="critical",
        bulletins=[
            {
                "id": "CERTFR-2024-AVI-0001",
                "url": "https://www.cert.ssi.gouv.fr/avis/CERTFR-2024-AVI-0001/",
                "title": "CERT-FR advisory",
                "source": "CERT-FR",
            }
        ],
        sources=["CIRCL Vulnerability-Lookup", "EUVD", "GCVE"],
    )


@pytest.mark.asyncio
async def test_global_search_captures_cna_record_before_nvd(settings: Settings):
    service = GlobalSearchService(
        settings,
        nvd=NoNvd(),  # type: ignore[arg-type]
        osv=NoOsv(),  # type: ignore[arg-type]
        ghsa=NoGhsa(),  # type: ignore[arg-type]
        kev=FakeKev(),  # type: ignore[arg-type]
        epss=FakeEpss(),  # type: ignore[arg-type]
        cve_v5=FakeCveV5(_v5_record()),  # type: ignore[arg-type]
        circl=FakeCircl(_circl_record()),  # type: ignore[arg-type]
    )
    try:
        result = await service.search("CVE-2024-1234", live=True, limit=10)
    finally:
        await service.close()

    assert result["total"] == 1
    item = result["items"][0]
    assert item["description"].startswith("CNA description")
    assert item["cna_cvss"] == pytest.approx(9.3)
    assert item["euvd_ids"] == ["EUVD-2024-1234"]
    assert item["gcve_ids"] == ["GCVE-0-2024-1234"]
    assert "EUVD-2024-1234" in item["aliases"]
    assert {"CVE Services", "CIRCL Vulnerability-Lookup", "EUVD", "GCVE"} <= set(
        item["sources"]
    )
    assert item["bulletins"][0]["id"] == "CERTFR-2024-AVI-0001"


@pytest.mark.asyncio
async def test_cve_lookup_enrichment_merges_cna_score_and_euvd(settings: Settings):
    service = CveLookupService(
        settings,
        nvd=NoNvd(),  # type: ignore[arg-type]
        kev=FakeKev(),  # type: ignore[arg-type]
        epss=FakeEpss(),  # type: ignore[arg-type]
        cve_v5=FakeCveV5(_v5_record()),  # type: ignore[arg-type]
        circl=FakeCircl(_circl_record()),  # type: ignore[arg-type]
    )
    try:
        enriched = await service.enrich_technologies(
            [
                TechnologyRef(
                    id=1,
                    name="Acme Widget",
                    vendor="acme",
                    product="widget",
                    version="1.0.0",
                )
            ]
        )
    finally:
        await service.close()

    assert len(enriched) == 1
    item = enriched[0]
    assert item.cve_id == "CVE-2024-1234"
    assert item.cna_cvss == pytest.approx(9.3)
    assert item.tri >= 8.0
    assert "EUVD-2024-1234" in item.aliases
    assert "CVE Services" in item.sources
    assert "CIRCL Vulnerability-Lookup" in item.sources
