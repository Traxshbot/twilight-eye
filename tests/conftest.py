from __future__ import annotations

from pathlib import Path
from typing import AsyncIterator

import pytest
import pytest_asyncio

from twilight.core.config import Settings
from twilight.core.database import Database
from twilight.core.models import utcnow
from twilight.core.repository import Repository
from twilight.intel.cache import IntelCache


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "twilight-test.db",
        probe_rate=10_000,
        probe_ports=[80],
        deep_ports=[80, 8080],
        nvd_api_key="test-key",
        nvd_cache_ttl=3600,
        nvd_results_per_page=100,
        nvd_max_pages=1,
        kev_cache_ttl=3600,
        epss_cache_ttl=3600,
        dns_resolvers=[],
        allow_private_targets=True,
        certspotter_enabled=False,
        passive_osint_enabled=False,
        enrichment_enabled=False,
        posture_enabled=False,
        regional_feeds_enabled=False,
        cve_services_enabled=False,
        circl_vulnerability_enabled=False,
        llm_report_language="en",
        llm_model="test-model",
        exposure="external",
    )


@pytest_asyncio.fixture
async def database(settings: Settings) -> AsyncIterator[Database]:
    database = Database(settings)
    await database.init()
    yield database
    await database.dispose()


@pytest_asyncio.fixture
async def repository(database: Database) -> Repository:
    return Repository(database.session_factory)


@pytest_asyncio.fixture
async def cache(database: Database) -> IntelCache:
    return IntelCache(database.session_factory)


@pytest_asyncio.fixture
async def populated_scan(repository: Repository) -> dict[str, object]:
    scan = await repository.create_scan("example.com", exposure="external")
    scan_id = str(scan["id"])
    subdomain_id = await repository.add_subdomain(scan_id, "www.example.com", "test")
    await repository.add_dns_record(scan_id, subdomain_id, "A", "203.0.113.10")
    ip_id = await repository.add_ip(scan_id, "203.0.113.10")
    service_id = await repository.add_service(
        scan_id,
        subdomain_id,
        port=443,
        scheme="https",
        url="https://www.example.com/",
        open=True,
        status_code=200,
        title="Example",
        server="nginx/1.24.0",
        headers={"server": "nginx/1.24.0"},
        tls={
            "enabled": True,
            "version": "TLSv1.3",
            "certificate": {
                "issuer": "Test CA",
                "days_remaining": 190,
                "not_after": "2030-01-01T00:00:00+00:00",
            },
        },
        ip_id=ip_id,
    )
    tech_id = await repository.add_technology(
        scan_id,
        service_id,
        name="nginx",
        vendor="nginx",
        product="nginx",
        version="1.24.0",
        cpe="cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
        confidence=0.9,
        evidence=["header:server=nginx/1.24.0"],
    )
    await repository.add_technology(
        scan_id,
        service_id,
        name="WordPress",
        vendor="wordpress",
        product="wordpress",
        version="6.5.2",
        cpe="cpe:2.3:a:wordpress:wordpress:6.5.2:*:*:*:*:*:*:*",
        confidence=0.86,
        evidence=["html:meta generator"],
    )
    await repository.add_vulnerabilities(
        scan_id,
        [
            {
                "cve_id": "CVE-2024-0001",
                "technology_id": tech_id,
                "description": "Test nginx vulnerability",
                "cvss_score": 9.8,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "cvss_severity": "critical",
                "epss": 0.55,
                "epss_percentile": 0.97,
                "kev": True,
                "kev_due_date": "2024-06-30",
                "kev_required_action": "Apply vendor updates.",
                "tri": 10.0,
                "tri_severity": "critical",
                "published": "2024-01-01T00:00:00",
                "modified": "2024-02-01T00:00:00",
                "cwe": ["CWE-78"],
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-0001"],
                "match_evidence": [
                    {
                        "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                        "version_start_including": "1.20.0",
                        "version_end_excluding": "1.25.0",
                    }
                ],
            }
        ],
    )
    await repository.finalize_scan(scan_id)
    return {
        "scan_id": scan_id,
        "subdomain_id": subdomain_id,
        "service_id": service_id,
        "tech_id": tech_id,
        "created_at": utcnow(),
    }
