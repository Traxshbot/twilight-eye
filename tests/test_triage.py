from __future__ import annotations

import httpx
import pytest

from twilight.api.app import create_app
from twilight.core.config import Settings
from twilight.core.database import Database
from twilight.core.repository import Repository


async def _add_nginx_vuln(
    repository: Repository, scan_id: str, version: str = "1.24.0"
) -> int:
    subdomain_id = await repository.add_subdomain(scan_id, "app.example.com", "test")
    service_id = await repository.add_service(
        scan_id,
        subdomain_id,
        port=443,
        scheme="https",
        url="https://app.example.com/",
        open=True,
        status_code=200,
        headers={},
        tls={},
    )
    tech_id = await repository.add_technology(
        scan_id,
        service_id,
        name="nginx",
        vendor="nginx",
        product="nginx",
        version=version,
        cpe=f"cpe:2.3:a:nginx:nginx:{version}:*:*:*:*:*:*:*",
        confidence=0.9,
        evidence=[],
    )
    await repository.add_vulnerabilities(
        scan_id,
        [
            {
                "cve_id": "CVE-2024-0001",
                "technology_id": tech_id,
                "description": "Synthetic nginx CVE",
                "cvss_score": 9.8,
                "cvss_severity": "critical",
                "epss": 0.5,
                "kev": True,
                "tri": 10.0,
                "tri_severity": "critical",
                "cwe": ["CWE-79"],
                "references": [],
                "match_evidence": [],
            }
        ],
    )
    return tech_id


@pytest.mark.asyncio
async def test_triage_status_survives_new_scan_and_excludes_risk(
    repository: Repository, populated_scan: dict[str, object]
):
    target = "example.com"
    await repository.set_cve_triage(
        target,
        "CVE-2024-0001",
        "patched",
        note="Patched on the edge",
        cpe_or_product="nginx",
    )
    existing = await repository.get_scan_vulnerabilities(str(populated_scan["scan_id"]))
    assert existing is not None
    item = existing["items"][0]
    assert item["triage_status"] == "patched"
    assert item["triage_note"] == "Patched on the edge"
    assert existing["stats"]["max_tri"] == 0.0
    assert existing["stats"]["active_total"] == 0
    assert existing["stats"]["suppressed"] == 1

    second = await repository.create_scan(target, exposure="external")
    second_id = str(second["id"])
    await _add_nginx_vuln(repository, second_id, version="1.25.0")
    await repository.finalize_scan(second_id)
    propagated = await repository.get_scan_vulnerabilities(second_id)
    assert propagated is not None
    assert propagated["items"][0]["triage_status"] == "patched"
    assert propagated["stats"]["max_tri"] == 0.0
    assert (await repository.get_scan(second_id))["stats"]["suppressed"] == 1

    await repository.set_cve_triage(
        target,
        "CVE-2024-0001",
        "open",
        cpe_or_product="nginx",
    )
    reopened = await repository.get_scan_vulnerabilities(second_id)
    assert reopened is not None
    assert reopened["stats"]["max_tri"] == 10.0
    assert reopened["items"][0]["triage_status"] == "open"


@pytest.mark.asyncio
async def test_triage_api_patch_and_validation(
    settings: Settings,
    database: Database,
    repository: Repository,
    populated_scan: dict[str, object],
):
    scan_id = str(populated_scan["scan_id"])
    app = create_app(settings, database=database)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.patch(
                "/api/cve/CVE-2024-0001/triage",
                json={
                    "target": "example.com",
                    "status": "false_positive",
                    "note": "Not exposed",
                    "cpe_or_product": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
                },
            )
            assert response.status_code == 200
            assert response.json()["status"] == "false_positive"

            vulnerabilities = await client.get(f"/api/scans/{scan_id}/vulnerabilities")
            assert vulnerabilities.status_code == 200
            payload = vulnerabilities.json()
            assert payload["items"][0]["triage_status"] == "false_positive"
            assert payload["stats"]["max_tri"] == 0.0
            assert payload["stats"]["suppressed"] == 1

            invalid = await client.patch(
                "/api/cve/CVE-2024-0001/triage",
                json={"status": "accepted_risk"},
            )
            assert invalid.status_code == 422

            missing = await client.patch(
                "/api/cve/CVE-2024-0001/triage",
                json={"target": "example.com", "status": "unknown"},
            )
            assert missing.status_code == 422

            memory = await repository.get_cve_triage("example.com")
            assert memory[0]["status"] == "false_positive"
