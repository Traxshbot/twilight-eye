from __future__ import annotations

import httpx
import pytest

from twilight.api.app import create_app
from twilight.core.config import Settings
from twilight.core.database import Database
from twilight.core.repository import Repository
from twilight.reporting.reports import ReportGenerator


@pytest.mark.asyncio
async def test_html_report_is_autonomous_and_contains_posture(
    repository: Repository, populated_scan: dict[str, object], tmp_path
):
    scan_id = str(populated_scan["scan_id"])
    await repository.merge_scan_osint(
        scan_id,
        {
            "posture": {
                "target": "example.com",
                "score": 61,
                "stats": {"total": 3, "high": 2, "medium": 1, "low": 0, "critical": 0},
                "headers": {"missing": ["CSP", "X-Frame-Options"]},
                "tls": {"expiring_soon": [{"subdomain": "www.example.com"}], "expired": []},
                "email": {"spf_present": True, "dmarc_present": True, "dmarc_policy": "reject", "caa_present": False},
                "web": {"security_txt": {"present": True, "url": "https://example.com/.well-known/security.txt"}},
                "dns": {"dangling_cnames": []},
                "findings": [
                    {
                        "id": "posture:headers",
                        "severity": "high",
                        "title": "Missing HTTP security headers",
                        "detail": "CSP, X-Frame-Options",
                    }
                ],
            }
        },
    )
    await repository.set_cve_triage(
        "example.com",
        "CVE-2024-0001",
        "accepted_risk",
        cpe_or_product="cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
    )
    content = await ReportGenerator(repository).html(scan_id)

    assert content.startswith("<!doctype html>")
    assert "TWILIGHT EYE" in content
    assert "CVE-2024-0001" in content
    assert "Configuration &amp; Posture Audit" in content
    assert "ACCEPTED RISK" in content
    assert "#eaeaea" in content
    assert "#e91e63" in content
    assert "<style>" in content
    assert "<script" not in content
    assert "cdn." not in content
    assert "security.txt" in content

    saved = await ReportGenerator(repository).save(
        scan_id, "html", tmp_path / "report.html"
    )
    assert saved.exists()
    assert saved.suffix == ".html"


@pytest.mark.asyncio
async def test_html_report_endpoint(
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
            response = await client.get(f"/api/scans/{scan_id}/report.html")
            assert response.status_code == 200
            assert response.headers["content-type"].startswith("text/html")
            assert "<!doctype html>" in response.text
            missing = await client.get("/api/scans/does-not-exist/report.html")
            assert missing.status_code == 404
