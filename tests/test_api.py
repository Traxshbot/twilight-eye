from __future__ import annotations

import asyncio
import base64
from pathlib import Path

import httpx
import pytest

from twilight.api.app import create_app
from twilight.core.config import Settings
from twilight.core.database import Database
from twilight.core.pipeline import PipelineResult
from twilight.core.repository import Repository


@pytest.mark.asyncio
async def test_api_end_to_end(
    settings: Settings,
    database: Database,
    repository: Repository,
    populated_scan,
    monkeypatch: pytest.MonkeyPatch,
):
    scan_id = str(populated_scan["scan_id"])

    async def fake_ai_run(self, scan_id: str, *, report_id: int | None = None):
        if report_id is None:
            report_id = await self.repository.create_ai_report(
                scan_id, model="test-model", language="en"
            )
        await self.repository.complete_ai_report(
            report_id,
            executive_summary="AI summary",
            triage=[{"cve_id": "CVE-2024-0001", "verdict": "confirmed", "applicable": True}],
            remediation_plan="Patch nginx.",
            raw_response="{}",
        )
        await self.repository.apply_ai_verdicts(
            scan_id,
            [
                {
                    "cve_id": "CVE-2024-0001",
                    "verdict": "confirmed",
                    "applicable": True,
                    "confidence": 0.95,
                    "reasoning": "Version matches.",
                    "recommendation": "Patch.",
                }
            ],
        )
        return await self.repository.get_latest_ai_report(scan_id)

    async def fake_pipeline_run(self, scan_id: str):
        repo = await self._ensure_repository()
        await repo.set_scan_status(scan_id, "completed", started=True, finished=True)
        return PipelineResult(scan_id=scan_id, status="completed", stats={}, duration_seconds=0.0)

    monkeypatch.setattr("twilight.ai.oracle.AIOracle.run", fake_ai_run)
    monkeypatch.setattr("twilight.core.pipeline.ScanPipeline.run", fake_pipeline_run)

    app = create_app(settings, database=database)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            health = await client.get("/api/health")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"

            scans = await client.get("/api/scans")
            assert scans.status_code == 200
            assert scans.json()["items"][0]["id"] == scan_id

            detail = await client.get(f"/api/scans/{scan_id}")
            assert detail.status_code == 200
            assert detail.json()["scan"]["target"] == "example.com"

            assets = await client.get(f"/api/scans/{scan_id}/assets")
            assert assets.status_code == 200
            assert assets.json()["subdomains"][0]["name"] == "www.example.com"
            assert assets.json()["subdomains"][0]["services"][0]["technologies"]
            assert "osint" in assets.json()

            osint = await client.get(f"/api/scans/{scan_id}/osint")
            assert osint.status_code == 200
            assert osint.json()["scan_id"] == scan_id
            assert "rdap" in osint.json()
            assert "wayback_urls" in osint.json()
            assert "posture" in osint.json()

            vulns = await client.get(
                f"/api/scans/{scan_id}/vulnerabilities",
                params={"severity": "critical", "kev": "true", "min_tri": 8},
            )
            assert vulns.status_code == 200
            payload = vulns.json()
            assert payload["items"][0]["cve_id"] == "CVE-2024-0001"
            assert payload["items"][0]["kev"] is True

            filtered_out = await client.get(
                f"/api/scans/{scan_id}/vulnerabilities", params={"severity": "low"}
            )
            assert filtered_out.json()["filtered"] == 0

            catalog = await client.get("/api/cve", params={"q": "nginx", "kev": "true"})
            assert catalog.status_code == 200
            assert catalog.json()["total"] == 1
            assert catalog.json()["items"][0]["scans"][0]["target"] == "example.com"
            assert "remediation" in catalog.json()

            live_catalog = await client.get(
                "/api/cve/search", params={"q": "nginx", "live": "false"}
            )
            assert live_catalog.status_code == 200
            assert live_catalog.json()["live"] is False
            assert live_catalog.json()["items"][0]["cve_id"] == "CVE-2024-0001"

            graph = await client.get(f"/api/scans/{scan_id}/graph")
            assert graph.status_code == 200
            assert graph.json()["elements"]["nodes"]
            graph_json = await client.get(f"/api/scans/{scan_id}/graph", params={"format": "json"})
            assert graph_json.status_code == 200
            assert graph_json.json()["directed"] is True
            graphml = await client.get(
                f"/api/scans/{scan_id}/graph", params={"format": "graphml"}
            )
            assert graphml.status_code == 200
            assert graphml.text.startswith("<?xml")

            report = await client.get(f"/api/scans/{scan_id}/report.md")
            assert report.status_code == 200
            assert "CVE-2024-0001" in report.text

            report_json = await client.get(f"/api/scans/{scan_id}/report.json")
            assert report_json.status_code == 200
            assert report_json.json()["scan"]["id"] == scan_id

            diff = await client.get(f"/api/scans/{scan_id}/diff")
            assert diff.status_code == 200
            assert diff.json()["scan_id"] == scan_id

            ai_status = await client.get(f"/api/scans/{scan_id}/ai")
            assert ai_status.status_code == 200
            assert ai_status.json()["status"] == "never"

            pending = await repository.create_scan("pending.example.com")
            blocked = await client.post(f"/api/scans/{pending['id']}/ai")
            assert blocked.status_code == 409

            ai_start = await client.post(f"/api/scans/{scan_id}/ai")
            assert ai_start.status_code == 202
            started_report_id = ai_start.json()["report_id"]
            immediate = await client.get(f"/api/scans/{scan_id}/ai")
            assert immediate.json()["report"]["id"] == started_report_id
            assert immediate.json()["status"] in {"running", "completed"}
            for _ in range(40):
                await asyncio.sleep(0.02)
                ai_after = await client.get(f"/api/scans/{scan_id}/ai")
                if ai_after.json()["status"] == "completed":
                    break
            assert ai_after.json()["status"] == "completed"
            assert ai_after.json()["report"]["id"] == started_report_id
            assert ai_after.json()["report"]["executive_summary"] == "AI summary"

            ai_confirmed = await client.get(
                "/api/cve", params={"ai_confirmed": "true", "page_size": 50}
            )
            assert ai_confirmed.status_code == 200
            assert ai_confirmed.json()["total"] == 1

            search = await client.get("/api/search", params={"q": "www"})
            assert search.status_code == 200
            assert search.json()["assets"][0]["value"] == "www.example.com"
            search_cve = await client.get("/api/search", params={"q": "nginx"})
            assert search_cve.status_code == 200
            assert search_cve.json()["cves"][0]["cve_id"] == "CVE-2024-0001"
            assert (await client.get("/api/search", params={"q": "x"})).status_code == 422

            for static_path, marker in (
                ("/", "TELEMETRY_DECK"),
                ("/css/daw-theme.css", "DAW Telemetry Theme"),
                ("/js/state.js", "WorkspaceStore"),
                ("/js/api.js", "ApiClient"),
                ("/js/daw_widgets.js", "mountTelemetryDeck"),
                ("/js/graph.js", "mountGraphView"),
                ("/js/vault_inspector.js", "VaultExplorer"),
                ("/js/app.js", "Application orchestrator"),
            ):
                static_response = await client.get(static_path)
                assert static_response.status_code == 200
                assert marker in static_response.text

            created = await client.post(
                "/api/scans",
                json={"target": "new.example.com", "deep": True, "use_ai": False},
            )
            assert created.status_code == 202
            new_scan_id = created.json()["scan"]["id"]
            for _ in range(40):
                await asyncio.sleep(0.02)
                new_detail = await client.get(f"/api/scans/{new_scan_id}")
                if new_detail.json()["scan"]["status"] == "completed":
                    break
            assert new_detail.json()["scan"]["status"] == "completed"

            invalid = await client.post("/api/scans", json={"target": "127.0.0.1"})
            assert invalid.status_code == 422

            missing = await client.get("/api/scans/does-not-exist")
            assert missing.status_code == 404

            root = await client.get("/")
            assert root.status_code == 200
            assert "Twilight Eye" in root.text


@pytest.mark.asyncio
async def test_hud_media_upload_replaces_operator_signal(
    settings: Settings, database: Database, tmp_path: Path
):
    gif_bytes = base64.b64decode(
        "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"
    )
    dashboard_dir = tmp_path / "dashboard"
    (dashboard_dir / "assets").mkdir(parents=True)
    app = create_app(settings, database=database)
    app.state.dashboard_dir = dashboard_dir
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            uploaded = await client.post(
                "/api/hud/media",
                files={"file": ("operator.gif", gif_bytes, "image/gif")},
            )
            assert uploaded.status_code == 201
            payload = uploaded.json()
            assert payload["url"] == "/assets/operator.gif"
            assert payload["format"] == "gif"
            assert payload["bytes"] == len(gif_bytes)
            assert payload["version"].isdigit()
            assert (dashboard_dir / "assets" / "operator.gif").read_bytes() == gif_bytes

            rejected = await client.post(
                "/api/hud/media",
                files={"file": ("payload.svg", b"<svg></svg>", "image/svg+xml")},
            )
            assert rejected.status_code == 415
            assert (dashboard_dir / "assets" / "operator.gif").read_bytes() == gif_bytes

            empty = await client.post(
                "/api/hud/media",
                files={"file": ("empty.gif", b"", "image/gif")},
            )
            assert empty.status_code == 400


@pytest.mark.asyncio
async def test_api_scan_filters_and_empty_catalog(
    settings: Settings, database: Database
):
    app = create_app(settings, database=database)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            catalog = await client.get("/api/cve")
            assert catalog.status_code == 200
            body = catalog.json()
            assert body["items"] == []
            assert body["total"] == 0
            assert body["stats"]["total"] == 0
