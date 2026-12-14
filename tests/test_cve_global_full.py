from __future__ import annotations

import io
import json

import httpx
import pytest

from twilight.api.app import create_app
from twilight.core.config import Settings
from twilight.core.database import Database
from twilight.core.repository import Repository, compute_vulnerability_stats
from twilight.intel.fresh import watchlist_matches


@pytest.mark.asyncio
async def test_watchlist_and_fresh_endpoints(
    settings: Settings,
    database: Database,
    repository: Repository,
    populated_scan,
    monkeypatch: pytest.MonkeyPatch,
):
    app = create_app(settings, database=database)
    transport = httpx.ASGITransport(app=app)
    fetch_calls: list[dict] = []

    class FakeFresh:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def fetch(self, period, *, watchlist_only=False, limit=100):
            fetch_calls.append(
                {"period": period, "watchlist_only": watchlist_only, "limit": limit}
            )
            return {
                "period": period,
                "watchlist_only": watchlist_only,
                "items": [{"cve_id": "CVE-2024-0001", "matched_watchlists": ["nginx"]}],
                "total": 1,
                "watchlists": [],
                "errors": [],
            }

        async def close(self) -> None:
            return None

    monkeypatch.setattr("twilight.api.routes.FreshFeedService", FakeFresh)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            created = await client.post(
                "/api/watchlists",
                json={
                    "name": "nginx",
                    "query_type": "product",
                    "query_value": "nginx",
                    "min_tri": 5,
                },
            )
            assert created.status_code == 201
            watchlist_id = created.json()["item"]["id"]
            listed = await client.get("/api/watchlists")
            assert listed.json()["total"] == 1
            assert listed.json()["items"][0]["query_value"] == "nginx"
            fresh = await client.get("/api/cve/fresh?period=7d&limit=25")
            assert fresh.status_code == 200
            assert fresh.json()["items"][0]["cve_id"] == "CVE-2024-0001"
            assert fetch_calls[0] == {"period": "7d", "watchlist_only": False, "limit": 25}
            deleted = await client.delete(f"/api/watchlists/{watchlist_id}")
            assert deleted.status_code == 200
            assert (await client.get("/api/watchlists")).json()["total"] == 0


@pytest.mark.asyncio
async def test_vex_import_excludes_not_affected_cve(
    settings: Settings,
    database: Database,
    repository: Repository,
    populated_scan,
):
    scan_id = str(populated_scan["scan_id"])
    app = create_app(settings, database=database)
    transport = httpx.ASGITransport(app=app)
    document = {
        "@id": "openvex-test",
        "statements": [
            {
                "vulnerability": {"name": "CVE-2024-0001"},
                "products": [{"@id": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
            }
        ],
    }
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            imported = await client.post(
                "/api/vex/import",
                files={"file": ("vex.json", io.BytesIO(json.dumps(document).encode()), "application/json")},
            )
            assert imported.status_code == 201, imported.text
            assert imported.json()["imported_rules"] == 1
            excluded = await client.get(f"/api/cve?scan_id={scan_id}&q=CVE-2024-0001")
            payload = excluded.json()
            assert payload["total"] == 0
            assert payload["stats"]["active_total"] == 0
            included = await client.get(
                f"/api/cve?scan_id={scan_id}&q=CVE-2024-0001&include_not_affected=true"
            )
            payload = included.json()
            assert payload["total"] == 1
            assert payload["items"][0]["vex_status"] == "not_affected"
            assert payload["items"][0]["vex_justification"] == "vulnerable_code_not_in_execute_path"


@pytest.mark.asyncio
async def test_unversioned_matches_are_hidden_until_requested(
    settings: Settings,
    database: Database,
    repository: Repository,
    populated_scan,
):
    scan_id = str(populated_scan["scan_id"])
    await repository.add_vulnerabilities(
        scan_id,
        [
            {
                "cve_id": "CVE-2023-9999",
                "technology_id": int(populated_scan["tech_id"]),
                "description": "Unversioned test",
                "cvss_score": 9.8,
                "cvss_severity": "critical",
                "tri": 3.9,
                "tri_severity": "medium",
                "match_confidence": "unversioned",
                "published": "2023-01-01T00:00:00",
            }
        ],
    )
    app = create_app(settings, database=database)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            hidden = await client.get(f"/api/cve?scan_id={scan_id}&q=CVE-2023-9999")
            assert hidden.json()["total"] == 0
            shown = await client.get(
                f"/api/cve?scan_id={scan_id}&q=CVE-2023-9999&include_unversioned=true"
            )
            assert shown.json()["total"] == 1
            assert shown.json()["items"][0]["match_confidence"] == "unversioned"


@pytest.mark.asyncio
async def test_patch_lookup_endpoint(settings: Settings, database: Database, populated_scan):
    app = create_app(settings, database=database)
    transport = httpx.ASGITransport(app=app)

    class FakePatch:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def lookup(self, query, *, live=True):
            return {
                "query": query,
                "items": [{"cve_id": "CVE-2024-0001", "patched_versions": ["1.25.0"]}],
                "total": 1,
                "stats": {"kev": 1},
                "errors": [],
            }

        async def close(self) -> None:
            return None

    import twilight.api.routes as routes

    routes.PatchLookupService = FakePatch
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.get("/api/patches/lookup?q=CVE-2024-0001&live=false")
            assert response.status_code == 200
            assert response.json()["items"][0]["patched_versions"] == ["1.25.0"]


@pytest.mark.asyncio
async def test_repository_fresh_feed_reads_local_db(repository: Repository, populated_scan):
    rows = await repository.fresh_vulnerabilities(since="2020-01-01T00:00:00")
    assert any(row["cve_id"] == "CVE-2024-0001" for row in rows)
    item = next(row for row in rows if row["cve_id"] == "CVE-2024-0001")
    assert item["tri"] >= 8.0
    assert "sources" in item


def test_compute_stats_tracks_suppressed_unversioned_and_conflicts():
    stats = compute_vulnerability_stats(
        [
            {
                "cve_id": "CVE-2024-0001",
                "severity": "critical",
                "tri": 9.0,
                "match_confidence": "confirmed",
                "vex_status": "",
            },
            {
                "cve_id": "CVE-2024-0002",
                "severity": "high",
                "tri": 4.0,
                "match_confidence": "unversioned",
                "vex_status": "",
                "epss_spike": True,
            },
            {
                "cve_id": "CVE-2024-0003",
                "severity": "medium",
                "tri": 6.0,
                "match_confidence": "confirmed",
                "vex_status": "not_affected",
            },
        ]
    )
    assert stats["total"] == 3
    assert stats["active_total"] == 1
    assert stats["unversioned"] == 1
    assert stats["suppressed"] == 2
    assert stats["epss_spikes"] == 0


def test_watchlist_matching_vendor_cpe_and_keyword():
    item = {
        "cve_id": "CVE-2024-7777",
        "description": "nginx resolver issue",
        "cwe": ["CWE-400"],
        "affected": [
            {
                "vendor": "nginx",
                "product": "nginx",
                "cpe": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
            }
        ],
    }
    assert watchlist_matches(item, {"query_type": "vendor", "query_value": "nginx"})
    assert watchlist_matches(item, {"query_type": "cpe", "query_value": "cpe:2.3:a:nginx"})
    assert watchlist_matches(item, {"query_type": "keyword", "query_value": "resolver"})
    assert not watchlist_matches(item, {"query_type": "cwe", "query_value": "CWE-79"})


def test_performance_defaults_are_tuned():
    settings = Settings()
    assert settings.max_subdomains == 120
    assert settings.osint_timeout == 12
    assert settings.scan_timeout == 180
    assert settings.concurrency == 20
