from __future__ import annotations

import json

import httpx
import pytest
import respx

from twilight.api.app import create_app
from twilight.core.config import Settings
from twilight.core.database import Database
from twilight.intel.sbom import SbomScanner, parse_dependency_file


def test_parse_requirements_and_ignore_non_exact_versions():
    packages = parse_dependency_file(
        "requirements.txt",
        """
        # application
        requests==2.31.0
        flask[async]>=3.0
        urllib3===2.2.1
        """,
    )
    assert [(item.name, item.version, item.ecosystem) for item in packages] == [
        ("requests", "2.31.0", "PyPI"),
        ("urllib3", "2.2.1", "PyPI"),
    ]


def test_parse_package_lock_v2_and_v1():
    v2 = json.dumps(
        {
            "lockfileVersion": 2,
            "packages": {
                "": {"name": "demo"},
                "node_modules/lodash": {"version": "4.17.21"},
                "node_modules/@scope/pkg": {"version": "1.2.3"},
            },
            "dependencies": {"legacy": {"version": "0.9.0"}},
        }
    )
    packages = parse_dependency_file("package-lock.json", v2)
    values = {(item.name, item.version) for item in packages}
    assert ("lodash", "4.17.21") in values
    assert ("@scope/pkg", "1.2.3") in values
    assert ("legacy", "0.9.0") in values
    assert all(item.ecosystem == "npm" for item in packages)


def test_parse_go_mod_cargo_lock_and_cyclonedx():
    go = parse_dependency_file(
        "go.mod",
        """
        module example.com/app
        go 1.22
        require (
            github.com/gin-gonic/gin v1.9.1
            golang.org/x/net v0.25.0 // indirect
        )
        require github.com/google/uuid v1.6.0
        """,
    )
    assert {(item.name, item.version) for item in go} == {
        ("github.com/gin-gonic/gin", "v1.9.1"),
        ("golang.org/x/net", "v0.25.0"),
        ("github.com/google/uuid", "v1.6.0"),
    }
    assert all(item.ecosystem == "Go" for item in go)

    cargo = parse_dependency_file(
        "Cargo.lock",
        """
        [[package]]
        name = "serde"
        version = "1.0.200"
        """,
    )
    assert cargo[0].name == "serde"
    assert cargo[0].version == "1.0.200"
    assert cargo[0].ecosystem == "crates.io"

    cdx = parse_dependency_file(
        "bom.json",
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "components": [
                    {
                        "name": "requests",
                        "version": "2.31.0",
                        "purl": "pkg:pypi/requests@2.31.0",
                    },
                    {
                        "name": "lodash",
                        "version": "4.17.21",
                        "purl": "pkg:npm/lodash@4.17.21",
                    },
                ],
            }
        ),
    )
    assert {(item.name, item.ecosystem) for item in cdx} == {
        ("requests", "PyPI"),
        ("lodash", "npm"),
    }


@pytest.mark.asyncio
@respx.mock
async def test_sbom_scanner_merges_osv_ghsa_kev_and_epss(settings: Settings):
    respx.post("https://api.osv.dev/v1/query").mock(
        return_value=httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "OSV-2024-1",
                        "aliases": ["CVE-2024-0001", "GHSA-aaaa-bbbb-cccc"],
                        "summary": "Requests vulnerability",
                        "details": "A vulnerable dependency.",
                        "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-79"]},
                        "affected": [
                            {
                                "package": {"name": "requests", "ecosystem": "PyPI"},
                                "ranges": [
                                    {
                                        "type": "ECOSYSTEM",
                                        "events": [{"introduced": "0"}, {"fixed": "2.32.0"}],
                                    }
                                ],
                            }
                        ],
                    }
                ]
            },
        )
    )
    respx.get(url__regex=r"https://api\.github\.com/advisories\?affects=requests.*").mock(
        return_value=httpx.Response(
            200,
            json=[
                {
                    "ghsa_id": "GHSA-aaaa-bbbb-cccc",
                    "cve_id": "CVE-2024-0001",
                    "summary": "Requests advisory",
                    "severity": "high",
                    "cvss": {"score": 8.1},
                    "vulnerabilities": [
                        {
                            "package": {"ecosystem": "pip", "name": "requests"},
                            "first_patched_version": {"identifier": "2.32.0"},
                        }
                    ],
                }
            ],
        )
    )
    respx.get(settings.kev_url).mock(
        return_value=httpx.Response(
            200,
            json={
                "catalogVersion": "test",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-0001",
                        "vendorProject": "requests",
                        "product": "requests",
                        "dueDate": "2024-06-30",
                    }
                ],
            },
        )
    )
    respx.get(url__regex=r"https://api\.first\.org/data/v1/epss.*").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {"cve": "CVE-2024-0001", "epss": "0.42", "percentile": "0.9"}
                ]
            },
        )
    )
    scanner = SbomScanner(settings)
    try:
        result = await scanner.scan_file("requirements.txt", "requests==2.31.0\n")
    finally:
        await scanner.close()

    assert result["stats"]["packages"] == 1
    assert result["stats"]["findings"] == 1
    finding = result["findings"][0]
    assert finding["cve_id"] == "CVE-2024-0001"
    assert finding["kev"] is True
    assert finding["patched_versions"] == ["2.32.0"]
    assert finding["tri"] >= 8
    assert "OSV" in finding["sources"]
    assert "GHSA" in finding["sources"]
    assert result["remediation"][0]["recommended_version"] == "2.32.0"


def test_parse_unsupported_file_returns_empty():
    assert parse_dependency_file("notes.md", "not a lockfile") == []


@pytest.mark.asyncio
async def test_sbom_endpoint_uploads_lockfile(
    settings: Settings,
    database: Database,
    monkeypatch: pytest.MonkeyPatch,
):
    async def fake_scan_sbom(filename, content, **kwargs):
        assert filename == "requirements.txt"
        assert b"requests==2.31.0" in content
        return {
            "file_name": filename,
            "packages": [{"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"}],
            "findings": [],
            "remediation": [],
            "stats": {"packages": 1, "findings": 0, "cves": 0, "kev": 0, "max_tri": 0},
            "errors": [],
        }

    monkeypatch.setattr("twilight.api.routes.scan_sbom", fake_scan_sbom)
    app = create_app(settings, database=database)
    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.post(
                "/api/sbom/scan",
                files={"file": ("requirements.txt", b"requests==2.31.0\n", "text/plain")},
            )
            assert response.status_code == 200
            assert response.json()["stats"]["packages"] == 1

            unsupported = await client.post(
                "/api/sbom/scan",
                files={"file": ("notes.md", b"hello", "text/plain")},
            )
            assert unsupported.status_code == 422
