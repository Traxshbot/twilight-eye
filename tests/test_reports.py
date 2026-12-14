from __future__ import annotations

import json

import pytest

from twilight.core.repository import Repository
from twilight.reporting.reports import ReportGenerator, render_markdown


@pytest.mark.asyncio
async def test_markdown_and_json_reports(repository: Repository, populated_scan):
    scan_id = str(populated_scan["scan_id"])
    generator = ReportGenerator(repository)
    markdown = await generator.markdown(scan_id)
    assert "Twilight Eye" in markdown
    assert "example.com" in markdown
    assert "CVE-2024-0001" in markdown
    assert "CISA KEV" in markdown
    assert "10.0" in markdown
    assert "nginx" in markdown
    assert "203.0.113.10" in markdown

    payload = json.loads(await generator.json(scan_id))
    assert payload["generator"]["name"] == "Twilight Eye"
    assert payload["scan"]["target"] == "example.com"
    assert payload["vulnerabilities"]["stats"]["kev"] == 1
    assert payload["vulnerabilities"]["items"][0]["cve_id"] == "CVE-2024-0001"


@pytest.mark.asyncio
async def test_report_save(repository: Repository, populated_scan, tmp_path):
    generator = ReportGenerator(repository)
    output = await generator.save(str(populated_scan["scan_id"]), "markdown", tmp_path / "report.md")
    assert output.exists()
    assert "# 🌘 Twilight Eye" in output.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_report_missing_scan(repository: Repository):
    with pytest.raises(ValueError):
        await ReportGenerator(repository).markdown("does-not-exist")


def test_render_markdown_minimal_no_crash():
    text = render_markdown(
        {
            "scan": {"id": "x", "target": "example.com", "status": "completed"},
            "assets": {"subdomains": [], "ips": [], "counts": {}},
            "vulnerabilities": {"items": [], "stats": {}},
        }
    )
    assert "No confirmed CVEs" in text
