from __future__ import annotations

from types import SimpleNamespace

import pytest

from twilight.core.config import Settings
from twilight.core.pipeline import ScanPipeline, _ScanContext
from twilight.scanners.dns_resolver import DnsAnswer


class FakePostureScanner:
    def __init__(self) -> None:
        self.closed = False

    async def audit(self, target, *, subdomains=None, services=None):
        assert target == "example.com"
        assert subdomains and subdomains[0]["name"] == "example.com"
        assert services and services[0]["port"] == 443
        return SimpleNamespace(
            as_dict=lambda: {
                "target": target,
                "score": 88,
                "stats": {"total": 2, "high": 1, "medium": 1},
                "per_subdomain": {},
            },
            per_subdomain={"example.com": {"headers_missing": ["CSP"]}},
            errors=[],
        )

    async def close(self) -> None:
        self.closed = True


class FakePipelineRepository:
    def __init__(self) -> None:
        self.scan_osint: dict = {}
        self.subdomain_osint: dict[int, dict] = {}
        self.stats: dict = {}

    async def merge_scan_osint(self, scan_id, patch):
        self.scan_osint = {**self.scan_osint, **patch}
        return self.scan_osint

    async def merge_subdomain_osint(self, subdomain_id, patch):
        self.subdomain_osint[subdomain_id] = {
            **self.subdomain_osint.get(subdomain_id, {}),
            **patch,
        }
        return self.subdomain_osint[subdomain_id]

    async def update_scan_stats(self, scan_id, **counters):
        self.stats = {**self.stats, **counters}
        return self.stats


@pytest.mark.asyncio
async def test_pipeline_posture_stage_persists_scan_and_subdomain(settings: Settings):
    posture_settings = settings.model_copy(update={"posture_enabled": True})
    scanner = FakePostureScanner()
    repository = FakePipelineRepository()
    pipeline = ScanPipeline(
        posture_settings,
        repository=repository,  # type: ignore[arg-type]
        posture=scanner,  # type: ignore[arg-type]
    )
    context = _ScanContext(
        scan_id="scan-1",
        target="example.com",
        exposure="external",
        deep=False,
        brute=False,
        use_ai=False,
        subdomain_ids={"example.com": 7},
        answers={"example.com": DnsAnswer(name="example.com", a=["203.0.113.10"])},
        probed=[
            SimpleNamespace(
                subdomain_name="example.com",
                result=SimpleNamespace(
                    port=443,
                    url="https://example.com/",
                    headers={"strict-transport-security": "max-age=1"},
                    tls=None,
                    open=True,
                ),
            )
        ],
    )
    await pipeline._posture_stage(context, repository)  # type: ignore[arg-type]

    assert repository.scan_osint["posture"]["score"] == 88
    assert repository.subdomain_osint[7]["posture"]["headers_missing"] == ["CSP"]
    assert repository.stats["posture_findings"] == 2
    assert repository.stats["posture_score"] == 88
    assert scanner.closed is False
