from __future__ import annotations

import httpx
import pytest
import respx

from twilight.core.config import Settings
from twilight.intel.cache import IntelCache
from twilight.intel.nvd import (
    CpeMatch,
    NVDClient,
    NVDError,
    cpe_match_applies,
    match_applies,
    parse_nvd_entry,
    version_in_range,
)


def test_nvd_api_key_header_and_fast_throttle(settings: Settings):
    keyed = NVDClient(settings)
    assert keyed._headers()["apiKey"] == settings.nvd_api_key
    assert keyed.min_interval == pytest.approx(0.6)

    anonymous = NVDClient(settings.model_copy(update={"nvd_api_key": None}))
    assert "apiKey" not in anonymous._headers()
    assert anonymous.min_interval == pytest.approx(6.0)


def nvd_entry(
    cve_id: str,
    *,
    score: float = 9.8,
    criteria: str = "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
    start: str | None = "1.20.0",
    end_excl: str | None = "1.25.0",
    vendor: str = "nginx",
    product: str = "nginx",
) -> dict:
    match = {
        "vulnerable": True,
        "criteria": criteria,
        "matchCriteriaId": "TEST-" + cve_id,
    }
    if start:
        match["versionStartIncluding"] = start
    if end_excl:
        match["versionEndExcluding"] = end_excl
    return {
        "cve": {
            "id": cve_id,
            "descriptions": [
                {"lang": "es", "value": "descripcion"},
                {"lang": "en", "value": f"Vulnerability {cve_id}"},
            ],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "type": "Primary",
                        "cvssData": {
                            "baseScore": score,
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "baseSeverity": "CRITICAL" if score >= 9 else "HIGH",
                        },
                    }
                ]
            },
            "published": "2024-01-01T00:00:00.000",
            "lastModified": "2024-02-01T00:00:00.000",
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
            "references": [{"url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}],
            "configurations": [
                {"nodes": [{"operator": "OR", "cpeMatch": [match]}]}
            ],
        }
    }


NVD_PAYLOAD = {
    "resultsPerPage": 4,
    "startIndex": 0,
    "totalResults": 4,
    "vulnerabilities": [
        nvd_entry("CVE-2024-1000"),
        nvd_entry(
            "CVE-2024-1001",
            criteria="cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
            start=None,
            end_excl=None,
            score=7.5,
        ),
        nvd_entry(
            "CVE-2024-1002",
            criteria="cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
            start=None,
            end_excl=None,
            score=5.0,
        ),
        nvd_entry(
            "CVE-2024-9999",
            criteria="cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
            vendor="apache",
            product="http_server",
        ),
    ],
}


def test_version_ranges_and_cpe_matching():
    assert version_in_range("1.24.0", start_including="1.20.0", end_excluding="1.25.0")
    assert not version_in_range("1.25.0", start_including="1.20.0", end_excluding="1.25.0")
    assert not version_in_range("1.19.9", start_including="1.20.0")
    assert version_in_range("2.0", start_excluding="1.9.9")
    assert not version_in_range("2.0", end_including="1.9.9")

    match = CpeMatch(
        criteria="cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
        version_start_including="1.20.0",
        version_end_excluding="1.25.0",
    )
    assert match_applies(match, "1.24.0", vendor="nginx", product="nginx")
    assert not match_applies(match, "1.25.0", vendor="nginx", product="nginx")
    assert not match_applies(match, "1.24.0", vendor="apache", product="http_server")
    assert cpe_match_applies(match.as_dict(), "1.24.0", "nginx", "nginx")


def test_unknown_versions_fail_closed():
    ranged = CpeMatch(
        criteria="cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
        version_start_including="1.20.0",
        version_end_excluding="1.25.0",
    )
    assert not match_applies(ranged, "definitely-not-semver", vendor="nginx", product="nginx")
    assert not match_applies(ranged, None, vendor="nginx", product="nginx")
    wildcard = CpeMatch(criteria="cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*")
    assert match_applies(wildcard, None, vendor="nginx", product="nginx")


def test_parse_nvd_entry_extracts_facts():
    parsed = parse_nvd_entry(NVD_PAYLOAD["vulnerabilities"][0])
    assert parsed is not None
    assert parsed.cve_id == "CVE-2024-1000"
    assert parsed.cvss_score == 9.8
    assert parsed.cvss_version == "3.1"
    assert parsed.cwe == ["CWE-78"]
    assert parsed.description == "Vulnerability CVE-2024-1000"
    assert len(parsed.cpe_matches) == 1
    assert parsed.cpe_matches[0].version_end_excluding == "1.25.0"


@pytest.mark.asyncio
@respx.mock
async def test_nvd_version_filter_and_cache(settings: Settings, cache: IntelCache):
    route = respx.get(settings.nvd_api_base).mock(
        return_value=httpx.Response(200, json=NVD_PAYLOAD)
    )
    client = NVDClient(settings, cache=cache, min_interval=0)
    matches = await client.find_vulnerabilities("nginx", "nginx", "1.24.0")
    ids = {item.cve_id for item in matches}
    assert ids == {"CVE-2024-1000", "CVE-2024-1001", "CVE-2024-1002"}
    assert "CVE-2024-9999" not in ids
    assert route.call_count == 1

    # Exact-version CVE must not apply to a different version.
    cached_client = NVDClient(settings, cache=cache, min_interval=0)
    newer = await cached_client.find_vulnerabilities("nginx", "nginx", "1.25.0")
    newer_ids = {item.cve_id for item in newer}
    assert "CVE-2024-1001" not in newer_ids
    assert "CVE-2024-1000" not in newer_ids
    assert "CVE-2024-1002" in newer_ids
    assert route.call_count == 1  # served from SQLite cache
    await client.close()
    await cached_client.close()


@pytest.mark.asyncio
@respx.mock
async def test_nvd_cpe_lookup_and_errors(
    settings: Settings, cache: IntelCache, monkeypatch: pytest.MonkeyPatch
):
    from unittest.mock import AsyncMock

    monkeypatch.setattr("twilight.intel.nvd.asyncio.sleep", AsyncMock())
    route = respx.get(settings.nvd_api_base).mock(
        return_value=httpx.Response(200, json=NVD_PAYLOAD)
    )
    client = NVDClient(settings, cache=cache, min_interval=0)
    rows = await client.lookup_cpe(
        "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"
    )
    assert rows
    assert route.called
    await client.close()

    route.mock(return_value=httpx.Response(500, text="nope"))
    failing = NVDClient(settings, cache=None, min_interval=0)
    with pytest.raises(NVDError):
        await failing.fetch_product("nginx", "other-product")
    await failing.close()
