from __future__ import annotations

from datetime import timedelta

import httpx
import pytest
import respx

from twilight.core.config import Settings
from twilight.core.models import EpssHistory, utcnow
from twilight.core.risk import compute_tri
from twilight.intel.cache import IntelCache
from twilight.intel.epss import EpssClient


@pytest.mark.asyncio
@respx.mock
async def test_epss_velocity_detects_spike_and_adds_tri_bonus(
    settings: Settings, cache: IntelCache, database
):
    async with database.session_factory() as session:
        session.add(
            EpssHistory(
                cve_id="CVE-2024-1111",
                epss_score=0.10,
                percentile=0.70,
                recorded_at=utcnow() - timedelta(hours=48),
            )
        )
        await session.commit()
    respx.get(settings.epss_api_base).mock(
        return_value=httpx.Response(
            200,
            json={
                "data": [
                    {
                        "cve": "CVE-2024-1111",
                        "epss": "0.55",
                        "percentile": "0.98",
                    }
                ]
            },
        )
    )
    client = EpssClient(settings, cache=cache)
    scores = await client.fetch_scores(["CVE-2024-1111"])
    await client.close()
    score = scores["CVE-2024-1111"]
    assert score.previous == pytest.approx(0.10)
    assert score.delta == pytest.approx(0.45)
    assert score.spike is True
    base = compute_tri(9.8, score.epss, False)
    boosted = compute_tri(9.8, score.epss, False, epss_spike=True)
    assert boosted == pytest.approx(min(10.0, base + 0.5))
    assert boosted <= 10.0


@pytest.mark.asyncio
@respx.mock
async def test_epss_velocity_ignores_small_change(
    settings: Settings, cache: IntelCache, database
):
    async with database.session_factory() as session:
        session.add(
            EpssHistory(
                cve_id="CVE-2024-2222",
                epss_score=0.20,
                recorded_at=utcnow() - timedelta(hours=48),
            )
        )
        await session.commit()
    respx.get(settings.epss_api_base).mock(
        return_value=httpx.Response(
            200,
            json={"data": [{"cve": "CVE-2024-2222", "epss": "0.23"}]},
        )
    )
    client = EpssClient(settings, cache=cache)
    scores = await client.fetch_scores(["CVE-2024-2222"])
    await client.close()
    score = scores["CVE-2024-2222"]
    assert score.delta == pytest.approx(0.03)
    assert score.spike is False