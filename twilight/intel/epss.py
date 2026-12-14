"""FIRST EPSS client with per-CVE TTL caching and batching."""

from __future__ import annotations

import gzip
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from twilight.core.config import Settings, get_settings
from twilight.core.models import EpssHistory, utcnow
from twilight.intel.cache import IntelCache

logger = logging.getLogger(__name__)

EPSS_BATCH_SIZE = 100
EPSS_CATALOG_KEY = "epss:catalog"


@dataclass(slots=True)
class EpssScore:
    cve_id: str
    epss: float
    percentile: float | None = None
    date: str | None = None
    previous: float | None = None
    delta: float | None = None
    relative_growth: float | None = None
    spike: bool = False
    observed_at: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "epss": self.epss,
            "percentile": self.percentile,
            "date": self.date,
            "previous": self.previous,
            "delta": self.delta,
            "relative_growth": self.relative_growth,
            "spike": self.spike,
            "observed_at": self.observed_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EpssScore:
        return cls(
            cve_id=str(data.get("cve_id") or data.get("cve") or "").upper(),
            epss=_to_float(data.get("epss")) or 0.0,
            percentile=_to_float(data.get("percentile")),
            date=str(data.get("date") or "") or None,
            previous=_to_float(data.get("previous")),
            delta=_to_float(data.get("delta")),
            relative_growth=_to_float(data.get("relative_growth")),
            spike=bool(data.get("spike")),
            observed_at=str(data.get("observed_at") or "") or None,
        )


class EpssClient:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        cache: IntelCache | None = None,
        client: httpx.AsyncClient | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.cache = cache
        self._client = client
        self._owns_client = client is None
        self.session_factory = session_factory or (
            cache.session_factory if cache is not None else None
        )
        self._catalog: dict[str, EpssScore] | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(30.0, connect=10.0),
                headers={"User-Agent": self.settings.user_agent},
                follow_redirects=True,
                trust_env=False,
            )
            self._owns_client = True
        return self._client

    async def close(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None

    async def _cached(self, cve_id: str) -> EpssScore | None:
        if self.cache is None:
            return None
        payload = await self.cache.get_json(f"epss:{cve_id}")
        if not isinstance(payload, dict):
            return None
        score = EpssScore.from_dict(payload)
        return score if score.cve_id else None

    async def _store(self, score: EpssScore) -> None:
        if self.cache is not None and score.cve_id:
            await self.cache.set_json(
                f"epss:{score.cve_id}", score.as_dict(), self.settings.epss_cache_ttl
            )

    async def _load_catalog(self) -> dict[str, EpssScore]:
        if self._catalog is not None:
            return self._catalog
        if self.cache is None:
            self._catalog = {}
            return self._catalog
        payload = await self.cache.get_json(EPSS_CATALOG_KEY)
        if not isinstance(payload, Mapping):
            self._catalog = {}
            return self._catalog
        rows = payload.get("scores")
        if not isinstance(rows, Mapping):
            self._catalog = {}
            return self._catalog
        self._catalog = {
            str(cve).upper(): EpssScore.from_dict({**dict(data), "cve": cve})
            for cve, data in rows.items()
            if isinstance(data, Mapping)
        }
        return self._catalog

    async def sync_catalog(self) -> dict[str, Any]:
        """Download the daily FIRST EPSS CSV feed into the SQLite cache."""

        client = await self._get_client()
        response = await client.get(self.settings.epss_catalog_url, timeout=120.0)
        response.raise_for_status()
        payload = response.content
        if payload.startswith(b"\x1f\x8b"):
            payload = gzip.decompress(payload)
        scores: dict[str, dict[str, Any]] = {}
        for raw in payload.decode("utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.lower().startswith("cve,"):
                continue
            parts = line.split(",")
            if len(parts) < 2 or not parts[0].upper().startswith("CVE-"):
                continue
            try:
                score = float(parts[1])
                percentile = float(parts[2]) if len(parts) > 2 and parts[2] else None
            except (TypeError, ValueError):
                continue
            cve = parts[0].upper()
            scores[cve] = {
                "cve_id": cve,
                "epss": score,
                "percentile": percentile,
                "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            }
            if len(scores) >= self.settings.epss_catalog_limit:
                break
        if self.cache is not None and scores:
            await self.cache.set_json(
                EPSS_CATALOG_KEY,
                {
                    "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "scores": scores,
                },
                self.settings.epss_cache_ttl,
            )
        self._catalog = {
            cve: EpssScore.from_dict({**score, "cve": cve})
            for cve, score in scores.items()
        }
        return {
            "entries": len(scores),
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }

    async def _fetch_batch(self, cve_ids: list[str]) -> dict[str, EpssScore]:
        if not cve_ids:
            return {}
        client = await self._get_client()
        try:
            response = await client.get(
                self.settings.epss_api_base,
                params={"cve": ",".join(cve_ids), "limit": str(len(cve_ids))},
                headers={"Accept": "application/json"},
            )
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("EPSS request failed: %s", exc)
            return {}
        rows = payload.get("data") if isinstance(payload, Mapping) else None
        if not isinstance(rows, list):
            return {}
        result: dict[str, EpssScore] = {}
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            score = EpssScore.from_dict(row)
            if score.cve_id:
                result[score.cve_id] = score
        return result

    async def _record_history(self, scores: Mapping[str, EpssScore]) -> None:
        """Persist observations and derive 24–72h EPSS velocity/spike flags."""

        if self.session_factory is None or not scores:
            return
        now = utcnow()
        cutoff = now - timedelta(hours=72)
        cve_ids = sorted(scores)
        async with self.session_factory() as session:
            rows = list(
                (
                    await session.execute(
                        select(EpssHistory)
                        .where(
                            EpssHistory.cve_id.in_(cve_ids),
                            EpssHistory.recorded_at >= cutoff,
                        )
                        .order_by(EpssHistory.cve_id, EpssHistory.recorded_at.desc())
                    )
                ).scalars()
            )
            by_cve: dict[str, list[EpssHistory]] = {}
            for row in rows:
                by_cve.setdefault(row.cve_id.upper(), []).append(row)
            for cve_id, score in scores.items():
                observations = by_cve.get(cve_id.upper(), [])
                previous = next(
                    (
                        row
                        for row in observations
                        if now - timedelta(hours=24)
                        >= row.recorded_at
                        >= cutoff
                    ),
                    None,
                )
                if previous is not None:
                    score.previous = float(previous.epss_score)
                    score.delta = round(float(score.epss) - score.previous, 6)
                    score.relative_growth = (
                        round(float(score.epss) / score.previous, 4)
                        if score.previous > 0
                        else None
                    )
                    score.spike = bool(
                        score.delta >= 0.05
                        or (score.previous > 0 and score.epss >= score.previous * 2)
                        or (score.previous <= 0 < score.epss)
                    )
                score.observed_at = now.isoformat(timespec="seconds") + "Z"
                latest = observations[0] if observations else None
                if (
                    latest is None
                    or latest.epss_score != score.epss
                    or latest.recorded_at < now - timedelta(hours=1)
                ):
                    session.add(
                        EpssHistory(
                            cve_id=cve_id.upper(),
                            epss_score=float(score.epss),
                            percentile=score.percentile,
                            recorded_at=now,
                        )
                    )
            await session.commit()

    async def fetch_scores(
        self,
        cve_ids: Iterable[str],
        *,
        force: bool = False,
    ) -> dict[str, EpssScore]:
        unique: list[str] = []
        seen: set[str] = set()
        for raw in cve_ids:
            cve = str(raw).strip().upper()
            if cve.startswith("CVE-") and cve not in seen:
                seen.add(cve)
                unique.append(cve)
        result: dict[str, EpssScore] = {}
        missing: list[str] = []
        if not force:
            catalog = await self._load_catalog()
            for cve in unique:
                if cve in catalog:
                    result[cve] = catalog[cve]
                    continue
                cached = await self._cached(cve)
                if cached is not None:
                    result[cve] = cached
                else:
                    missing.append(cve)
        else:
            missing = unique
        for index in range(0, len(missing), EPSS_BATCH_SIZE):
            batch = missing[index : index + EPSS_BATCH_SIZE]
            fetched = await self._fetch_batch(batch)
            for cve, score in fetched.items():
                result[cve] = score
                await self._store(score)
        await self._record_history(result)
        return result

    async def get_score(self, cve_id: str) -> EpssScore | None:
        scores = await self.fetch_scores([cve_id])
        return scores.get(str(cve_id).upper())

    lookup = fetch_scores


async def fetch_epss(
    cve_ids: Iterable[str],
    settings: Settings | None = None,
    cache: IntelCache | None = None,
) -> dict[str, EpssScore]:
    client = EpssClient(settings, cache=cache)
    try:
        return await client.fetch_scores(cve_ids)
    finally:
        await client.close()


def _to_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


__all__ = [
    "EPSS_BATCH_SIZE",
    "EPSS_CATALOG_KEY",
    "EpssClient",
    "EpssScore",
    "fetch_epss",
]
