"""SQLite-backed TTL cache for threat-intelligence responses.

Caching is essential for NVD: the public API allows only 5 requests / 30 s
without a key.  Values are JSON documents keyed by a stable, human-readable
string and expire atomically based on UTC timestamps.
"""

from __future__ import annotations

import json
import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from twilight.core.models import IntelCache as IntelCacheModel
from twilight.core.models import utcnow

logger = logging.getLogger(__name__)


class IntelCache:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    @property
    def session_factory(self) -> async_sessionmaker[AsyncSession]:
        return self._session_factory

    async def get(self, key: str, *, allow_expired: bool = False) -> str | None:
        async with self._session_factory() as session:
            row = await session.get(IntelCacheModel, key)
            if row is None:
                return None
            if row.expires_at < utcnow():
                if not allow_expired:
                    await session.delete(row)
                    await session.commit()
                    return None
            return row.value

    async def set(self, key: str, value: str, ttl: int | float) -> None:
        if ttl <= 0:
            return
        expires = utcnow() + timedelta(seconds=float(ttl))
        async with self._session_factory() as session:
            row = await session.get(IntelCacheModel, key)
            if row is None:
                row = IntelCacheModel(key=key, value=value, expires_at=expires)
                session.add(row)
            else:
                row.value = value
                row.expires_at = expires
                row.created_at = utcnow()
            await session.commit()

    async def get_json(self, key: str, *, allow_expired: bool = False) -> Any | None:
        raw = await self.get(key, allow_expired=allow_expired)
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except (TypeError, ValueError):
            logger.warning("corrupt JSON in intel cache key=%s", key)
            return None

    async def set_json(self, key: str, value: Any, ttl: int | float) -> None:
        try:
            raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError):
            logger.warning("unserializable intel cache value key=%s", key)
            return
        await self.set(key, raw, ttl)

    async def get_many(self, keys: list[str]) -> dict[str, str]:
        if not keys:
            return {}
        now = utcnow()
        async with self._session_factory() as session:
            rows = list(
                (
                    await session.execute(select(IntelCacheModel).where(IntelCacheModel.key.in_(keys)))
                ).scalars()
            )
            result: dict[str, str] = {}
            expired: list[str] = []
            for row in rows:
                if row.expires_at < now:
                    expired.append(row.key)
                else:
                    result[row.key] = row.value
            if expired:
                await session.execute(delete(IntelCacheModel).where(IntelCacheModel.key.in_(expired)))
                await session.commit()
            return result

    async def delete(self, key: str) -> None:
        async with self._session_factory() as session:
            await session.execute(delete(IntelCacheModel).where(IntelCacheModel.key == key))
            await session.commit()

    async def clear_expired(self) -> int:
        async with self._session_factory() as session:
            result = await session.execute(delete(IntelCacheModel).where(IntelCacheModel.expires_at < utcnow()))
            await session.commit()
            return int(result.rowcount or 0)

    async def clear(self) -> None:
        async with self._session_factory() as session:
            await session.execute(delete(IntelCacheModel))
            await session.commit()


__all__ = ["IntelCache"]
