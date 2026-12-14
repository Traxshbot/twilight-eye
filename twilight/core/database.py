"""Async database bootstrap and session management."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from twilight.core.config import Settings, get_settings
from twilight.core.models import Base

logger = logging.getLogger(__name__)

# SQLite cannot add a column with a non-constant default, so every migration
# uses an explicit constant server default.  This keeps existing user databases
# forward-compatible without a destructive rebuild.
_SCHEMA_MIGRATIONS: tuple[tuple[str, str, str], ...] = (
    ("scans", "osint", "JSON NOT NULL DEFAULT '{}'"),
    ("scans", "max_subdomains", "INTEGER NOT NULL DEFAULT 0"),
    ("subdomains", "osint", "JSON NOT NULL DEFAULT '{}'"),
    ("ips", "osint", "JSON NOT NULL DEFAULT '{}'"),
    ("vulnerabilities", "reference_tags", "JSON NOT NULL DEFAULT '[]'"),
    ("vulnerabilities", "has_public_poc_ref", "BOOLEAN NOT NULL DEFAULT 0"),
    ("vulnerabilities", "match_confidence", "VARCHAR(16) NOT NULL DEFAULT 'confirmed'"),
    ("vulnerabilities", "aliases", "JSON NOT NULL DEFAULT '[]'"),
    ("vulnerabilities", "sources", "JSON NOT NULL DEFAULT '[]'"),
    ("vulnerabilities", "exploit_refs", "JSON NOT NULL DEFAULT '[]'"),
    ("vulnerabilities", "regional_refs", "JSON NOT NULL DEFAULT '[]'"),
    ("vulnerabilities", "score_conflict", "JSON NOT NULL DEFAULT '{}'"),
    ("vulnerabilities", "mitre_attack", "JSON NOT NULL DEFAULT '[]'"),
    ("vulnerabilities", "capec", "JSON NOT NULL DEFAULT '[]'"),
    ("vulnerabilities", "epss_delta", "FLOAT"),
    ("vulnerabilities", "epss_spike", "BOOLEAN NOT NULL DEFAULT 0"),
    ("vulnerabilities", "vex_status", "VARCHAR(32) NOT NULL DEFAULT ''"),
    ("vulnerabilities", "vex_justification", "VARCHAR(512) NOT NULL DEFAULT ''"),
    ("vulnerabilities", "vex_document", "VARCHAR(512) NOT NULL DEFAULT ''"),
)


def _apply_schema_migrations(connection) -> None:  # type: ignore[no-untyped-def]
    """Add new JSON/boolean columns to an existing SQLite database in place."""

    if connection.dialect.name != "sqlite":
        return
    for table, column, definition in _SCHEMA_MIGRATIONS:
        rows = list(connection.execute(text(f'PRAGMA table_info("{table}")')))
        existing = {str(row[1]) for row in rows}
        if column in existing:
            continue
        connection.execute(
            text(f'ALTER TABLE "{table}" ADD COLUMN "{column}" {definition}')
        )
        logger.info("database migration: %s.%s added", table, column)


def _create_engine(database_url: str, *, echo: bool = False) -> AsyncEngine:
    engine = create_async_engine(
        database_url,
        echo=echo,
        pool_pre_ping=True,
        connect_args={"timeout": 30},
    )

    @event.listens_for(engine.sync_engine, "connect")
    def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:  # type: ignore[no-untyped-def]
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA busy_timeout=30000")
        finally:
            cursor.close()

    return engine


class Database:
    """Owns the async engine and session factory for one settings instance."""

    def __init__(self, settings: Settings | None = None, *, echo: bool = False) -> None:
        self.settings = settings or get_settings()
        self.settings.ensure_directories()
        self.engine = _create_engine(self.settings.database_url, echo=echo)
        self.session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            bind=self.engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
        self._initialized = False

    @property
    def path(self) -> Path:
        return self.settings.database_path

    async def init(self) -> Database:
        if self._initialized:
            return self
        async with self.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
            await connection.run_sync(_apply_schema_migrations)
        self._initialized = True
        return self

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        if not self._initialized:
            await self.init()
        async with self.session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    async def dispose(self) -> None:
        await self.engine.dispose()
        self._initialized = False


async def init_database(settings: Settings | None = None) -> Database:
    database = Database(settings)
    await database.init()
    return database
