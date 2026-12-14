"""FastAPI application factory and dashboard mounting."""

from __future__ import annotations

import asyncio
import importlib.util
import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from twilight import __version__
from twilight.api.routes import router
from twilight.core.config import PROJECT_ROOT, Settings, get_settings
from twilight.core.database import Database
from twilight.core.repository import Repository

logger = logging.getLogger(__name__)


class DashboardStaticFiles(StaticFiles):
    """StaticFiles with no-store semantics for zero-build frontend assets.

    Uploaded HUD media reuses ``operator.gif``, so a cached response would
    continue showing the previous animation after an operator uploads a new
    file.  Every successful static response is therefore marked ``no-store``.
    """

    async def get_response(self, path: str, scope):  # type: ignore[no-untyped-def]
        response = await super().get_response(path, scope)
        if response.status_code == 200 and path.lower().endswith("operator.gif"):
            # HUD uploads are stored under one stable name so the dashboard can
            # always request /assets/operator.gif. PNG/WebP uploads would have
            # the wrong extension-derived MIME type, so correct it from magic.
            try:
                with (Path(self.directory) / path).open("rb") as handle:
                    header = handle.read(12)
                if header.startswith(b"\x89PNG\r\n\x1a\n"):
                    response.headers["Content-Type"] = "image/png"
                elif (
                    len(header) >= 12
                    and header[:4] == b"RIFF"
                    and header[8:12] == b"WEBP"
                ):
                    response.headers["Content-Type"] = "image/webp"
            except OSError as exc:
                logger.debug("unable to inspect HUD media MIME type: %s", exc)
        if response.status_code in {200, 304}:
            response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        return response


def _dashboard_directory() -> Path | None:
    """Locate dashboard assets in editable and wheel installations."""

    candidates = [PROJECT_ROOT / "dashboard"]
    try:
        spec = importlib.util.find_spec("dashboard")
    except (ImportError, ValueError):
        spec = None
    if spec is not None and spec.origin:
        candidates.append(Path(spec.origin).parent)
    for candidate in candidates:
        if (candidate / "index.html").is_file():
            return candidate
    return None


def create_app(
    settings: Settings | None = None,
    *,
    database: Database | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    dashboard_dir = _dashboard_directory()
    assets_dir = dashboard_dir / "assets" if dashboard_dir is not None else None
    if assets_dir is not None:
        # The HUD upload endpoint writes here; an editable checkout and a wheel
        # install both need the directory before StaticFiles validates it.
        assets_dir.mkdir(parents=True, exist_ok=True)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        owned_database = database is None
        db = database or Database(settings)
        await db.init()
        app.state.settings = settings
        app.state.database = db
        app.state.repository = Repository(db.session_factory)
        app.state.tasks = {}
        app.state.started_at = time.time()
        try:
            yield
        finally:
            tasks = list(app.state.tasks.values())
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            if owned_database:
                await db.dispose()

    app = FastAPI(
        title="Twilight Eye",
        description=(
            "Defensive Personal EASM: passive asset inventory, CPE fingerprinting, "
            "NVD/KEV/EPSS correlation and AI triage."
        ),
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
            allow_headers=["Content-Type", "Accept", "Authorization"],
        )

    @app.middleware("http")
    async def _security_headers(request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    app.include_router(router)
    app.state.dashboard_dir = dashboard_dir
    app.state.dashboard_assets_dir = assets_dir

    if assets_dir is not None:
        app.mount(
            "/assets",
            DashboardStaticFiles(directory=str(assets_dir)),
            name="dashboard-assets",
        )

    if dashboard_dir is not None:
        app.mount(
            "/",
            DashboardStaticFiles(directory=str(dashboard_dir), html=True),
            name="dashboard",
        )
    else:  # pragma: no cover - only for minimal installations
        @app.get("/")
        async def root() -> JSONResponse:
            return JSONResponse(
                {
                    "app": "Twilight Eye",
                    "version": __version__,
                    "dashboard": "not installed",
                    "docs": "/docs",
                    "api": "/api/health",
                }
            )

    return app


__all__ = ["create_app"]
