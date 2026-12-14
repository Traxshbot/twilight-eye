"""FastAPI REST API for scans, assets, CVEs, graph, reports and AI triage."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, File, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from twilight import __version__
from twilight.ai.chat import ChatService
from twilight.ai.forecaster import ForecastError, RiskForecaster
from twilight.core.correlator import correlate_assets
from twilight.core.graph import (
    apply_forecast_paths,
    build_asset_graph,
    to_cytoscape,
    to_graphml,
    to_json,
)
from twilight.core.pipeline import ScanPipeline
from twilight.core.repository import (
    TRIAGE_STATUSES,
    Repository,
    filter_vulnerabilities,
)
from twilight.core.validation import TargetValidationError, normalize_domain
from twilight.intel.cache import IntelCache
from twilight.intel.cve_lookup import GlobalSearchService, build_remediation_matrix
from twilight.intel.fresh import FreshFeedService
from twilight.intel.patch_lookup import PatchLookupService
from twilight.intel.sbom import parse_dependency_file, scan_sbom
from twilight.intel.vex import parse_vex_document
from twilight.reporting.reports import ReportGenerator

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api")

HUD_MEDIA_FILENAME = "operator.gif"
HUD_MEDIA_MAX_BYTES = 16 * 1024 * 1024
HUD_MEDIA_CHUNK_BYTES = 1024 * 1024


def _detect_image_format(payload: bytes) -> tuple[str, str] | None:
    """Return ``(content_type, label)`` from magic bytes, never the extension."""

    if payload.startswith((b"GIF87a", b"GIF89a")):
        return ("image/gif", "gif")
    if payload.startswith(b"\x89PNG\r\n\x1a\n"):
        return ("image/png", "png")
    if len(payload) >= 12 and payload[:4] == b"RIFF" and payload[8:12] == b"WEBP":
        return ("image/webp", "webp")
    return None


def _atomic_write(path: Path, payload: bytes) -> None:
    """Write media bytes atomically so a request never serves a partial GIF."""

    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.parent / f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp"
    try:
        with temporary.open("wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                logger.warning("unable to remove temporary HUD upload %s", temporary)


class ScanCreate(BaseModel):
    target: str = Field(min_length=1, max_length=512)
    use_ai: bool = False
    deep: bool = False
    brute: bool = False
    exposure: Literal["external", "internal"] | None = None
    max_subdomains: int = Field(default=0, ge=0, le=10_000)

    @field_validator("target")
    @classmethod
    def _validate_target(cls, value: str) -> str:
        try:
            return normalize_domain(value)
        except TargetValidationError as exc:
            raise ValueError(str(exc)) from exc


class TriagePatch(BaseModel):
    target: str | None = Field(default=None, max_length=253)
    scan_id: str | None = Field(default=None, max_length=36)
    status: Literal["open", "confirmed", "false_positive", "accepted_risk", "patched"]
    note: str = Field(default="", max_length=20_000)
    cpe_or_product: str = Field(default="", max_length=512)


class WatchlistCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    query_type: Literal["keyword", "vendor", "product", "cpe", "cwe"] = "keyword"
    query_value: str = Field(min_length=1, max_length=512)
    min_tri: float = Field(default=0.0, ge=0, le=10)


class ChatMessageCreate(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    auto_filter: bool = True
    current_filters: dict[str, Any] | None = None


def get_repository(request: Request) -> Repository:
    repository = getattr(request.app.state, "repository", None)
    if repository is None:  # pragma: no cover - app misconfiguration
        raise HTTPException(status_code=503, detail="database is not initialised")
    return repository


def get_scan_or_404(scan: dict[str, Any] | None, scan_id: str) -> dict[str, Any]:
    if scan is None:
        raise HTTPException(status_code=404, detail=f"scan not found: {scan_id}")
    return scan


def _register_task(request: Request, task: asyncio.Task[Any], key: str) -> None:
    registry: dict[str, asyncio.Task[Any]] = request.app.state.tasks
    previous = registry.get(key)
    if previous and not previous.done():
        task.cancel()
        return
    registry[key] = task

    def _done(completed: asyncio.Task[Any]) -> None:
        registry.pop(key, None)
        if completed.cancelled():
            return
        error = completed.exception()
        if error is not None:
            logger.exception("background task %s failed", key, exc_info=error)

    task.add_done_callback(_done)


def _parse_severity(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip().lower() for part in value.split(",") if part.strip()]


@router.get("/health")
async def health(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    repository: Repository | None = getattr(request.app.state, "repository", None)
    database_ok = repository is not None
    counts: dict[str, Any] = {}
    if repository is not None:
        try:
            counts = await repository.stats_overview()
        except Exception:  # noqa: BLE001
            database_ok = False
    return {
        "status": "ok" if database_ok else "degraded",
        "version": __version__,
        "app": settings.app_name,
        "database": "ok" if database_ok else "unavailable",
        "database_path": str(settings.database_path),
        "counts": counts,
    }


@router.post("/hud/media", status_code=201)
async def upload_hud_media(
    request: Request,
    file: Annotated[
        UploadFile,
        File(description="GIF, PNG or WebP animation for Operator HUD"),
    ],
) -> dict[str, Any]:
    """Persist an operator-selected HUD animation.

    The dashboard deliberately accepts only raster image signatures.  SVG and
    HTML are rejected even when the client lies about the extension or media
    type, because the file is served from the application's own origin.
    """

    dashboard_dir = getattr(request.app.state, "dashboard_dir", None)
    if dashboard_dir is None:  # pragma: no cover - static assets absent
        raise HTTPException(status_code=503, detail="dashboard assets are not installed")
    assets_dir = Path(dashboard_dir) / "assets"
    target = assets_dir / HUD_MEDIA_FILENAME

    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = await file.read(HUD_MEDIA_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > HUD_MEDIA_MAX_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=(
                        "HUD media is limited to "
                        f"{HUD_MEDIA_MAX_BYTES // (1024 * 1024)} MiB"
                    ),
                )
            chunks.append(chunk)
    finally:
        await file.close()

    if total == 0:
        raise HTTPException(status_code=400, detail="uploaded HUD media is empty")

    payload = b"".join(chunks)
    detected = _detect_image_format(payload)
    if detected is None:
        raise HTTPException(
            status_code=415,
            detail="HUD media must be a valid GIF, PNG or WebP image",
        )
    content_type, image_format = detected

    try:
        await asyncio.to_thread(_atomic_write, target, payload)
    except OSError as exc:
        logger.exception("unable to store HUD media at %s", target)
        raise HTTPException(status_code=500, detail="unable to store HUD media") from exc

    updated_at = datetime.now(timezone.utc).isoformat()
    version = str(time.time_ns())
    return {
        "url": "/assets/operator.gif",
        "version": version,
        "bytes": total,
        "content_type": content_type,
        "format": image_format,
        "updated_at": updated_at,
        "filename": HUD_MEDIA_FILENAME,
    }


@router.get("/scans")
async def list_scans(
    request: Request,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    repository = get_repository(request)
    scans = await repository.list_scans(limit=limit, offset=offset)
    return {"items": scans, "total": len(scans), "offset": offset, "limit": limit}


@router.post("/scans", status_code=202)
async def create_scan(payload: ScanCreate, request: Request) -> JSONResponse:
    repository = get_repository(request)
    settings = request.app.state.settings
    scan = await repository.create_scan(
        payload.target,
        use_ai=payload.use_ai,
        deep=payload.deep,
        brute=payload.brute,
        exposure=payload.exposure or settings.exposure,
        max_subdomains=payload.max_subdomains or settings.max_subdomains,
    )
    pipeline = ScanPipeline(settings, database=request.app.state.database)
    task = asyncio.create_task(pipeline.run(scan["id"]), name=f"scan:{scan['id']}")
    _register_task(request, task, f"scan:{scan['id']}")
    return JSONResponse(status_code=202, content={"scan": scan, "message": "scan started"})


@router.get("/scans/{scan_id}")
async def get_scan(scan_id: str, request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    scan = get_scan_or_404(await repository.get_scan(scan_id), scan_id)
    ai = await repository.get_latest_ai_report(scan_id)
    return {"scan": scan, "ai": ai}


@router.get("/scans/{scan_id}/assets")
async def get_assets(scan_id: str, request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    assets = await repository.get_scan_assets(scan_id)
    if assets is None:
        raise HTTPException(status_code=404, detail=f"scan not found: {scan_id}")
    return assets


@router.get("/scans/{scan_id}/osint")
async def get_scan_osint(scan_id: str, request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    payload = await repository.get_scan_osint(scan_id)
    if payload is None:
        raise HTTPException(status_code=404, detail=f"scan not found: {scan_id}")
    return payload


@router.post("/sbom/scan")
async def scan_sbom_upload(
    request: Request,
    file: Annotated[
        UploadFile, File(description="requirements.txt, package-lock.json, go.mod, Cargo.lock or CycloneDX JSON")
    ],
    exposure: str | None = None,
) -> dict[str, Any]:
    settings = request.app.state.settings
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > settings.sbom_max_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=f"SBOM file is limited to {settings.sbom_max_bytes // (1024 * 1024)} MiB",
                )
            chunks.append(chunk)
    finally:
        await file.close()
    if total == 0:
        raise HTTPException(status_code=400, detail="SBOM file is empty")
    content = b"".join(chunks)
    filename = file.filename or "requirements.txt"
    if not parse_dependency_file(filename, content):
        raise HTTPException(
            status_code=422,
            detail="No exact package versions were found in the supplied lockfile",
        )
    normalized_exposure = None
    if exposure:
        normalized_exposure = exposure.strip().lower()
        if normalized_exposure not in {"external", "internal"}:
            raise HTTPException(status_code=422, detail="exposure must be external or internal")
    database = getattr(request.app.state, "database", None)
    cache = IntelCache(database.session_factory) if database is not None else None
    return await scan_sbom(
        filename,
        content,
        exposure=normalized_exposure,
        settings=settings,
        cache=cache,
    )


@router.get("/cve/search")
async def search_cves_live(
    request: Request,
    q: str = Query(min_length=2, max_length=256),
    severity: str | None = None,
    kev: bool = False,
    min_epss: float | None = Query(default=None, ge=0, le=1),
    live: bool = True,
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    """CVE Global live search across local DB, NVD, OSV, GHSA, KEV and EPSS."""

    settings = request.app.state.settings
    repository = get_repository(request)
    database = getattr(request.app.state, "database", None)
    cache = IntelCache(database.session_factory) if database is not None else None
    service = GlobalSearchService(
        settings,
        repository=repository,
        cache=cache,
    )
    try:
        return await service.search(
            q,
            severity=severity,
            kev_only=kev,
            min_epss=min_epss,
            live=live,
            limit=limit,
        )
    finally:
        await service.close()


@router.patch("/cve/{cve_id}/triage")
async def patch_cve_triage(
    cve_id: str, payload: TriagePatch, request: Request
) -> dict[str, Any]:
    repository = get_repository(request)
    target = payload.target
    if not target and payload.scan_id:
        scan = await repository.get_scan(payload.scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail=f"scan not found: {payload.scan_id}")
        target = scan["target"]
    if not target:
        raise HTTPException(
            status_code=422, detail="target or scan_id is required for triage memory"
        )
    try:
        normalized = normalize_domain(target)
    except TargetValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if payload.status not in TRIAGE_STATUSES:
        raise HTTPException(status_code=422, detail="unsupported triage status")
    result = await repository.set_cve_triage(
        normalized,
        cve_id,
        payload.status,
        note=payload.note,
        cpe_or_product=payload.cpe_or_product,
    )
    return {
        **result,
        "allowed_statuses": list(TRIAGE_STATUSES),
        "message": "triage memory updated",
    }


@router.post("/vex/import", status_code=201)
async def import_vex(
    request: Request,
    file: Annotated[UploadFile, File(description="OpenVEX or CSAF 2.0 JSON document")],
) -> dict[str, Any]:
    max_bytes = 8 * 1024 * 1024
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise HTTPException(status_code=413, detail="VEX document is limited to 8 MiB")
            chunks.append(chunk)
    finally:
        await file.close()
    if total == 0:
        raise HTTPException(status_code=400, detail="VEX document is empty")
    try:
        document = parse_vex_document(
            b"".join(chunks),
            source="api",
            document_name=file.filename or "",
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    repository = get_repository(request)
    imported = await repository.replace_vex_document(
        document.document_id,
        document.document_name,
        document.format,
        [statement.as_dict() for statement in document.statements],
        source="api",
    )
    return {
        "document": document.as_dict(),
        "imported_rules": imported,
        "message": "VEX document applied to future vulnerability queries",
    }


@router.get("/vex/rules")
async def get_vex_rules(request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    rules = await repository.get_vex_rules()
    return {"items": rules, "total": len(rules)}


@router.get("/patches/lookup")
async def lookup_patch_endpoint(
    request: Request,
    q: str = Query(min_length=2, max_length=256),
    live: bool = True,
) -> dict[str, Any]:
    settings = request.app.state.settings
    repository = get_repository(request)
    database = getattr(request.app.state, "database", None)
    cache = IntelCache(database.session_factory) if database is not None else None
    service = PatchLookupService(settings, repository=repository, cache=cache)
    try:
        return await service.lookup(q, live=live)
    finally:
        await service.close()


@router.get("/watchlists")
async def get_watchlists(request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    items = await repository.list_watchlists()
    return {"items": items, "total": len(items)}


@router.post("/watchlists", status_code=201)
async def create_watchlist(payload: WatchlistCreate, request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    item = await repository.create_watchlist(
        payload.name,
        payload.query_type,
        payload.query_value,
        min_tri=payload.min_tri,
    )
    return {"item": item, "message": "watchlist saved"}


@router.delete("/watchlists/{watchlist_id}")
async def delete_watchlist(watchlist_id: int, request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    deleted = await repository.delete_watchlist(watchlist_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="watchlist not found")
    return {"deleted": True, "id": watchlist_id}


@router.get("/cve/fresh")
async def fresh_cves(
    request: Request,
    period: Literal["24h", "7d"] = "24h",
    watchlist_only: bool = False,
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, Any]:
    settings = request.app.state.settings
    repository = get_repository(request)
    database = getattr(request.app.state, "database", None)
    cache = IntelCache(database.session_factory) if database is not None else None
    service = FreshFeedService(settings, repository=repository, cache=cache)
    try:
        return await service.fetch(
            period, watchlist_only=watchlist_only, limit=limit
        )
    finally:
        await service.close()


@router.get("/scans/{scan_id}/vulnerabilities")
async def get_vulnerabilities(
    scan_id: str,
    request: Request,
    q: str | None = None,
    severity: str | None = None,
    kev: bool = False,
    min_tri: float | None = Query(default=None, ge=0, le=10),
    min_epss: float | None = Query(default=None, ge=0, le=1),
    only_applicable: bool = False,
    ai_confirmed: bool = False,
    limit: int = Query(default=500, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    repository = get_repository(request)
    result = await repository.get_scan_vulnerabilities(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"scan not found: {scan_id}")
    items = filter_vulnerabilities(
        result["items"],
        query=q,
        severities=_parse_severity(severity),
        kev_only=kev,
        min_tri=min_tri,
        min_epss=min_epss,
        only_applicable=only_applicable,
        ai_confirmed=ai_confirmed,
    )
    page = items[offset : offset + limit]
    return {
        "scan": result["scan"],
        "items": page,
        "stats": result["stats"],
        "filtered": len(items),
        "total": result["total"],
        "offset": offset,
        "limit": limit,
    }


@router.get("/cve")
async def cve_catalog(
    request: Request,
    scan_id: str | None = None,
    q: str | None = None,
    severity: str | None = None,
    kev: bool = False,
    min_tri: float | None = Query(default=None, ge=0, le=10),
    min_epss: float | None = Query(default=None, ge=0, le=1),
    only_applicable: bool = False,
    ai_confirmed: bool = False,
    include_unversioned: bool = False,
    include_not_affected: bool = False,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=500),
) -> dict[str, Any]:
    repository = get_repository(request)
    result = await repository.search_cve_catalog(
        scan_id=scan_id,
        query=q,
        severities=_parse_severity(severity),
        kev_only=kev,
        min_tri=min_tri,
        min_epss=min_epss,
        only_applicable=only_applicable,
        ai_confirmed=ai_confirmed,
        include_unversioned=include_unversioned,
        include_not_affected=include_not_affected,
        limit=page_size,
        offset=(page - 1) * page_size,
    )
    result["page"] = page
    result["page_size"] = page_size
    result["remediation"] = build_remediation_matrix(result.get("items") or [])
    return result


@router.get("/search")
async def global_search(
    request: Request,
    q: str = Query(min_length=2, max_length=256),
    limit: int = Query(default=12, ge=1, le=50),
) -> dict[str, Any]:
    """Command-palette search over scans, subdomains, IPs and CVEs."""

    repository = get_repository(request)
    return await repository.global_search(q, limit=limit)


@router.get("/scans/{scan_id}/chat")
async def get_chat_history(scan_id: str, request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    key = None if scan_id.strip().lower() in {"0", "global", "all", ""} else scan_id
    if key is not None:
        get_scan_or_404(await repository.get_scan(key), key)
    messages = await repository.get_chat_messages(key, limit=200)
    return {"scan_id": key or "0", "messages": messages, "total": len(messages)}


@router.post("/scans/{scan_id}/chat")
async def send_chat_message(
    scan_id: str, payload: ChatMessageCreate, request: Request
) -> dict[str, Any]:
    repository = get_repository(request)
    key = None if scan_id.strip().lower() in {"0", "global", "all", ""} else scan_id
    if key is not None:
        get_scan_or_404(await repository.get_scan(key), key)
    service = ChatService(
        request.app.state.settings,
        repository=repository,
    )
    try:
        return await service.respond(
            key,
            payload.message,
            auto_filter=payload.auto_filter,
            current_filters=payload.current_filters or {},
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    finally:
        await service.close()


@router.delete("/scans/{scan_id}/chat")
async def clear_chat_history(scan_id: str, request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    key = None if scan_id.strip().lower() in {"0", "global", "all", ""} else scan_id
    if key is not None:
        get_scan_or_404(await repository.get_scan(key), key)
    deleted = await repository.clear_chat_messages(key)
    return {"scan_id": key or "0", "deleted": deleted}


@router.get("/scans/{scan_id}/graph")
async def get_graph(
    scan_id: str,
    request: Request,
    format: Literal["cytoscape", "json", "graphml"] = "cytoscape",
    include_forecast: bool = False,
) -> Response:
    repository = get_repository(request)
    assets = await repository.get_scan_assets(scan_id)
    vulns = await repository.get_scan_vulnerabilities(scan_id)
    if assets is None or vulns is None:
        raise HTTPException(status_code=404, detail=f"scan not found: {scan_id}")
    correlation = None
    if include_forecast:
        correlation = correlate_assets(
            assets["scan"]["target"],
            assets["subdomains"],
            vulns["items"],
            ips=assets.get("ips") or [],
            scan_osint=assets.get("osint") or {},
        )
    graph = build_asset_graph(
        assets["scan"]["target"],
        assets["subdomains"],
        vulns["items"],
        ips=assets.get("ips") or [],
        correlations=correlation.as_dict() if correlation is not None else None,
    )
    if include_forecast:
        forecast = await repository.get_latest_risk_forecast(scan_id)
        if forecast and forecast.get("status") == "completed":
            apply_forecast_paths(graph, forecast)
    if format == "graphml":
        return PlainTextResponse(to_graphml(graph), media_type="application/xml")
    if format == "json":
        return JSONResponse(to_json(graph))
    return JSONResponse(to_cytoscape(graph))


@router.post("/scans/{scan_id}/forecast")
async def create_forecast(scan_id: str, request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    scan = get_scan_or_404(await repository.get_scan(scan_id), scan_id)
    if scan.get("status") != "completed":
        raise HTTPException(
            status_code=409,
            detail="risk forecast requires a completed scan",
        )
    forecaster = RiskForecaster(request.app.state.settings, repository=repository)
    try:
        return await forecaster.run(scan_id)
    except ForecastError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    finally:
        await forecaster.close()


@router.get("/scans/{scan_id}/forecast")
async def get_forecast(scan_id: str, request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    get_scan_or_404(await repository.get_scan(scan_id), scan_id)
    forecast = await repository.get_latest_risk_forecast(scan_id)
    if forecast is not None:
        return {
            "scan_id": scan_id,
            "status": forecast.get("status"),
            "forecast": forecast,
            "dependencies": forecast.get("dependencies") or {},
        }
    assets = await repository.get_scan_assets(scan_id)
    vulns = await repository.get_scan_vulnerabilities(scan_id)
    dependencies: dict[str, Any] = {}
    if assets is not None and vulns is not None:
        dependencies = correlate_assets(
            assets["scan"]["target"],
            assets["subdomains"],
            vulns["items"],
            ips=assets.get("ips") or [],
            scan_osint=assets.get("osint") or {},
        ).as_dict()
    return {
        "scan_id": scan_id,
        "status": "never",
        "forecast": None,
        "dependencies": dependencies,
    }


@router.get("/scans/{scan_id}/diff")
async def get_diff(scan_id: str, request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    diff = await repository.scan_diff(scan_id)
    if diff is None:
        raise HTTPException(status_code=404, detail=f"scan not found: {scan_id}")
    return diff


@router.get("/scans/{scan_id}/report.md")
async def get_markdown_report(scan_id: str, request: Request) -> Response:
    repository = get_repository(request)
    try:
        content = await ReportGenerator(repository).markdown(scan_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(
        content=content,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'inline; filename="twilight-{scan_id}.md"',
        },
    )


@router.get("/scans/{scan_id}/report.json")
async def get_json_report(scan_id: str, request: Request) -> Response:
    repository = get_repository(request)
    try:
        content = await ReportGenerator(repository).json(scan_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(
        content=content,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="twilight-{scan_id}.json"',
        },
    )


@router.get("/scans/{scan_id}/report.html")
async def get_html_report(scan_id: str, request: Request) -> Response:
    repository = get_repository(request)
    try:
        content = await ReportGenerator(repository).html(scan_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return Response(
        content=content,
        media_type="text/html; charset=utf-8",
        headers={
            "Content-Disposition": f'inline; filename="twilight-{scan_id}.html"',
        },
    )


@router.get("/scans/{scan_id}/ai")
async def get_ai(scan_id: str, request: Request) -> dict[str, Any]:
    repository = get_repository(request)
    scan = await repository.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"scan not found: {scan_id}")
    report = await repository.get_latest_ai_report(scan_id)
    return {
        "scan_id": scan_id,
        "status": report.get("status") if report else "never",
        "report": report,
    }


@router.post("/scans/{scan_id}/ai", status_code=202)
async def run_ai(scan_id: str, request: Request) -> JSONResponse:
    repository = get_repository(request)
    settings = request.app.state.settings
    scan = await repository.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"scan not found: {scan_id}")
    if scan.get("status") != "completed":
        raise HTTPException(
            status_code=409,
            detail="AI triage requires a completed scan",
        )
    key = f"ai:{scan_id}"
    registry: dict[str, asyncio.Task[Any]] = request.app.state.tasks
    existing = registry.get(key)
    if existing and not existing.done():
        return JSONResponse(
            status_code=202,
            content={"scan_id": scan_id, "status": "running", "message": "AI triage already running"},
        )

    # Reserve the report before returning: the next GET must expose this run
    # (status ``running``) instead of a stale terminal report from a previous
    # attempt, which would make the dashboard stop polling immediately.
    report_id = await repository.create_ai_report(
        scan_id, model=settings.llm_model, language=settings.llm_report_language
    )

    async def _run() -> None:
        from twilight.ai.oracle import AIOracle

        oracle = AIOracle(settings, repository=repository)
        try:
            await oracle.run(scan_id, report_id=report_id)
        finally:
            await oracle.close()

    task = asyncio.create_task(_run(), name=f"ai:{scan_id}")
    _register_task(request, task, key)
    return JSONResponse(
        status_code=202,
        content={
            "scan_id": scan_id,
            "status": "started",
            "report_id": report_id,
            "message": "AI triage started",
        },
    )


__all__ = ["ScanCreate", "router"]
