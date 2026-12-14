"""Twilight Eye command-line interface (Typer + Rich)."""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Any, Optional

# Make Rich/Typer safe on legacy Windows code pages (cp1251/cp866) and pipes.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):  # pragma: no cover - exotic streams
            continue

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table

from twilight import __version__
from twilight.ai.forecaster import ForecastError, RiskForecaster
from twilight.core.config import Settings, get_settings
from twilight.core.database import Database
from twilight.core.events import EventBus, EventType, PipelineEvent
from twilight.core.graph import build_asset_graph, export_graph, graph_summary
from twilight.core.pipeline import PipelineResult, ScanPipeline
from twilight.core.repository import Repository
from twilight.intel.cache import IntelCache
from twilight.intel.cve_lookup import GlobalSearchService
from twilight.intel.epss import EpssClient
from twilight.intel.kev import KevClient
from twilight.intel.patch_lookup import PatchLookupService
from twilight.intel.sbom import SbomScanner
from twilight.reporting.reports import ReportGenerator

app = typer.Typer(
    name="twi",
    help="🌘 Twilight Eye — defensive Personal EASM platform",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()
err_console = Console(stderr=True)

STATUS_COLORS = {
    "completed": "green",
    "running": "cyan",
    "pending": "yellow",
    "failed": "red",
}


@app.callback(invoke_without_command=True)
def main(
    version: bool = typer.Option(
        False, "--version", is_flag=True, help="Show version and exit."
    ),
) -> None:
    """Twilight Eye — passive EASM, CVE intelligence and AI triage."""

    if version:
        console.print(f"Twilight Eye [bold cyan]{__version__}[/]")
        raise typer.Exit(0)


def _configure_logging(settings: Settings) -> None:
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


async def _open_database(settings: Settings) -> Database:
    settings.ensure_directories()
    database = Database(settings)
    await database.init()
    return database


def _event_handler(event: PipelineEvent) -> None:
    if event.type == EventType.SCAN_STARTED:
        console.print(f"[cyan]▶ scan started[/] {event.scan_id}")
    elif event.type == EventType.STAGE_STARTED:
        console.print(f"[bold blue]→ {event.stage.value if event.stage else 'stage'}[/]")
    elif event.type == EventType.STAGE_PROGRESS:
        message = f"  {event.message}"
        if event.stage:
            message = f"  [dim]{event.stage.value}:[/] {event.message}"
        console.print(message)
    elif event.type == EventType.STAGE_COMPLETED:
        console.print(
            f"[green]✓ {event.stage.value if event.stage else 'stage'}[/] "
            f"[dim]{event.data.get('duration_seconds', '')}s[/]"
        )
    elif event.type == EventType.STAGE_FAILED:
        err_console.print(
            f"[red]✗ {event.stage.value if event.stage else 'stage'}:[/] {event.message}"
        )
    elif event.type == EventType.SCAN_COMPLETED:
        console.print("[bold green]✓ scan completed[/]")
    elif event.type == EventType.SCAN_FAILED:
        err_console.print(f"[bold red]✗ scan failed:[/] {event.message}")


def _print_scan_summary(result: PipelineResult, target: str) -> None:
    stats = result.stats or {}
    table = Table(title=f"Twilight Eye · {target}", show_header=False, box=None)
    table.add_column("Metric", style="dim")
    table.add_column("Value", style="bold")
    table.add_row("Scan ID", result.scan_id)
    table.add_row("Status", f"[{STATUS_COLORS.get(result.status, 'white')}]{result.status}[/]")
    table.add_row("Subdomains", str(stats.get("subdomains", 0)))
    table.add_row("Resolved", str(stats.get("resolved_subdomains", 0)))
    table.add_row("IP addresses", str(stats.get("ips", 0)))
    table.add_row("Open services", str(stats.get("services", 0)))
    table.add_row("Technologies", str(stats.get("technologies", 0)))
    table.add_row("Unique CVEs", str(stats.get("vulnerabilities", 0)))
    table.add_row("CISA KEV", str(stats.get("kev", 0)))
    table.add_row("Max TRI", f"{stats.get('max_tri', 0)}/10")
    table.add_row("Posture findings", str(stats.get("posture_findings", 0)))
    table.add_row("Posture score", f"{stats.get('posture_score', 100)}/100")
    table.add_row("Duration", f"{result.duration_seconds}s")
    console.print(table)
    if result.warnings:
        console.print("[dim]Notes:[/]")
        for warning in result.warnings[:20]:
            console.print(f"  [dim]• {warning}[/]")
    if result.error:
        err_console.print(Panel(result.error[:4000], title="Scan error", border_style="red"))


@app.command()
def scan(
    target: str = typer.Argument(..., help="Owned domain, e.g. example.com"),
    ai: bool = typer.Option(
        False, "--ai", is_flag=True, help="Run AI triage after enrichment."
    ),
    deep: bool = typer.Option(
        False, "--deep", is_flag=True, help="Include extended web ports."
    ),
    brute: bool = typer.Option(
        False,
        "--brute",
        is_flag=True,
        help="Add safe built-in DNS wordlist (passive DNS queries only).",
    ),
    rate: Optional[float] = typer.Option(
        None, "--rate", help="Override global probe rate (requests/second)."
    ),
    exposure: Optional[str] = typer.Option(
        None, "--exposure", help="Risk exposure: external or internal."
    ),
    max_subs: Optional[int] = typer.Option(
        None, "--max-subs", help="Maximum subdomains to retain (default 120)."
    ),
) -> None:
    """Run the full passive pipeline for a domain."""

    settings = get_settings()
    if max_subs is not None:
        if max_subs < 1:
            raise typer.BadParameter("max-subs must be greater than zero")
        settings = settings.model_copy(update={"max_subdomains": max_subs})
    if rate is not None:
        if rate <= 0:
            raise typer.BadParameter("rate must be greater than zero")
        settings = settings.model_copy(update={"probe_rate": rate})
    if exposure:
        normalized = exposure.strip().lower()
        if normalized not in {"external", "internal"}:
            raise typer.BadParameter("exposure must be 'external' or 'internal'")
        settings = settings.model_copy(update={"exposure": normalized})
    _configure_logging(settings)

    async def _run() -> None:
        from twilight.core.validation import TargetValidationError, normalize_domain

        try:
            normalized = normalize_domain(target)
        except TargetValidationError as exc:
            err_console.print(f"[red]Invalid target:[/] {exc}")
            raise typer.Exit(2) from exc
        database = await _open_database(settings)
        try:
            repository = Repository(database.session_factory)
            created = await repository.create_scan(
                normalized,
                use_ai=ai,
                deep=deep,
                brute=brute,
                exposure=settings.exposure,
                max_subdomains=settings.max_subdomains,
            )
            console.print(
                Panel(
                    f"Target: [bold]{normalized}[/]\n"
                    f"Scan ID: [cyan]{created['id']}[/]\n"
                    f"Mode: {'AI triage · ' if ai else ''}"
                    f"{'deep · ' if deep else ''}{'brute · ' if brute else ''}"
                    f"rate {settings.probe_rate:g} rps",
                    title="🌘 Twilight Eye",
                    border_style="cyan",
                )
            )
            bus = EventBus()
            bus.subscribe(_event_handler)
            pipeline = ScanPipeline(
                settings, database=database, repository=repository, event_bus=bus
            )
            result = await pipeline.run(created["id"])
            _print_scan_summary(result, normalized)
            if result.status == "failed":
                raise typer.Exit(1)
        finally:
            await database.dispose()

    asyncio.run(_run())


@app.command("scans")
def list_scans(
    limit: int = typer.Option(50, "--limit", help="Maximum scans to display."),
) -> None:
    """List recent scans."""

    async def _run() -> None:
        settings = get_settings()
        database = await _open_database(settings)
        try:
            repository = Repository(database.session_factory)
            scans = await repository.list_scans(limit=limit)
        finally:
            await database.dispose()
        if not scans:
            console.print("[dim]No scans yet. Run [bold]twi scan <domain>[/].[/]")
            return
        table = Table(title="Twilight Eye scans", expand=True)
        table.add_column("Scan ID", style="cyan", no_wrap=True)
        table.add_column("Overview", overflow="fold")
        for item in scans:
            stats = item.get("stats") or {}
            status = item.get("status", "")
            table.add_row(
                item.get("id", ""),
                f"[bold]{item.get('target', '')}[/] · "
                f"[{STATUS_COLORS.get(status, 'white')}]{status}[/] · "
                f"[dim]{item.get('created_at') or ''}[/]\n"
                f"[dim]subs[/] {stats.get('subdomains', 0)} · "
                f"[dim]svc[/] {stats.get('services', 0)} · "
                f"[dim]tech[/] {stats.get('technologies', 0)} · "
                f"[bold]{stats.get('vulnerabilities', 0)}[/] CVE · "
                f"[red]{stats.get('kev', 0)}[/] KEV · "
                f"[dim]TRI[/] {stats.get('max_tri', 0)}/10",
            )
        console.print(table)

    asyncio.run(_run())


@app.command()
def search(
    query: str = typer.Argument(..., help="CVE, GHSA, CWE, CPE, product or 'product version'"),
    live: bool = typer.Option(
        True,
        "--live/--no-live",
        help="Query NVD/OSV/GHSA in real time in addition to the local database.",
    ),
    severity: Optional[str] = typer.Option(
        None, "--severity", help="Comma-separated critical,high,medium,low."
    ),
    kev: bool = typer.Option(False, "--kev", is_flag=True, help="Only CISA KEV findings."),
    min_epss: Optional[float] = typer.Option(
        None, "--min-epss", help="Minimum EPSS probability (0-1)."
    ),
    limit: int = typer.Option(50, "--limit", help="Maximum results."),
) -> None:
    """CVE Global search across local data and live NVD/OSV/GHSA sources."""

    async def _run() -> None:
        settings = get_settings()
        database = await _open_database(settings)
        service: GlobalSearchService | None = None
        try:
            repository = Repository(database.session_factory)
            cache = IntelCache(database.session_factory)
            service = GlobalSearchService(
                settings, repository=repository, cache=cache
            )
            result = await service.search(
                query,
                severity=severity,
                kev_only=kev,
                min_epss=min_epss,
                live=live,
                limit=max(1, min(limit, 200)),
            )
        finally:
            if service is not None:
                await service.close()
            await database.dispose()

        items = result.get("items") or []
        table = Table(title=f"CVE Global · {query}", expand=True)
        table.add_column("ID", style="bold cyan", no_wrap=True)
        table.add_column("Severity")
        table.add_column("CVSS", justify="right")
        table.add_column("EPSS", justify="right")
        table.add_column("KEV")
        table.add_column("TRI", justify="right")
        table.add_column("Sources", overflow="fold")
        table.add_column("Summary", overflow="fold")
        colors = {
            "critical": "red",
            "high": "magenta",
            "medium": "yellow",
            "low": "green",
            "none": "dim",
        }
        for item in items:
            item_id = item.get("cve_id") or item.get("ghsa_id") or item.get("id") or "—"
            sev = str(item.get("severity") or "none")
            table.add_row(
                str(item_id),
                f"[{colors.get(sev, 'white')}]{sev.upper()}[/]",
                f"{float(item.get('cvss_score') or 0):.1f}"
                if item.get("cvss_score") is not None
                else "—",
                f"{float(item['epss']) * 100:.1f}%"
                if item.get("epss") is not None
                else "—",
                "YES" if item.get("kev") else "—",
                f"{float(item.get('tri') or 0):.2f}",
                ", ".join(item.get("sources") or [item.get("source") or "—"]),
                str(item.get("summary") or item.get("description") or "")[:180],
            )
        console.print(table)
        stats = result.get("stats") or {}
        console.print(
            f"[dim]Total {result.get('total', 0)} · KEV {stats.get('kev', 0)} · "
            f"public PoC refs {stats.get('public_poc', 0)} · "
            f"max TRI {stats.get('max_tri', 0)} · live={bool(result.get('live'))}[/]"
        )
        errors = result.get("errors") or []
        for error in errors[:10]:
            err_console.print(f"[yellow]degraded:[/] {error}")

    asyncio.run(_run())


@app.command()
def patch(
    query: str = typer.Argument(..., help="KB, product version, advisory or CVE-ID"),
    live: bool = typer.Option(True, "--live/--no-live", help="Query live NVD/OSV/GHSA."),
) -> None:
    """Reverse lookup of vulnerabilities closed by a patch or release."""

    async def _run() -> dict:
        settings = get_settings()
        database = await _open_database(settings)
        service: PatchLookupService | None = None
        try:
            service = PatchLookupService(
                settings,
                repository=Repository(database.session_factory),
                cache=IntelCache(database.session_factory),
            )
            return await service.lookup(query, live=live)
        finally:
            if service is not None:
                await service.close()
            await database.dispose()

    result = asyncio.run(_run())
    table = Table(title=f"Patch lookup · {query}", expand=True)
    table.add_column("CVE", style="bold cyan", no_wrap=True)
    table.add_column("Severity")
    table.add_column("CVSS", justify="right")
    table.add_column("EPSS", justify="right")
    table.add_column("TRI", justify="right")
    table.add_column("Fixed in", overflow="fold")
    table.add_column("Summary", overflow="fold")
    for item in result.get("items") or []:
        table.add_row(
            str(item.get("cve_id") or "—"),
            str(item.get("severity") or "none").upper(),
            f"{float(item.get('cvss_score') or 0):.1f}"
            if item.get("cvss_score") is not None
            else "—",
            f"{float(item['epss']) * 100:.1f}%" if item.get("epss") is not None else "—",
            f"{float(item.get('tri') or 0):.2f}",
            ", ".join(str(value) for value in item.get("patched_versions") or []) or "—",
            str(item.get("summary") or item.get("description") or "")[:180],
        )
    console.print(table)
    stats = result.get("stats") or {}
    console.print(
        f"[dim]Total {result.get('total', 0)} · KEV {stats.get('kev', 0)} · "
        f"critical {stats.get('critical', 0)} · max TRI {stats.get('max_tri', 0)}[/]"
    )
    for error in (result.get("errors") or [])[:10]:
        err_console.print(f"[yellow]degraded:[/] {error}")


@app.command()
def sbom(
    file_path: Path = typer.Argument(
        ...,
        help="requirements.txt, package-lock.json, go.mod, Cargo.lock or CycloneDX JSON",
    ),
    exposure: Optional[str] = typer.Option(
        None, "--exposure", help="Risk exposure: external or internal."
    ),
) -> None:
    """Scan a dependency lockfile / SBOM through OSV, GHSA, KEV and EPSS."""

    if not file_path.is_file():
        err_console.print(f"[red]File not found:[/] {file_path}")
        raise typer.Exit(2)
    settings = get_settings()
    if exposure:
        normalized = exposure.strip().lower()
        if normalized not in {"external", "internal"}:
            raise typer.BadParameter("exposure must be 'external' or 'internal'")
        settings = settings.model_copy(update={"exposure": normalized})
    if file_path.stat().st_size > settings.sbom_max_bytes:
        err_console.print(
            f"[red]SBOM file exceeds the {settings.sbom_max_bytes // (1024 * 1024)} MiB limit[/]"
        )
        raise typer.Exit(2)

    async def _run() -> dict:
        database = await _open_database(settings)
        scanner: SbomScanner | None = None
        try:
            scanner = SbomScanner(
                settings, cache=IntelCache(database.session_factory)
            )
            return await scanner.scan_file(
                file_path.name,
                file_path.read_bytes(),
                exposure=settings.exposure,
            )
        finally:
            if scanner is not None:
                await scanner.close()
            await database.dispose()

    result = asyncio.run(_run())
    stats = result.get("stats") or {}
    table = Table(title=f"SBOM · {file_path.name}", expand=True)
    table.add_column("Package", overflow="fold")
    table.add_column("Version", no_wrap=True)
    table.add_column("CVE / Advisory", no_wrap=True)
    table.add_column("Severity")
    table.add_column("CVSS", justify="right")
    table.add_column("EPSS", justify="right")
    table.add_column("KEV")
    table.add_column("TRI", justify="right")
    table.add_column("Fixed", overflow="fold")
    colors = {
        "critical": "red",
        "high": "magenta",
        "medium": "yellow",
        "low": "green",
        "none": "dim",
    }
    for item in result.get("findings") or []:
        severity = str(item.get("severity") or "none")
        table.add_row(
            str(item.get("package") or ""),
            str(item.get("version") or ""),
            str(item.get("cve_id") or item.get("id") or ""),
            f"[{colors.get(severity, 'white')}]{severity.upper()}[/]",
            f"{float(item.get('cvss_score') or 0):.1f}"
            if item.get("cvss_score") is not None
            else "—",
            f"{float(item['epss']) * 100:.1f}%"
            if item.get("epss") is not None
            else "—",
            "YES" if item.get("kev") else "—",
            f"{float(item.get('tri') or 0):.2f}",
            ", ".join(str(value) for value in item.get("patched_versions") or []) or "—",
        )
    console.print(table)
    console.print(
        f"[dim]Packages {stats.get('packages', 0)} · findings {stats.get('findings', 0)} · "
        f"CVEs {stats.get('cves', 0)} · KEV {stats.get('kev', 0)} · "
        f"max TRI {stats.get('max_tri', 0)}[/]"
    )
    remediation = result.get("remediation") or []
    if remediation:
        actions = Table(title="Top Remediation Actions")
        actions.add_column("Product", overflow="fold")
        actions.add_column("Recommended version", overflow="fold")
        actions.add_column("TRI reduction", justify="right")
        for item in remediation[:8]:
            actions.add_row(
                str(item.get("product") or ""),
                str(item.get("recommended_version") or "advisory required"),
                str(item.get("tri_reduction") or 0),
            )
        console.print(actions)
    for error in (result.get("errors") or [])[:10]:
        err_console.print(f"[yellow]degraded:[/] {error}")


@app.command("sync-feeds")
def sync_feeds() -> None:
    """Preload fresh CISA KEV and FIRST EPSS entries into SQLite cache."""

    async def _run() -> None:
        settings = get_settings()
        database = await _open_database(settings)
        try:
            cache = IntelCache(database.session_factory)
            repository = Repository(database.session_factory)
            kev = KevClient(settings, cache=cache)
            epss = EpssClient(settings, cache=cache)
            try:
                entries = await kev.sync(force=True)
                epss_catalog: dict[str, Any] = {}
                try:
                    epss_catalog = await epss.sync_catalog()
                except Exception as exc:  # noqa: BLE001 - local preload still works
                    err_console.print(
                        f"[yellow]EPSS catalog unavailable:[/] {type(exc).__name__}: {exc}"
                    )
                cve_ids = await repository.list_cve_ids()
                local_scores = await epss.fetch_scores(cve_ids, force=True) if cve_ids else {}
                await cache.set_json(
                    "feeds:last_sync",
                    {
                        "kev_entries": len(entries),
                        "epss_catalog_entries": epss_catalog.get("entries", 0),
                        "epss_local_scores": len(local_scores),
                        "cve_ids": len(cve_ids),
                    },
                    86_400,
                )
            finally:
                await kev.close()
                await epss.close()
        finally:
            await database.dispose()
        console.print(
            f"[green]Feeds synchronized:[/] KEV {len(entries)} · "
            f"EPSS catalog {epss_catalog.get('entries', 0)} · "
            f"local CVE scores {len(local_scores)} / {len(cve_ids)}"
        )

    asyncio.run(_run())


@app.command()
def report(
    scan_id: str = typer.Argument(..., help="Scan ID"),
    format: str = typer.Option("markdown", "--format", "-f", help="markdown|md|json|html"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Write report to file."),
) -> None:
    """Render a Markdown, JSON or autonomous HTML report."""

    async def _run() -> None:
        settings = get_settings()
        database = await _open_database(settings)
        try:
            repository = Repository(database.session_factory)
            generator = ReportGenerator(repository)
            try:
                if out is not None:
                    path = await generator.save(scan_id, format=format, output=out)
                    console.print(f"[green]Report written:[/] {path}")
                    return
                content = await generator.render(scan_id, format=format)
            except ValueError as exc:
                err_console.print(f"[red]{exc}[/]")
                raise typer.Exit(1) from exc
        finally:
            await database.dispose()
        if format.lower() in {"json", "html", "htm"}:
            console.print(content, markup=False, highlight=False)
        else:
            console.print(Markdown(content))

    asyncio.run(_run())


@app.command("export-graph")
def export_graph_command(
    scan_id: str = typer.Argument(..., help="Scan ID"),
    format: str = typer.Option(
        "cytoscape", "--format", "-f", help="cytoscape|json|graphml"
    ),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Output file."),
) -> None:
    """Export the Domain→Subdomain→IP→Service→CPE→CVE graph."""

    normalized_format = format.lower().strip()
    if normalized_format not in {"cytoscape", "json", "graphml"}:
        raise typer.BadParameter("format must be cytoscape, json or graphml")

    async def _run() -> None:
        settings = get_settings()
        database = await _open_database(settings)
        try:
            repository = Repository(database.session_factory)
            assets = await repository.get_scan_assets(scan_id)
            vulnerabilities = await repository.get_scan_vulnerabilities(scan_id)
            if assets is None or vulnerabilities is None:
                err_console.print(f"[red]Scan not found: {scan_id}[/]")
                raise typer.Exit(1)
            graph = build_asset_graph(
                assets["scan"]["target"],
                assets["subdomains"],
                vulnerabilities["items"],
                ips=assets.get("ips") or [],
            )
            payload = export_graph(graph, format=normalized_format, output=out)
            if out is not None:
                summary = graph_summary(graph)
                console.print(
                    f"[green]Graph written:[/] {out} · "
                    f"{summary.get('domain', 0)} domain(s), "
                    f"{summary.get('subdomain', 0)} subdomain(s), "
                    f"{summary.get('cve', 0)} CVE(s), {summary.get('edges', 0)} edges"
                )
            elif normalized_format == "graphml":
                console.print(str(payload), markup=False, highlight=False)
            else:
                console.print(
                    json.dumps(payload, ensure_ascii=False, indent=2),
                    markup=False,
                    highlight=False,
                )
        finally:
            await database.dispose()

    asyncio.run(_run())


@app.command()
def diff(scan_id: str = typer.Argument(..., help="Scan ID")) -> None:
    """Show asset and CVE changes versus the previous scan of the same target."""

    async def _run() -> None:
        settings = get_settings()
        database = await _open_database(settings)
        try:
            repository = Repository(database.session_factory)
            result = await repository.scan_diff(scan_id)
        finally:
            await database.dispose()
        if result is None:
            err_console.print(f"[red]Scan not found: {scan_id}[/]")
            raise typer.Exit(1)
        if not result.get("previous_scan_id"):
            console.print("[dim]No previous completed scan for this target.[/]")
        if not result.get("has_changes"):
            console.print("[green]No changes detected.[/]")
            return
        table = Table(title=f"Diff · {result.get('target')}")
        table.add_column("Category", style="bold")
        table.add_column("Added", style="green")
        table.add_column("Removed", style="red")
        added = result.get("added") or {}
        removed = result.get("removed") or {}
        labels = {
            "subdomains": "Subdomains",
            "ips": "IP addresses",
            "ports": "Open ports",
            "technologies": "Technologies",
            "cves": "CVEs",
        }
        for key in ("subdomains", "ips", "ports", "technologies", "cves"):
            plus = ", ".join(str(item) for item in added.get(key) or []) or "—"
            minus = ", ".join(str(item) for item in removed.get(key) or []) or "—"
            table.add_row(labels[key], plus[:1200], minus[:1200])
        console.print(table)
        console.print(
            f"[dim]Previous scan: {result.get('previous_scan_id') or 'none'} · "
            f"total changes: {(result.get('summary') or {}).get('total_changes', 0)}[/]"
        )

    asyncio.run(_run())


@app.command()
def forecast(scan_id: str = typer.Argument(..., help="Scan ID")) -> None:
    """Correlate dependencies and produce an AI attack-surface forecast."""

    async def _run() -> dict[str, Any]:
        settings = get_settings()
        _configure_logging(settings)
        database = await _open_database(settings)
        forecaster: RiskForecaster | None = None
        try:
            repository = Repository(database.session_factory)
            scan = await repository.get_scan(scan_id)
            if scan is None:
                raise ValueError(f"scan not found: {scan_id}")
            if scan.get("status") != "completed":
                raise ValueError(
                    f"forecast requires a completed scan (status: {scan.get('status')})"
                )
            console.print(
                f"[cyan]Dependency forecast:[/] {scan.get('target')} · "
                f"model {settings.llm_model} · language {settings.llm_report_language}"
            )
            forecaster = RiskForecaster(settings, repository=repository)
            return await forecaster.run(scan_id)
        finally:
            if forecaster is not None:
                await forecaster.close()
            await database.dispose()

    try:
        result = asyncio.run(_run())
    except (ValueError, ForecastError) as exc:
        err_console.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc

    overall = result.get("overall_forecast") or {}
    summary = str(overall.get("summary") or "")
    if summary:
        console.print(
            Panel(
                f"[bold]{overall.get('threat_level', 'unknown')}[/]\n{summary}",
                title="AI Surface Forecast",
                border_style="magenta",
            )
        )
    trends = Table(title="Trend forecast", expand=True)
    trends.add_column("Horizon")
    trends.add_column("Direction")
    trends.add_column("Probability", justify="right")
    trends.add_column("Summary", overflow="fold")
    for key, label in (("trend_30d", "30 days"), ("trend_90d", "90 days")):
        trend = overall.get(key) or {}
        trends.add_row(
            label,
            str(trend.get("direction") or "stable"),
            f"{int(trend.get('probability') or 0)}%",
            str(trend.get("summary") or ""),
        )
    console.print(trends)

    paths = result.get("attack_paths") or []
    paths_table = Table(title="Forecasted attack paths", expand=True)
    paths_table.add_column("ID", style="bold cyan", no_wrap=True)
    paths_table.add_column("Probability", justify="right")
    paths_table.add_column("Impact", justify="right")
    paths_table.add_column("Scenario", overflow="fold")
    paths_table.add_column("Nodes", overflow="fold")
    for path in paths:
        paths_table.add_row(
            str(path.get("id") or "—"),
            f"{int(path.get('probability') or 0)}%",
            f"{float(path.get('impact_score') or 0):.1f}",
            str(path.get("title") or ""),
            " → ".join(str(node) for node in path.get("node_ids") or []),
        )
    console.print(paths_table)

    choke_points = result.get("choke_points_analysis") or []
    if choke_points:
        choke_table = Table(title="Choke points", expand=True)
        choke_table.add_column("Node", style="bold magenta", no_wrap=True)
        choke_table.add_column("Risk", justify="right")
        choke_table.add_column("Priority", justify="right")
        choke_table.add_column("Cascade impact", overflow="fold")
        choke_table.add_column("Break chain", overflow="fold")
        for point in choke_points:
            choke_table.add_row(
                str(point.get("node_id") or "—"),
                f"{float(point.get('risk_score') or 0):.1f}",
                str(point.get("priority") or "—"),
                str(point.get("cascade_impact") or ""),
                " ".join(str(item) for item in point.get("break_chain_steps") or []),
            )
        console.print(choke_table)
    if result.get("fallback"):
        console.print(
            "[yellow]LLM unavailable; deterministic defensive fallback was persisted.[/]"
        )


@app.command()
def ai(scan_id: str = typer.Argument(..., help="Scan ID")) -> None:
    """Run (or re-run) the AI Oracle for a completed scan."""

    async def _run() -> None:
        from twilight.ai.oracle import AIOracle

        settings = get_settings()
        _configure_logging(settings)
        database = await _open_database(settings)
        try:
            repository = Repository(database.session_factory)
            scan = await repository.get_scan(scan_id)
            if scan is None:
                err_console.print(f"[red]Scan not found: {scan_id}[/]")
                raise typer.Exit(1)
            if scan.get("status") != "completed":
                err_console.print(
                    f"[red]AI triage requires a completed scan[/] "
                    f"(current status: {scan.get('status')})"
                )
                raise typer.Exit(1)
            console.print(
                f"[cyan]AI triage:[/] {scan.get('target')} · model {settings.llm_model} · "
                f"language {settings.llm_report_language}"
            )
            oracle = AIOracle(settings, repository=repository)
            try:
                report = await oracle.run(scan_id)
            finally:
                await oracle.close()
        finally:
            await database.dispose()
        if report.get("status") != "completed":
            err_console.print(
                Panel(
                    str(report.get("error") or "AI report failed"),
                    title="AI triage failed",
                    border_style="red",
                )
            )
            raise typer.Exit(1)
        if report.get("executive_summary"):
            console.print(
                Panel(report["executive_summary"], title="Executive Summary", border_style="cyan")
            )
        triage = report.get("triage") or []
        if triage:
            table = Table(title="AI Triage")
            table.add_column("CVE", style="bold")
            table.add_column("Verdict")
            table.add_column("Applicable")
            table.add_column("Confidence", justify="right")
            table.add_column("Reasoning")
            for entry in triage:
                table.add_row(
                    str(entry.get("cve_id")),
                    str(entry.get("verdict")),
                    str(entry.get("applicable")),
                    str(entry.get("confidence")),
                    str(entry.get("reasoning") or "")[:300],
                )
            console.print(table)
        if report.get("remediation_plan"):
            console.print(
                Panel(report["remediation_plan"], title="Remediation Plan", border_style="green")
            )

    asyncio.run(_run())


@app.command()
def serve(
    host: Optional[str] = typer.Option(None, "--host", help="Bind address."),
    port: Optional[int] = typer.Option(None, "--port", help="Bind port."),
    reload: bool = typer.Option(
        False, "--reload", is_flag=True, help="Uvicorn auto-reload (development)."
    ),
) -> None:
    """Start the FastAPI server and dashboard."""

    import uvicorn

    settings = get_settings()
    bind_host = host or settings.api_host
    bind_port = port or settings.api_port
    console.print(
        f"[cyan]Twilight Eye[/] → http://{bind_host}:{bind_port}  "
        f"[dim](API docs: /docs)[/]"
    )
    uvicorn.run(
        "twilight.api.app:create_app",
        factory=True,
        host=bind_host,
        port=bind_port,
        reload=reload,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":  # pragma: no cover
    app()
