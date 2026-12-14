"""Markdown and JSON report generation from persisted scan facts."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from twilight import __version__
from twilight.core.repository import Repository
from twilight.intel.cve_lookup import build_remediation_matrix


def _md(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _badge(value: Any) -> str:
    if value is True:
        return "**KEV**"
    if value in (False, None):
        return "—"
    return str(value)


def _format_epss(value: Any) -> str:
    try:
        return f"{float(value) * 100:.1f}%"
    except (TypeError, ValueError):
        return "—"


def _format_score(value: Any) -> str:
    try:
        return f"{float(value):.1f}"
    except (TypeError, ValueError):
        return "—"


def _h(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _severity_class(value: Any) -> str:
    severity = str(value or "none").lower()
    return severity if severity in {"critical", "high", "medium", "low"} else "none"


def _triage_label(value: Any) -> str:
    return str(value or "open").replace("_", " ").upper()


def _affected_text(item: Mapping[str, Any]) -> str:
    values: list[str] = []
    for affected in item.get("affected") or []:
        if not isinstance(affected, Mapping):
            continue
        label = " ".join(
            str(affected.get(key) or "").strip()
            for key in ("technology", "version")
        ).strip()
        if not label:
            label = str(affected.get("package") or affected.get("cpe") or "").strip()
        if label:
            values.append(label)
    return "; ".join(list(dict.fromkeys(values))[:2]) or "—"


def _posture_rows(posture: Mapping[str, Any]) -> list[tuple[str, str]]:
    headers = posture.get("headers") or {}
    tls = posture.get("tls") or {}
    email = posture.get("email") or {}
    web = posture.get("web") or {}
    security_txt = web.get("security_txt") or {}
    dangling = (posture.get("dns") or {}).get("dangling_cnames") or []
    missing = headers.get("missing") or []
    return [
        ("Posture score", f"{posture.get('score', '—')} / 100"),
        ("Missing security headers", ", ".join(str(item) for item in missing) or "none"),
        ("TLS certificates expiring <30d", str(len(tls.get("expiring_soon") or []))),
        ("Expired TLS certificates", str(len(tls.get("expired") or []))),
        ("Weak TLS protocols", str(len(tls.get("weak_protocols") or []))),
        ("SPF", "present" if email.get("spf_present") else "missing"),
        ("DMARC", f"{email.get('dmarc_policy') or 'none'} ({'present' if email.get('dmarc_present') else 'missing'})"),
        ("CAA", "present" if email.get("caa_present") else "missing"),
        ("security.txt", "present" if security_txt.get("present") else "missing"),
        ("Dangling CNAME candidates", str(len(dangling))),
    ]


def render_html(context: Mapping[str, Any]) -> str:
    scan = context.get("scan") or {}
    assets = context.get("assets") or {}
    vulns = context.get("vulnerabilities") or {}
    ai = context.get("ai") or {}
    items = list(vulns.get("items") or [])
    stats = vulns.get("stats") or {}
    posture = context.get("posture") or (assets.get("osint") or {}).get("posture") or {}
    remediation = context.get("remediation") or build_remediation_matrix(items)
    target = scan.get("target", "unknown")
    counts = assets.get("counts") or {}
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    if ai.get("status") == "completed" and ai.get("executive_summary"):
        summary = str(ai["executive_summary"])
    else:
        summary = (
            f"Twilight Eye inventoried {counts.get('subdomains', 0)} subdomains, "
            f"{counts.get('services', 0)} services and {counts.get('technologies', 0)} "
            f"technologies for {target}. Confirmed CVEs: {stats.get('active_total', stats.get('total', 0))}, "
            f"including {stats.get('kev', 0)} CISA KEV entries. Maximum active TRI: "
            f"{_format_score(stats.get('max_tri'))}/10. Posture findings: "
            f"{(posture.get('stats') or {}).get('total', 0)}."
        )

    vuln_rows = "".join(
        f"<tr><td class=\"mono\">{_h(item.get('cve_id'))}</td>"
        f"<td><span class=\"badge {_severity_class(item.get('severity'))}\">{_h(str(item.get('severity') or 'none').upper())}</span></td>"
        f"<td class=\"num\">{_format_score(item.get('cvss_score'))}</td>"
        f"<td class=\"num\">{_format_epss(item.get('epss'))}</td>"
        f"<td>{'YES' if item.get('kev') else '—'}</td>"
        f"<td class=\"num\">{_format_score(item.get('tri'))}</td>"
        f"<td>{_h(_triage_label(item.get('triage_status')))}</td>"
        f"<td>{_h('; '.join(str(value) for value in (item.get('cwe') or [])) or '—')}</td>"
        f"<td>{_h('; '.join(str(value) for value in (item.get('patched_versions') or [])) or '—')}</td>"
        f"<td>{_h(_affected_text(item))}</td></tr>"
        for item in items
    )
    posture_rows = "".join(
        f"<tr><th>{_h(label)}</th><td>{_h(value)}</td></tr>"
        for label, value in _posture_rows(posture)
    ) if posture else "<tr><td colspan=\"2\">No posture audit stored for this scan.</td></tr>"
    remediation_rows = "".join(
        f"<tr><td>{_h(item.get('product'))}</td>"
        f"<td class=\"mono\">{_h(item.get('recommended_version') or 'advisory required')}</td>"
        f"<td class=\"num\">{_h(item.get('tri_reduction', 0))}</td>"
        f"<td class=\"num\">{_h(item.get('cve_count', 0))}</td></tr>"
        for item in remediation[:8]
    ) or "<tr><td colspan=\"4\">No remediation matrix is available.</td></tr>"
    finding_rows = "".join(
        f"<li><b>{_h(finding.get('title'))}</b> · {_h(str(finding.get('severity') or '').upper())}"
        f"<br><span>{_h(finding.get('detail'))}</span></li>"
        for finding in (posture.get("findings") or [])[:20]
    ) or "<li>No posture findings.</li>"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Twilight Eye · {_h(target)}</title>
<style>
:root {{ --paper:#eaeaea; --panel:#f3f3f3; --card:#ffffff; --ink:#141414; --muted:#707076; --line:#c6c6cc; --magenta:#e91e63; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--paper); color:var(--ink); font:12px/1.55 "JetBrains Mono", "Space Mono", ui-monospace, monospace; }}
main {{ max-width:1180px; margin:0 auto; padding:24px; }}
header {{ display:flex; justify-content:space-between; gap:16px; align-items:flex-end; border-bottom:2px solid var(--ink); padding-bottom:14px; margin-bottom:16px; }}
h1 {{ margin:4px 0 0; font-size:28px; letter-spacing:-.04em; }}
h2 {{ margin:22px 0 8px; font-size:14px; letter-spacing:.08em; text-transform:uppercase; border-left:4px solid var(--magenta); padding-left:8px; }}
.kicker {{ color:var(--magenta); font-size:10px; letter-spacing:.16em; font-weight:700; }}
.meta {{ color:var(--muted); font-size:10px; text-align:right; }}
.grid {{ display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:8px; }}
.card {{ background:var(--card); border:1px solid var(--ink); padding:10px; }}
.card b {{ display:block; font-size:20px; }}
.label {{ color:var(--muted); font-size:9px; letter-spacing:.1em; text-transform:uppercase; }}
.summary {{ background:var(--card); border:1px solid var(--ink); border-left:4px solid var(--magenta); padding:12px; white-space:pre-wrap; }}
table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--ink); }}
th, td {{ border:1px solid var(--line); padding:6px 7px; text-align:left; vertical-align:top; }}
th {{ background:var(--panel); font-size:9px; letter-spacing:.06em; text-transform:uppercase; }}
.num {{ text-align:right; white-space:nowrap; }}
.mono {{ font-family:inherit; font-weight:700; white-space:nowrap; }}
.badge {{ display:inline-block; border:1px solid var(--ink); padding:1px 5px; font-size:9px; font-weight:700; }}
.badge.critical {{ background:var(--magenta); color:#fff; }}
.badge.high {{ background:#ff2e93; color:#fff; }}
.badge.medium {{ background:#f8bbd0; }}
.badge.low {{ background:#f3f3f3; }}
.note {{ color:var(--muted); font-size:10px; margin-top:8px; }}
ul {{ background:var(--card); border:1px solid var(--ink); margin:0; padding:10px 10px 10px 26px; }}
li {{ margin:0 0 8px; }}
li span {{ color:var(--muted); }}
footer {{ margin-top:24px; border-top:1px solid var(--line); padding-top:10px; color:var(--muted); font-size:10px; }}
@media (max-width:760px) {{ .grid {{ grid-template-columns:repeat(2,minmax(0,1fr)); }} header {{ display:block; }} .meta {{ text-align:left; margin-top:8px; }} main {{ padding:12px; }} }}
</style>
</head>
<body><main>
<header><div><div class="kicker">TWILIGHT EYE · VULNERABILITY &amp; POSTURE REPORT</div><h1>{_h(target)}</h1></div><div class="meta">Scan <b>{_h(scan.get('id'))}</b><br>{_h(scan.get('status'))} · {_h(scan.get('exposure'))}<br>{_h(scan.get('finished_at') or scan.get('created_at'))}</div></header>
<div class="summary">{_h(summary)}</div>
<h2>Risk Overview</h2>
<div class="grid">
<div class="card"><span class="label">Active CVEs</span><b>{_h(stats.get('active_total', stats.get('total', 0)))}</b><span class="label">of {_h(stats.get('total', 0))} total</span></div>
<div class="card"><span class="label">CISA KEV</span><b>{_h(stats.get('kev', 0))}</b><span class="label">known exploited</span></div>
<div class="card"><span class="label">Max TRI</span><b>{_h(_format_score(stats.get('max_tri')))}</b><span class="label">average {_h(_format_score(stats.get('avg_tri')))}</span></div>
<div class="card"><span class="label">Posture Score</span><b>{_h(posture.get('score', '—'))}</b><span class="label">100 = clean</span></div>
</div>
<h2>Vulnerabilities</h2>
<table><thead><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>TRI</th><th>Triage</th><th>CWE</th><th>Patched versions</th><th>Affected</th></tr></thead><tbody>{vuln_rows or '<tr><td colspan="10">No confirmed vulnerabilities.</td></tr>'}</tbody></table>
<h2>Configuration &amp; Posture Audit</h2>
<table><tbody>{posture_rows}</tbody></table>
<h2>Posture Findings</h2>
<ul>{finding_rows}</ul>
<h2>Top Remediation Actions</h2>
<table><thead><tr><th>Product</th><th>Recommended version</th><th>TRI reduction</th><th>CVEs</th></tr></thead><tbody>{remediation_rows}</tbody></table>
<p class="note">Defensive report. Findings are based on passive Certificate Transparency, DNS, non-invasive HTTP/TLS metadata and authoritative NVD/KEV/EPSS records. No exploitation was attempted.</p>
<footer>Generated by Twilight Eye {_h(__version__)} on {_h(generated)} · Autonomous HTML report, no external assets.</footer>
</main></body></html>"""


def render_markdown(context: Mapping[str, Any]) -> str:
    scan = context.get("scan") or {}
    assets = context.get("assets") or {}
    vulns = context.get("vulnerabilities") or {}
    ai = context.get("ai")
    diff = context.get("diff") or {}
    items: list[Mapping[str, Any]] = list(vulns.get("items") or [])
    stats = vulns.get("stats") or {}
    subdomains = list(assets.get("subdomains") or [])
    target = scan.get("target", "unknown")

    lines: list[str] = []
    lines.append(f"# 🌘 Twilight Eye — Security Report: {target}")
    lines.append("")
    lines.append(
        f"**Scan ID:** `{scan.get('id', '')}` · **Status:** {scan.get('status', '')} · "
        f"**Exposure:** {scan.get('exposure', 'external')}"
    )
    lines.append("")
    lines.append(
        f"**Created:** {scan.get('created_at') or '—'} · "
        f"**Finished:** {scan.get('finished_at') or '—'}"
    )
    lines.append("")
    lines.append("> Defensive EASM report. Findings are based on passive Certificate "
                 "Transparency, DNS, non-invasive HTTP/TLS metadata and authoritative "
                 "NVD/KEV/EPSS data. No exploitation was attempted.")
    lines.append("")

    lines.append("## Executive Summary")
    lines.append("")
    if ai and ai.get("status") == "completed" and ai.get("executive_summary"):
        lines.append(str(ai["executive_summary"]))
    else:
        counts = assets.get("counts") or {}
        lines.append(
            f"Twilight Eye inventoried **{counts.get('subdomains', len(subdomains))}** "
            f"subdomains, **{counts.get('services', 0)}** services and "
            f"**{counts.get('technologies', 0)}** technologies for **{target}**. "
            f"Confirmed CVEs: **{stats.get('total', 0)}**, including "
            f"**{stats.get('kev', 0)}** CISA KEV entries. Maximum TRI: "
            f"**{_format_score(stats.get('max_tri'))}/10**."
        )
    lines.append("")

    lines.append("## Risk Overview")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("|---|---:|")
    lines.append(f"| Confirmed CVEs | {stats.get('total', 0)} |")
    lines.append(f"| Critical (TRI ≥ 9) | {stats.get('critical', 0)} |")
    lines.append(f"| High (TRI ≥ 7) | {stats.get('high', 0)} |")
    lines.append(f"| Medium (TRI ≥ 4) | {stats.get('medium', 0)} |")
    lines.append(f"| Low (TRI > 0) | {stats.get('low', 0)} |")
    lines.append(f"| CISA KEV | {stats.get('kev', 0)} |")
    lines.append(f"| Max TRI | {_format_score(stats.get('max_tri'))} / 10 |")
    lines.append("")

    lines.append("## Asset Inventory")
    lines.append("")
    lines.append(f"- Subdomains: **{len(subdomains)}**")
    lines.append(f"- Resolved IPs: **{len(assets.get('ips') or [])}**")
    lines.append("")
    lines.append("| Subdomain | IP addresses | Resolved | Wildcard | Open services | Technologies |")
    lines.append("|---|---|:---:|:---:|---:|---|")
    for subdomain in subdomains:
        services = subdomain.get("services") or []
        tech_names = sorted(
            {
                str(tech.get("name"))
                for service in services
                for tech in service.get("technologies") or []
            }
        )
        dns = subdomain.get("dns") or {}
        addresses = [
            str(address)
            for record_type in ("A", "AAAA")
            for address in dns.get(record_type) or []
        ]
        lines.append(
            f"| {_md(subdomain.get('name'))} | {_md(', '.join(addresses)) or '—'} | "
            f"{'yes' if subdomain.get('resolved') else 'no'} | "
            f"{'yes' if subdomain.get('wildcard') else 'no'} | {len(services)} | "
            f"{_md(', '.join(tech_names)) or '—'} |"
        )
    lines.append("")

    if any(subdomain.get("services") for subdomain in subdomains):
        lines.append("### Services")
        lines.append("")
        lines.append("| Host | Port | Status | Server | Title | TLS |")
        lines.append("|---|---:|---:|---|---|---|")
        for subdomain in subdomains:
            for service in subdomain.get("services") or []:
                tls = service.get("tls") or {}
                cert = tls.get("certificate") or {}
                tls_text = "—"
                if tls.get("enabled"):
                    tls_text = f"{tls.get('version') or 'TLS'}; {cert.get('days_remaining', '?')}d left"
                lines.append(
                    f"| {_md(service.get('url') or subdomain.get('name'))} | "
                    f"{service.get('port')} | {service.get('status_code') or '—'} | "
                    f"{_md(service.get('server')) or '—'} | "
                    f"{_md(service.get('title')) or '—'} | {_md(tls_text)} |"
                )
        lines.append("")

    lines.append("## Confirmed Vulnerabilities")
    lines.append("")
    if not items:
        lines.append("No confirmed CVEs matched the observed technologies and versions.")
        lines.append("")
    else:
        lines.append(
            "| CVE | CVSS | EPSS | KEV | TRI | Triage | Severity | Affected technology |"
        )
        lines.append("|---|---:|---:|:---:|---:|---|---|---|")
        for item in items:
            affected = item.get("affected") or []
            tech = "; ".join(
                f"{row.get('technology')} {row.get('version') or ''}".strip()
                for row in affected[:3]
            )
            lines.append(
                f"| [{item.get('cve_id')}](https://nvd.nist.gov/vuln/detail/{item.get('cve_id')}) | "
                f"{_format_score(item.get('cvss_score'))} | {_format_epss(item.get('epss'))} | "
                f"{_badge(item.get('kev'))} | {_format_score(item.get('tri'))} | "
                f"{_md(_triage_label(item.get('triage_status')))} | "
                f"{_md(item.get('severity'))} | {_md(tech) or '—'} |"
            )
        lines.append("")

        for item in items:
            lines.append(f"### {item.get('cve_id')} — {_md(item.get('severity', '')).upper()}")
            lines.append("")
            if item.get("kev"):
                lines.append(
                    f"**CISA KEV:** confirmed exploitation in the wild. "
                    f"Due date: **{item.get('kev_due_date') or 'n/a'}**."
                )
                if item.get("kev_required_action"):
                    lines.append("")
                    lines.append(f"**Required action:** {item.get('kev_required_action')}")
                lines.append("")
            lines.append(str(item.get("description") or "No description available."))
            lines.append("")
            lines.append(
                f"- CVSS: **{_format_score(item.get('cvss_score'))}** "
                f"({item.get('cvss_severity') or 'n/a'}) · "
                f"EPSS: **{_format_epss(item.get('epss'))}** · "
                f"TRI: **{_format_score(item.get('tri'))}/10**"
            )
            if item.get("cwe"):
                lines.append(f"- Weakness: {', '.join(str(value) for value in item['cwe'])}")
            for affected in item.get("affected") or []:
                lines.append(
                    f"- Asset: `{affected.get('subdomain')}:{affected.get('port')}` · "
                    f"{affected.get('technology')} {affected.get('version') or ''} · "
                    f"CPE `{affected.get('cpe')}`"
                )
            evidence = item.get("match_evidence") or []
            if evidence:
                lines.append("- NVD match evidence:")
                for match in evidence[:3]:
                    bounds = _format_range(match)
                    lines.append(f"  - `{match.get('criteria')}` {bounds}".rstrip())
            if item.get("ai_verdict"):
                lines.append(
                    f"- AI triage: **{item.get('ai_verdict')}** "
                    f"(confidence {item.get('ai_confidence')}) — "
                    f"{item.get('ai_reasoning') or ''}"
                )
                if item.get("ai_recommendation"):
                    lines.append(f"- AI recommendation: {item.get('ai_recommendation')}")
            lines.append("")

    if ai and ai.get("status") == "completed":
        lines.append("## AI Triage")
        lines.append("")
        triage = ai.get("triage") or []
        if triage:
            lines.append("| CVE | Verdict | Applicable | Confidence | Reasoning |")
            lines.append("|---|---|:---:|---:|---|")
            for entry in triage:
                lines.append(
                    f"| {_md(entry.get('cve_id'))} | {_md(entry.get('verdict'))} | "
                    f"{entry.get('applicable') if entry.get('applicable') is not None else '—'} | "
                    f"{_md(entry.get('confidence'))} | {_md(entry.get('reasoning'))} |"
                )
            lines.append("")
        if ai.get("remediation_plan"):
            lines.append("## Remediation Plan")
            lines.append("")
            lines.append(str(ai["remediation_plan"]))
            lines.append("")
    elif ai and ai.get("status") == "failed":
        lines.append("## AI Triage")
        lines.append("")
        lines.append(f"AI triage failed: {ai.get('error') or 'unknown error'}")
        lines.append("")

    if diff:
        lines.append("## Changes Since Previous Scan")
        lines.append("")
        summary = diff.get("summary") or {}
        if not diff.get("has_changes"):
            lines.append("No changes detected." if diff.get("previous_scan_id") else "No previous scan.")
        else:
            lines.append(
                f"Total changes: **{summary.get('total_changes', 0)}**. "
                f"Added subdomains: {summary.get('added_subdomains', 0)}; "
                f"removed: {summary.get('removed_subdomains', 0)}; "
                f"new CVEs: {summary.get('added_cves', 0)}; "
                f"resolved CVEs: {summary.get('removed_cves', 0)}."
            )
            added = diff.get("added") or {}
            removed = diff.get("removed") or {}
            for label, values in (
                ("New subdomains", added.get("subdomains")),
                ("Removed subdomains", removed.get("subdomains")),
                ("New CVEs", added.get("cves")),
                ("Resolved CVEs", removed.get("cves")),
            ):
                if values:
                    lines.append(f"- {label}: {', '.join(str(value) for value in values[:100])}")
        lines.append("")

    lines.append("## Methodology")
    lines.append("")
    lines.append(
        "Confirmed findings only. NVD 2.0 CPE criteria are matched against observed versions "
        "with `packaging.version` range checks; KEV membership and EPSS scores are attached "
        "from the official public feeds. TRI = 10 × (0.45·CVSSₙ + 0.25·EPSSₙ + 0.30·KEV) × "
        "exposure, with a KEV floor of 8.0. Severity bands: ≥9 critical, ≥7 high, ≥4 medium, "
        ">0 low."
    )
    lines.append("")
    lines.append(
        f"_Generated by Twilight Eye {__version__} on "
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}._"
    )
    lines.append("")
    return "\n".join(lines)


def _format_range(match: Mapping[str, Any]) -> str:
    parts = []
    if match.get("version_start_including"):
        parts.append(f">= {match['version_start_including']}")
    if match.get("version_start_excluding"):
        parts.append(f"> {match['version_start_excluding']}")
    if match.get("version_end_including"):
        parts.append(f"<= {match['version_end_including']}")
    if match.get("version_end_excluding"):
        parts.append(f"< {match['version_end_excluding']}")
    return f"(version {', '.join(parts)})" if parts else ""


def render_json(context: Mapping[str, Any]) -> str:
    payload = {
        "generator": {"name": "Twilight Eye", "version": __version__},
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        **dict(context),
    }
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)


class ReportGenerator:
    def __init__(self, repository: Repository) -> None:
        self.repository = repository

    async def context(self, scan_id: str) -> dict[str, Any]:
        context = await self.repository.get_report_context(scan_id)
        if context is None:
            raise ValueError(f"scan not found: {scan_id}")
        return context

    async def markdown(self, scan_id: str) -> str:
        return render_markdown(await self.context(scan_id))

    async def json(self, scan_id: str) -> str:
        return render_json(await self.context(scan_id))

    async def html(self, scan_id: str) -> str:
        return render_html(await self.context(scan_id))

    async def render(self, scan_id: str, format: str = "markdown") -> str:
        normalized = format.lower()
        if normalized in {"md", "markdown"}:
            return await self.markdown(scan_id)
        if normalized == "json":
            return await self.json(scan_id)
        if normalized in {"html", "htm"}:
            return await self.html(scan_id)
        raise ValueError(f"unsupported report format: {format}")

    async def save(self, scan_id: str, format: str = "markdown", output: str | Path | None = None) -> Path:
        content = await self.render(scan_id, format)
        extension = (
            "md"
            if format.lower() in {"md", "markdown"}
            else "html"
            if format.lower() in {"html", "htm"}
            else "json"
        )
        if output is None:
            output = f"twilight-{scan_id}.{extension}"
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path


async def generate_report(
    scan_id: str,
    repository: Repository,
    *,
    format: str = "markdown",
) -> str:
    return await ReportGenerator(repository).render(scan_id, format)


__all__ = [
    "ReportGenerator",
    "generate_report",
    "render_html",
    "render_json",
    "render_markdown",
]
