"""Dependency lockfile parsing and SBOM vulnerability correlation."""

from __future__ import annotations

import asyncio
import json
import logging
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import unquote

from packaging.requirements import InvalidRequirement, Requirement

from twilight.core.config import Settings, get_settings
from twilight.core.risk import compute_tri, severity_for
from twilight.intel.cache import IntelCache
from twilight.intel.cve_lookup import build_remediation_matrix
from twilight.intel.epss import EpssClient
from twilight.intel.ghsa import GHSAAVulnerability, GhsaClient
from twilight.intel.kev import KevClient
from twilight.intel.osv import OsvClient, OSVVulnerability

logger = logging.getLogger(__name__)

PURL_ECOSYSTEMS = {
    "pypi": "PyPI",
    "npm": "npm",
    "golang": "Go",
    "cargo": "crates.io",
    "maven": "Maven",
    "nuget": "NuGet",
    "gem": "RubyGems",
    "composer": "Packagist",
}
SEVERITY_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "none": 0.0}


@dataclass(slots=True)
class SbomPackage:
    name: str
    version: str
    ecosystem: str
    source: str = ""
    purl: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "source": self.source,
            "purl": self.purl,
        }


@dataclass(slots=True)
class SbomFinding:
    package: str
    ecosystem: str
    version: str
    vulnerability_id: str
    cve_id: str
    summary: str
    severity: str
    cvss_score: float | None
    epss: float | None
    kev: bool
    tri: float
    patched_versions: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    aliases: list[str] = field(default_factory=list)
    source: str = ""
    sources: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "ecosystem": self.ecosystem,
            "version": self.version,
            "id": self.vulnerability_id,
            "vulnerability_id": self.vulnerability_id,
            "cve_id": self.cve_id,
            "summary": self.summary,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "epss": self.epss,
            "kev": self.kev,
            "tri": self.tri,
            "patched_versions": self.patched_versions,
            "fixed_versions": self.fixed_versions,
            "aliases": self.aliases,
            "source": self.source,
            "sources": self.sources,
            "affected": [
                {
                    "package": self.package,
                    "ecosystem": self.ecosystem,
                    "version": self.version,
                }
            ],
        }


def _decode(content: str | bytes) -> str:
    if isinstance(content, bytes):
        return content.decode("utf-8-sig", errors="replace")
    return str(content or "")


def _package_key(package: SbomPackage) -> tuple[str, str, str]:
    return (
        package.ecosystem.lower(),
        package.name.strip().lower(),
        package.version.strip().lower(),
    )


def _dedupe(packages: Iterable[SbomPackage]) -> list[SbomPackage]:
    result: list[SbomPackage] = []
    seen: set[tuple[str, str, str]] = set()
    for package in packages:
        package.name = package.name.strip()
        package.version = package.version.strip()
        package.ecosystem = package.ecosystem.strip()
        if not package.name or not package.version or not package.ecosystem:
            continue
        key = _package_key(package)
        if key in seen:
            continue
        seen.add(key)
        result.append(package)
    return result


def _parse_requirements(content: str, source: str) -> list[SbomPackage]:
    packages: list[SbomPackage] = []
    logical = content.replace("\\\r\n", " ").replace("\\\n", " ")
    for raw in logical.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "http://", "https://", "git+", "file:")):
            continue
        try:
            requirement = Requirement(line)
        except InvalidRequirement:
            continue
        versions = [
            spec.version for spec in requirement.specifier if spec.operator in {"==", "==="}
        ]
        if not versions:
            continue
        packages.append(
            SbomPackage(
                name=requirement.name,
                version=versions[0],
                ecosystem="PyPI",
                source=source,
            )
        )
    return packages


def _parse_package_lock(content: str, source: str) -> list[SbomPackage]:
    payload = json.loads(content)
    packages: list[SbomPackage] = []

    def walk_dependencies(dependencies: Any) -> None:
        if not isinstance(dependencies, Mapping):
            return
        for name, value in dependencies.items():
            if not isinstance(value, Mapping):
                continue
            version = str(value.get("version") or "").strip()
            if version:
                packages.append(SbomPackage(str(name), version, "npm", source))
            walk_dependencies(value.get("dependencies"))

    if isinstance(payload, Mapping) and isinstance(payload.get("packages"), Mapping):
        for path, value in payload["packages"].items():
            if not isinstance(value, Mapping) or not path:
                continue
            name = str(value.get("name") or "").strip()
            if not name:
                name = str(path).split("node_modules/")[-1].strip("/")
            version = str(value.get("version") or "").strip()
            if name and version:
                packages.append(SbomPackage(name, version, "npm", source))
    if isinstance(payload, Mapping):
        walk_dependencies(payload.get("dependencies"))
    return packages


def _parse_go_mod(content: str, source: str) -> list[SbomPackage]:
    packages: list[SbomPackage] = []
    in_require = False
    for raw in content.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        value = ""
        if line.startswith("require "):
            value = line[len("require ") :].strip()
        elif in_require:
            value = line
        if not value:
            continue
        parts = value.split()
        if len(parts) < 2:
            continue
        module, version = parts[0], parts[1]
        if not version.startswith("v"):
            continue
        packages.append(SbomPackage(module, version, "Go", source))
    return packages


def _parse_cargo_lock(content: str, source: str) -> list[SbomPackage]:
    payload = tomllib.loads(content)
    packages: list[SbomPackage] = []
    for item in payload.get("package") or []:
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or "").strip()
        version = str(item.get("version") or "").strip()
        if name and version:
            packages.append(SbomPackage(name, version, "crates.io", source))
    return packages


def _ecosystem_from_purl(purl: str) -> str:
    value = unquote(str(purl or "")).strip()
    if not value.startswith("pkg:"):
        return ""
    kind = value[4:].split("/", 1)[0].lower()
    return PURL_ECOSYSTEMS.get(kind, "")


def _parse_cyclonedx(content: str, source: str) -> list[SbomPackage]:
    payload = json.loads(content)
    packages: list[SbomPackage] = []

    def walk(components: Any) -> None:
        if not isinstance(components, list):
            return
        for component in components:
            if not isinstance(component, Mapping):
                continue
            name = str(component.get("name") or "").strip()
            version = str(component.get("version") or "").strip()
            purl = str(component.get("purl") or "").strip()
            ecosystem = _ecosystem_from_purl(purl)
            if name and version:
                packages.append(
                    SbomPackage(
                        name=name,
                        version=version,
                        ecosystem=ecosystem or "generic",
                        source=source,
                        purl=purl,
                    )
                )
            walk(component.get("components"))

    if isinstance(payload, Mapping):
        walk(payload.get("components"))
    return packages


def parse_dependency_file(filename: str, content: str | bytes) -> list[SbomPackage]:
    """Parse a supported lockfile and return exact package versions."""

    try:
        return _parse_dependency_file(filename, content)
    except (ValueError, TypeError, KeyError, tomllib.TOMLDecodeError):
        logger.debug("unable to parse dependency file %s", filename, exc_info=True)
        return []


def _parse_dependency_file(filename: str, content: str | bytes) -> list[SbomPackage]:
    text = _decode(content)
    name = Path(str(filename or "")).name.lower()
    stripped = text.lstrip()
    if name.endswith("requirements.txt") or name.endswith(".txt"):
        return _dedupe(_parse_requirements(text, filename))
    if name == "go.mod" or (stripped.startswith("module ") and "require" in text):
        return _dedupe(_parse_go_mod(text, filename))
    if name == "cargo.lock" or stripped.startswith("[[package]]"):
        return _dedupe(_parse_cargo_lock(text, filename))
    if stripped.startswith("{"):
        try:
            payload = json.loads(text)
        except ValueError:
            return []
        if isinstance(payload, Mapping) and (
            payload.get("bomFormat") == "CycloneDX" or payload.get("components")
        ):
            return _dedupe(_parse_cyclonedx(text, filename))
        if name.endswith(".json") or isinstance(payload, Mapping):
            if "packages" in payload or "dependencies" in payload:
                return _dedupe(_parse_package_lock(text, filename))
    return []


def _merge_entry(target: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    if not target:
        return dict(incoming)
    target["aliases"] = sorted(
        set(target.get("aliases") or []) | set(incoming.get("aliases") or [])
    )
    target["sources"] = sorted(
        set(target.get("sources") or []) | set(incoming.get("sources") or [])
    )
    for key in ("patched_versions", "fixed_versions"):
        target[key] = list(
            dict.fromkeys([*(target.get(key) or []), *(incoming.get(key) or [])])
        )
    if not target.get("summary") and incoming.get("summary"):
        target["summary"] = incoming["summary"]
    if target.get("cvss_score") is None and incoming.get("cvss_score") is not None:
        target["cvss_score"] = incoming["cvss_score"]
    if target.get("severity") in {None, "", "none"}:
        target["severity"] = incoming.get("severity")
    return target


def _ecosystem_alias(value: str) -> str:
    normalized = str(value or "").lower()
    return {
        "pip": "pypi",
        "golang": "go",
        "cargo": "crates.io",
        "npm": "npm",
    }.get(normalized, normalized)


def _ghsa_applies(item: GHSAAVulnerability, package: SbomPackage) -> bool:
    affected = [entry for entry in item.affected if isinstance(entry, Mapping)]
    if not affected:
        return True
    name = package.name.lower()
    ecosystem = _ecosystem_alias(package.ecosystem)
    for entry in affected:
        entry_name = str(entry.get("package") or "").lower()
        entry_ecosystem = _ecosystem_alias(str(entry.get("ecosystem") or ""))
        if entry_name and entry_name != name:
            continue
        if entry_ecosystem and ecosystem and entry_ecosystem != ecosystem:
            continue
        return True
    return False


class SbomScanner:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        cache: IntelCache | None = None,
        osv: OsvClient | None = None,
        ghsa: GhsaClient | None = None,
        kev: KevClient | None = None,
        epss: EpssClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.osv = osv or OsvClient(self.settings, cache=cache)
        self.ghsa = ghsa or GhsaClient(self.settings, cache=cache)
        self.kev = kev or KevClient(self.settings, cache=cache)
        self.epss = epss or EpssClient(self.settings, cache=cache)
        self._semaphore = asyncio.Semaphore(self.settings.sbom_concurrency)

    async def close(self) -> None:
        await self.osv.close()
        await self.ghsa.close()
        await self.kev.close()
        await self.epss.close()

    async def _package_findings(
        self, package: SbomPackage
    ) -> tuple[list[dict[str, Any]], list[str]]:
        async with self._semaphore:
            osv_task = self.osv.query_package(
                package.name,
                package.version,
                None if package.ecosystem == "generic" else package.ecosystem,
            )
            ghsa_task = self.ghsa.search_affects(package.name)
            outcomes = await asyncio.gather(
                osv_task, ghsa_task, return_exceptions=True
            )
        errors: list[str] = []
        osv_rows: list[OSVVulnerability] = []
        ghsa_rows: list[GHSAAVulnerability] = []
        if isinstance(outcomes[0], BaseException):
            errors.append(f"osv {package.name}: {type(outcomes[0]).__name__}: {outcomes[0]}")
        else:
            osv_rows = list(outcomes[0] or [])
        if isinstance(outcomes[1], BaseException):
            errors.append(f"ghsa {package.name}: {type(outcomes[1]).__name__}: {outcomes[1]}")
        else:
            ghsa_rows = [
                item for item in outcomes[1] or [] if _ghsa_applies(item, package)
            ]

        merged: dict[str, dict[str, Any]] = {}
        for item in osv_rows:
            key = item.cve_id or item.id
            entry = {
                "id": item.id,
                "cve_id": item.cve_id or "",
                "aliases": list(dict.fromkeys([item.id, *(item.aliases or [])])),
                "summary": item.summary or item.details,
                "severity": item.severity,
                "cvss_score": item.cvss_score,
                "patched_versions": list(item.fixed_versions),
                "fixed_versions": [],
                "sources": ["OSV"],
            }
            merged[key] = _merge_entry(merged.get(key, {}), entry)
        for item in ghsa_rows:
            key = item.cve_id or item.ghsa_id
            entry = {
                "id": item.ghsa_id,
                "cve_id": item.cve_id or "",
                "aliases": [value for value in (item.ghsa_id, item.cve_id) if value],
                "summary": item.summary or item.description,
                "severity": item.severity,
                "cvss_score": item.cvss_score,
                "patched_versions": list(item.patched_versions),
                "fixed_versions": [],
                "sources": ["GHSA"],
            }
            merged[key] = _merge_entry(merged.get(key, {}), entry)

        items: list[dict[str, Any]] = []
        for entry in merged.values():
            entry["package"] = package.name
            entry["ecosystem"] = package.ecosystem
            entry["version"] = package.version
            items.append(entry)
        return items, errors

    async def scan_packages(
        self,
        packages: Sequence[SbomPackage],
        *,
        exposure: str | None = None,
        file_name: str = "",
    ) -> dict[str, Any]:
        unique = _dedupe(packages)[: self.settings.sbom_max_packages]
        errors: list[str] = []
        findings: dict[str, dict[str, Any]] = {}
        outcomes = await asyncio.gather(
            *(self._package_findings(package) for package in unique),
            return_exceptions=True,
        )
        for outcome in outcomes:
            if isinstance(outcome, BaseException):
                errors.append(f"{type(outcome).__name__}: {outcome}")
                continue
            items, item_errors = outcome
            errors.extend(item_errors)
            for item in items:
                key = ":".join(
                    [
                        str(item.get("ecosystem") or ""),
                        str(item.get("package") or ""),
                        str(item.get("version") or ""),
                        str(item.get("cve_id") or item.get("id") or ""),
                    ]
                )
                findings[key] = _merge_entry(findings.get(key, {}), item)

        cve_ids = sorted(
            {
                str(item.get("cve_id") or "").upper()
                for item in findings.values()
                if str(item.get("cve_id") or "").upper().startswith("CVE-")
            }
        )
        if cve_ids:
            try:
                await self.kev.sync()
            except Exception as exc:  # noqa: BLE001
                errors.append(f"KEV: {type(exc).__name__}: {exc}")
            try:
                epss_scores = await self.epss.fetch_scores(cve_ids)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"EPSS: {type(exc).__name__}: {exc}")
                epss_scores = {}
        else:
            epss_scores = {}

        exposure = exposure or self.settings.exposure
        result: list[dict[str, Any]] = []
        for item in findings.values():
            cve = str(item.get("cve_id") or "").upper()
            epss = epss_scores.get(cve)
            kev_entry = self.kev.get_entry(cve) if cve else None
            score = item.get("cvss_score")
            if score is None:
                score = SEVERITY_CVSS.get(str(item.get("severity") or "none").lower())
            tri = compute_tri(
                score,
                epss.epss if epss else None,
                kev_entry is not None,
                exposure if exposure in {"external", "internal"} else "external",
                epss_spike=bool(epss and epss.spike),
            )
            advisory_severity = str(item.get("severity") or "none").lower()
            if advisory_severity in {"", "none"} and score is not None:
                advisory_severity = severity_for(float(score))
            item.update(
                {
                    "epss": epss.epss if epss else None,
                    "kev": kev_entry is not None,
                    "kev_due_date": kev_entry.due_date if kev_entry else None,
                    "tri": tri,
                    "tri_severity": severity_for(tri) if tri else "none",
                    "severity": advisory_severity if advisory_severity != "none" else severity_for(tri),
                    "source": (item.get("sources") or ["OSV"])[0],
                }
            )
            result.append(item)
        result.sort(
            key=lambda item: (
                bool(item.get("kev")),
                float(item.get("tri") or 0),
                str(item.get("cve_id") or item.get("id") or ""),
            ),
            reverse=True,
        )
        stats = {
            "packages": len(unique),
            "findings": len(result),
            "cves": len({item.get("cve_id") for item in result if item.get("cve_id")}),
            "kev": sum(1 for item in result if item.get("kev")),
            "critical": sum(1 for item in result if item.get("severity") == "critical"),
            "high": sum(1 for item in result if item.get("severity") == "high"),
            "max_tri": round(max((float(item.get("tri") or 0) for item in result), default=0.0), 2),
        }
        return {
            "file_name": file_name,
            "packages": [package.as_dict() for package in unique],
            "findings": result,
            "remediation": build_remediation_matrix(result),
            "stats": stats,
            "errors": errors[:20],
        }

    async def scan_file(
        self, filename: str, content: str | bytes, *, exposure: str | None = None
    ) -> dict[str, Any]:
        packages = parse_dependency_file(filename, content)
        return await self.scan_packages(packages, exposure=exposure, file_name=filename)


async def scan_sbom(
    filename: str,
    content: str | bytes,
    *,
    exposure: str | None = None,
    settings: Settings | None = None,
    cache: IntelCache | None = None,
    scanner: SbomScanner | None = None,
) -> dict[str, Any]:
    owned = scanner is None
    scanner = scanner or SbomScanner(settings, cache=cache)
    try:
        return await scanner.scan_file(filename, content, exposure=exposure)
    finally:
        if owned:
            await scanner.close()


__all__ = [
    "SbomFinding",
    "SbomPackage",
    "SbomScanner",
    "parse_dependency_file",
    "scan_sbom",
]
