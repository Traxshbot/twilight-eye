"""Differential analysis between two scans of the same domain."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class ScanSnapshot:
    """Comparable, normalized facts extracted from a persisted scan."""

    scan_id: str
    target: str = ""
    subdomains: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)
    ports: set[str] = field(default_factory=set)
    technologies: set[str] = field(default_factory=set)
    cves: set[str] = field(default_factory=set)
    cve_severity: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class DiffResult:
    scan_id: str
    previous_scan_id: str | None
    target: str
    added_subdomains: list[str]
    removed_subdomains: list[str]
    added_ips: list[str]
    removed_ips: list[str]
    added_ports: list[str]
    removed_ports: list[str]
    added_technologies: list[str]
    removed_technologies: list[str]
    added_cves: list[str]
    removed_cves: list[str]
    summary: dict[str, int] = field(default_factory=dict)

    @property
    def has_changes(self) -> bool:
        return any(
            (
                self.added_subdomains,
                self.removed_subdomains,
                self.added_ips,
                self.removed_ips,
                self.added_ports,
                self.removed_ports,
                self.added_technologies,
                self.removed_technologies,
                self.added_cves,
                self.removed_cves,
            )
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "previous_scan_id": self.previous_scan_id,
            "target": self.target,
            "has_changes": self.has_changes,
            "summary": self.summary,
            "added": {
                "subdomains": self.added_subdomains,
                "ips": self.added_ips,
                "ports": self.added_ports,
                "technologies": self.added_technologies,
                "cves": self.added_cves,
            },
            "removed": {
                "subdomains": self.removed_subdomains,
                "ips": self.removed_ips,
                "ports": self.removed_ports,
                "technologies": self.removed_technologies,
                "cves": self.removed_cves,
            },
        }


def _sorted(values: set[str]) -> list[str]:
    return sorted(values, key=lambda item: (item.lower(), item))


def compute_diff(
    current: ScanSnapshot,
    previous: ScanSnapshot | None,
) -> DiffResult:
    """Compute set differences, treating a missing previous scan as empty."""

    base = previous or ScanSnapshot(scan_id="", target=current.target)
    added_subdomains = current.subdomains - base.subdomains
    removed_subdomains = base.subdomains - current.subdomains
    added_ips = current.ips - base.ips
    removed_ips = base.ips - current.ips
    added_ports = current.ports - base.ports
    removed_ports = base.ports - current.ports
    added_technologies = current.technologies - base.technologies
    removed_technologies = base.technologies - current.technologies
    added_cves = current.cves - base.cves
    removed_cves = base.cves - current.cves

    summary = {
        "added_subdomains": len(added_subdomains),
        "removed_subdomains": len(removed_subdomains),
        "added_ips": len(added_ips),
        "removed_ips": len(removed_ips),
        "added_ports": len(added_ports),
        "removed_ports": len(removed_ports),
        "added_technologies": len(added_technologies),
        "removed_technologies": len(removed_technologies),
        "added_cves": len(added_cves),
        "removed_cves": len(removed_cves),
    }
    summary["total_changes"] = sum(summary.values())

    return DiffResult(
        scan_id=current.scan_id,
        previous_scan_id=previous.scan_id if previous else None,
        target=current.target or base.target,
        added_subdomains=_sorted(added_subdomains),
        removed_subdomains=_sorted(removed_subdomains),
        added_ips=_sorted(added_ips),
        removed_ips=_sorted(removed_ips),
        added_ports=_sorted(added_ports),
        removed_ports=_sorted(removed_ports),
        added_technologies=_sorted(added_technologies),
        removed_technologies=_sorted(removed_technologies),
        added_cves=_sorted(added_cves),
        removed_cves=_sorted(removed_cves),
        summary=summary,
    )
