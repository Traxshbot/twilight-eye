"""Defensive attack-surface correlation and dependency choke points.

The correlator works only on already collected, non-invasive scan evidence:
DNS records, TLS certificate metadata, IP/ASN enrichment and posture findings.
It never contacts targets and never builds exploit payloads.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from itertools import combinations
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

import networkx as nx

from twilight.scanners.dns_resolver import SAAS_SIGNATURES

EDGE_PRIORITIES = (
    "cname_chain",
    "san_cert_link",
    "saas_dependency",
    "shared_ip",
    "shared_asn",
)
EDGE_LABELS = {
    "cname_chain": "CNAME",
    "san_cert_link": "SHARED CERT",
    "saas_dependency": "SAAS DEPENDENCY",
    "shared_ip": "SHARED IP",
    "shared_asn": "SHARED ASN",
    "ai_forecast_path": "AI FORECAST PATH",
}
SEVERITY_PENALTY = {"critical": 3.0, "high": 1.7, "medium": 0.8, "low": 0.3}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _host(value: Any) -> str:
    return str(value or "").strip().lower().rstrip(".")


def _slug(value: Any) -> str:
    text = re.sub(r"[^a-z0-9._-]+", "-", str(value or "").strip().lower())
    return text.strip("-") or "external"


@dataclass(slots=True)
class CorrelationNode:
    id: str
    kind: str
    label: str
    provider: str = ""
    category: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "provider": self.provider,
            "category": self.category,
            "node_type": self.kind,
            **self.metadata,
        }


@dataclass(slots=True)
class CorrelationEdge:
    source: str
    target: str
    edge_type: str
    edge_types: list[str] = field(default_factory=list)
    weight: float = 1.0
    dependency_reason: str = ""
    label: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "edge_type": self.edge_type,
            "edge_types": list(self.edge_types or [self.edge_type]),
            "weight": round(float(self.weight), 2),
            "dependency_reason": self.dependency_reason,
            "label": self.label or EDGE_LABELS.get(self.edge_type, self.edge_type),
        }


@dataclass(slots=True)
class ChokePoint:
    node_id: str
    kind: str
    label: str
    degree: int
    tri: float
    posture_penalty: float
    risk_score: float
    cascade_score: float
    cve_ids: list[str] = field(default_factory=list)
    dependency_reasons: list[str] = field(default_factory=list)
    neighbors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "kind": self.kind,
            "label": self.label,
            "degree": self.degree,
            "tri": round(self.tri, 2),
            "posture_penalty": round(self.posture_penalty, 2),
            "risk_score": round(self.risk_score, 2),
            "cascade_score": round(self.cascade_score, 2),
            "cve_ids": self.cve_ids,
            "dependency_reasons": self.dependency_reasons,
            "neighbors": self.neighbors,
        }


@dataclass(slots=True)
class CorrelationResult:
    nodes: list[CorrelationNode] = field(default_factory=list)
    edges: list[CorrelationEdge] = field(default_factory=list)
    choke_points: list[ChokePoint] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "nodes": [node.as_dict() for node in self.nodes],
            "edges": [edge.as_dict() for edge in self.edges],
            "choke_points": [point.as_dict() for point in self.choke_points],
            "summary": self.summary,
        }


def _provider_for(value: Any) -> Mapping[str, Any] | None:
    lowered = str(value or "").strip().lower()
    if not lowered:
        return None
    for signature in SAAS_SIGNATURES:
        patterns = tuple(str(pattern).lower() for pattern in signature["patterns"])
        if any(pattern in lowered for pattern in patterns):
            return signature
    return None


def _provider_node(signature: Mapping[str, Any]) -> CorrelationNode:
    provider_id = _slug(signature.get("id") or signature.get("name"))
    return CorrelationNode(
        id=f"saas:{provider_id}",
        kind="saas",
        label=str(signature.get("name") or provider_id),
        provider=provider_id,
        category=str(signature.get("category") or "SaaS"),
        metadata={"external_dependency": True},
    )


def _posture_penalty(payload: Mapping[str, Any] | None) -> float:
    if not isinstance(payload, Mapping):
        return 0.0
    penalty = 0.0
    dangling = _as_list(payload.get("dangling_cnames"))
    penalty += min(5.0, len(dangling) * 2.5)
    tls = payload.get("tls")
    if isinstance(tls, Mapping):
        if tls.get("expired"):
            penalty += 3.0
        elif tls.get("expiring_soon"):
            penalty += 1.5
        if tls.get("weak_protocol"):
            penalty += 1.5
    headers = _as_list(payload.get("headers_missing"))
    penalty += min(2.0, len(headers) * 0.25)
    for finding in _as_list(payload.get("findings")):
        if isinstance(finding, Mapping):
            penalty += SEVERITY_PENALTY.get(
                str(finding.get("severity") or "").lower(), 0.0
            ) * 0.35
    return round(min(6.0, penalty), 2)


class _EdgeAccumulator:
    def __init__(self) -> None:
        self._edges: dict[tuple[str, str], dict[str, Any]] = {}

    def add(
        self,
        source: str,
        target: str,
        edge_type: str,
        *,
        weight: float = 1.0,
        reason: str = "",
        unordered: bool = False,
    ) -> None:
        if not source or not target or source == target:
            return
        if unordered and source > target:
            source, target = target, source
        key = (source, target)
        entry = self._edges.setdefault(
            key,
            {
                "source": source,
                "target": target,
                "edge_types": set(),
                "weight": 0.0,
                "reasons": [],
            },
        )
        entry["edge_types"].add(edge_type)
        entry["weight"] += max(0.1, float(weight))
        normalized = str(reason or "").strip()
        if normalized and normalized not in entry["reasons"]:
            entry["reasons"].append(normalized)

    def result(self) -> list[CorrelationEdge]:
        output: list[CorrelationEdge] = []
        for entry in self._edges.values():
            types = sorted(
                entry["edge_types"],
                key=lambda item: (
                    EDGE_PRIORITIES.index(item)
                    if item in EDGE_PRIORITIES
                    else len(EDGE_PRIORITIES)
                ),
            )
            primary = types[0] if types else "dependency"
            reasons = entry["reasons"][:5]
            output.append(
                CorrelationEdge(
                    source=entry["source"],
                    target=entry["target"],
                    edge_type=primary,
                    edge_types=types,
                    weight=min(10.0, entry["weight"]),
                    dependency_reason="; ".join(reasons),
                    label=EDGE_LABELS.get(primary, primary.upper()),
                )
            )
        output.sort(key=lambda edge: (edge.edge_type, edge.source, edge.target))
        return output


def _certificate_key(certificate: Mapping[str, Any]) -> str:
    serial = str(certificate.get("serial_number") or "").strip()
    if serial:
        return f"serial:{serial}"
    material = "|".join(
        [
            str(certificate.get("issuer") or ""),
            str(certificate.get("common_name") or ""),
            ",".join(sorted(str(item) for item in _as_list(certificate.get("sans")))),
        ]
    )
    return f"cert:{hashlib.sha256(material.encode('utf-8')).hexdigest()[:24]}"


def _subdomain_addresses(subdomain: Mapping[str, Any]) -> set[str]:
    dns = subdomain.get("dns") if isinstance(subdomain.get("dns"), Mapping) else {}
    addresses: set[str] = set()
    for record_type in ("A", "AAAA"):
        for value in _as_list(dns.get(record_type)):
            text = str(value or "").strip()
            if text:
                addresses.add(text)
    for service in _as_list(subdomain.get("services")):
        if isinstance(service, Mapping) and service.get("ip"):
            addresses.add(str(service["ip"]))
    return addresses


def _certificate_hosts(
    subdomains: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, set[str]], dict[str, Mapping[str, Any]]]:
    groups: dict[str, set[str]] = {}
    certificates: dict[str, Mapping[str, Any]] = {}
    for subdomain in subdomains:
        name = _host(subdomain.get("name"))
        if not name:
            continue
        for service in _as_list(subdomain.get("services")):
            if not isinstance(service, Mapping):
                continue
            tls = service.get("tls") if isinstance(service.get("tls"), Mapping) else {}
            certificate = (
                tls.get("certificate")
                if isinstance(tls.get("certificate"), Mapping)
                else None
            )
            if not certificate:
                continue
            key = _certificate_key(certificate)
            groups.setdefault(key, set()).add(name)
            certificates[key] = certificate
    return groups, certificates


def _collect_saas_signals(
    subdomain: Mapping[str, Any],
) -> list[tuple[Mapping[str, Any], str]]:
    dns = subdomain.get("dns") if isinstance(subdomain.get("dns"), Mapping) else {}
    osint = (
        subdomain.get("osint") if isinstance(subdomain.get("osint"), Mapping) else {}
    )
    signals: list[tuple[Mapping[str, Any], str]] = []
    seen: set[tuple[str, str]] = set()

    def push(signature: Mapping[str, Any] | None, reason: str) -> None:
        if signature is None:
            return
        key = (str(signature.get("id") or signature.get("name")), reason)
        if key not in seen:
            seen.add(key)
            signals.append((signature, reason))

    for entry in _as_list(osint.get("saas")):
        if isinstance(entry, Mapping) and entry.get("id"):
            push(
                {
                    "id": entry.get("id"),
                    "name": entry.get("name") or entry.get("id"),
                    "category": entry.get("category") or "SaaS",
                },
                "scanner SaaS classification",
            )
    for entry in _as_list(dns.get("saas_providers")):
        if isinstance(entry, Mapping) and entry.get("id"):
            push(
                {
                    "id": entry.get("id"),
                    "name": entry.get("name") or entry.get("id"),
                    "category": entry.get("category") or "SaaS",
                },
                "DNS SaaS signature",
            )
    for record_type in ("CNAME", "NS", "MX", "SPF", "DMARC", "TXT"):
        for value in _as_list(dns.get(record_type)):
            if isinstance(value, Mapping):
                value = value.get("exchange") or value.get("value") or ""
            text = str(value or "").strip()
            if not text:
                continue
            signature = _provider_for(text)
            push(signature, f"{record_type} {text[:180]}")
    for token in _as_list(dns.get("verification")):
        if isinstance(token, Mapping):
            text = " ".join(
                str(token.get(key) or "")
                for key in ("provider", "name", "tag", "value")
            )
            push(_provider_for(text), f"TXT verification {text[:120]}")
    return signals


def _wayback_signals(scan_osint: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any], str]]:
    output: list[tuple[str, Mapping[str, Any], str]] = []
    for entry in _as_list(scan_osint.get("wayback_urls")):
        if isinstance(entry, Mapping):
            url = str(entry.get("url") or entry.get("value") or "")
        else:
            url = str(entry or "")
        if not url:
            continue
        try:
            host = _host(urlsplit(url).hostname or "")
        except ValueError:
            continue
        signature = _provider_for(url) or _provider_for(host)
        if signature is not None and host:
            output.append((host, signature, f"Wayback CDX host {host}"))
    return output


def correlate_assets(
    target: str,
    subdomains: Sequence[Mapping[str, Any]],
    vulnerabilities: Sequence[Mapping[str, Any]] | None = None,
    *,
    ips: Sequence[Mapping[str, Any]] | None = None,
    scan_osint: Mapping[str, Any] | None = None,
) -> CorrelationResult:
    """Correlate scan evidence into dependency edges and choke points."""

    target = _host(target)
    critical_vulnerabilities = list(vulnerabilities or [])
    scan_osint = scan_osint if isinstance(scan_osint, Mapping) else {}
    posture = scan_osint.get("posture")
    posture = posture if isinstance(posture, Mapping) else {}
    per_subdomain_posture = (
        posture.get("per_subdomain")
        if isinstance(posture.get("per_subdomain"), Mapping)
        else {}
    )

    subdomain_by_name: dict[str, Mapping[str, Any]] = {}
    for subdomain in subdomains:
        name = _host(subdomain.get("name"))
        if name:
            subdomain_by_name[name] = subdomain

    ip_osint: dict[str, Mapping[str, Any]] = {}
    for record in ips or []:
        if not isinstance(record, Mapping):
            continue
        address = str(record.get("address") or "").strip()
        osint = record.get("osint") if isinstance(record.get("osint"), Mapping) else {}
        if address:
            ip_osint[address] = osint

    tri_by_host: dict[str, float] = {}
    cves_by_host: dict[str, list[str]] = {}
    for vulnerability in critical_vulnerabilities:
        if not isinstance(vulnerability, Mapping):
            continue
        cve_id = str(vulnerability.get("cve_id") or "").upper()
        tri = float(vulnerability.get("tri") or 0.0)
        hosts: set[str] = set()
        for affected in _as_list(vulnerability.get("affected")):
            if isinstance(affected, Mapping) and affected.get("subdomain"):
                hosts.add(_host(affected["subdomain"]))
        for host in hosts:
            tri_by_host[host] = max(tri_by_host.get(host, 0.0), tri)
            if cve_id:
                cves_by_host.setdefault(host, [])
                if cve_id not in cves_by_host[host]:
                    cves_by_host[host].append(cve_id)
    posture_by_host = {
        _host(host): _posture_penalty(payload)
        for host, payload in per_subdomain_posture.items()
        if _host(host)
    }

    edges = _EdgeAccumulator()
    saas_nodes: dict[str, CorrelationNode] = {}
    saas_dependents: dict[str, set[str]] = {}
    shared_ips: dict[str, set[str]] = {}
    host_addresses: dict[str, set[str]] = {}
    host_asns: dict[str, set[str]] = {}
    asn_labels: dict[str, str] = {}
    asn_prefixes: dict[str, str] = {}
    certificate_groups: dict[str, int] = {}

    for host, subdomain in subdomain_by_name.items():
        addresses = _subdomain_addresses(subdomain)
        host_addresses[host] = addresses
        for address in addresses:
            shared_ips.setdefault(address, set()).add(host)
            osint = ip_osint.get(address, {})
            asn = str(osint.get("asn") or "").strip()
            if asn:
                normalized = asn.replace("AS", "").replace("as", "").strip()
                if normalized:
                    host_asns.setdefault(host, set()).add(normalized)
                    asn_labels[normalized] = str(
                        osint.get("asn_name") or osint.get("org") or f"AS{normalized}"
                    )
                    if osint.get("prefix"):
                        asn_prefixes[normalized] = str(osint["prefix"])

    for address, hosts in shared_ips.items():
        if len(hosts) < 2:
            continue
        for left, right in combinations(sorted(hosts), 2):
            edges.add(
                f"subdomain:{left}",
                f"subdomain:{right}",
                "shared_ip",
                weight=1.0,
                reason=f"shared IP {address}",
                unordered=True,
            )

    asn_hosts: dict[str, set[str]] = {}
    for host, asns in host_asns.items():
        for asn in asns:
            asn_hosts.setdefault(asn, set()).add(host)
    for asn, hosts in asn_hosts.items():
        if len(hosts) < 2:
            continue
        prefix = asn_prefixes.get(asn, "")
        reason = f"AS{asn} {asn_labels.get(asn, '')}".strip()
        if prefix:
            reason += f" / {prefix}"
        for left, right in combinations(sorted(hosts), 2):
            edges.add(
                f"subdomain:{left}",
                f"subdomain:{right}",
                "shared_asn",
                weight=1.15,
                reason=reason,
                unordered=True,
            )

    cert_groups, cert_metadata = _certificate_hosts(subdomains)
    for key, certificate_hosts in cert_groups.items():
        certificate = cert_metadata.get(key, {})
        sans = {
            _host(name)
            for name in _as_list(certificate.get("sans"))
            if _host(name) and not _host(name).startswith("*.")
        }
        linked = set(certificate_hosts) | (sans & set(subdomain_by_name))
        if len(linked) < 2:
            continue
        certificate_groups[key] = len(linked)
        serial = str(certificate.get("serial_number") or certificate.get("common_name") or key)
        for left, right in combinations(sorted(linked), 2):
            edges.add(
                f"subdomain:{left}",
                f"subdomain:{right}",
                "san_cert_link",
                weight=1.35,
                reason=f"TLS SAN certificate {serial[:80]} covers {len(linked)} hosts",
                unordered=True,
            )

    for host, subdomain in subdomain_by_name.items():
        dns = subdomain.get("dns") if isinstance(subdomain.get("dns"), Mapping) else {}
        for cname in _as_list(dns.get("CNAME")):
            target_host = _host(cname)
            if target_host in subdomain_by_name and target_host != host:
                edges.add(
                    f"subdomain:{host}",
                    f"subdomain:{target_host}",
                    "cname_chain",
                    weight=1.2,
                    reason=f"CNAME {host} -> {target_host}",
                )
        for signature, reason in _collect_saas_signals(subdomain):
            node = _provider_node(signature)
            saas_nodes[node.id] = node
            saas_dependents.setdefault(node.id, set()).add(host)
            edges.add(
                f"subdomain:{host}",
                node.id,
                "saas_dependency",
                weight=1.3,
                reason=reason,
            )

    # Root-level SaaS evidence (SPF, DMARC, verification tokens, Wayback CDX).
    target_subdomain = subdomain_by_name.get(target)
    root_evidence: list[tuple[Mapping[str, Any], str]] = []
    if target_subdomain is not None:
        root_evidence.extend(_collect_saas_signals(target_subdomain))
    for provider in _as_list(scan_osint.get("saas")):
        if isinstance(provider, Mapping) and provider.get("id"):
            root_evidence.append(
                (
                    {
                        "id": provider.get("id"),
                        "name": provider.get("name") or provider.get("id"),
                        "category": provider.get("category") or "SaaS",
                    },
                    "scan-level SaaS classification",
                )
            )
    for provider, reason in root_evidence:
        node = _provider_node(provider)
        saas_nodes[node.id] = node
        source_host = target
        saas_dependents.setdefault(node.id, set()).add(source_host)
        source_id = (
            f"subdomain:{target}" if target in subdomain_by_name else f"domain:{target}"
        )
        edges.add(source_id, node.id, "saas_dependency", weight=1.4, reason=reason)
    for host, signature, reason in _wayback_signals(scan_osint):
        node = _provider_node(signature)
        saas_nodes[node.id] = node
        source_host = host if host in subdomain_by_name else target
        saas_dependents.setdefault(node.id, set()).add(source_host)
        edges.add(
            f"subdomain:{source_host}" if source_host in subdomain_by_name else f"domain:{target}",
            node.id,
            "saas_dependency",
            weight=1.2,
            reason=reason,
        )

    correlation_edges = edges.result()
    centrality = nx.Graph()
    for host in subdomain_by_name:
        centrality.add_node(f"subdomain:{host}", kind="subdomain", label=host)
    for host, addresses in host_addresses.items():
        for address in addresses:
            centrality.add_node(f"ip:{address}", kind="ip", label=address)
            centrality.add_edge(f"subdomain:{host}", f"ip:{address}")
    for host, asns in host_asns.items():
        for asn in asns:
            node_id = f"asn:{asn}"
            centrality.add_node(node_id, kind="asn", label=f"AS{asn}")
            centrality.add_edge(f"subdomain:{host}", node_id)
    for node in saas_nodes.values():
        centrality.add_node(node.id, kind="saas", label=node.label)
    for edge in correlation_edges:
        if edge.source.startswith(("domain:", "subdomain:")) or edge.target.startswith(
            ("domain:", "subdomain:")
        ):
            centrality.add_edge(edge.source, edge.target)
    centrality.remove_nodes_from(
        [node for node in list(centrality.nodes) if node.startswith("domain:")]
    )
    degree_map = (
        dict(centrality.degree())
        if centrality.number_of_nodes()
        else {}
    )

    choke_candidates: list[ChokePoint] = []
    for node_id, attrs in centrality.nodes(data=True):
        kind = str(attrs.get("kind") or "other")
        if kind not in {"subdomain", "ip", "asn", "saas"}:
            continue
        neighbors = [str(item) for item in centrality.neighbors(node_id)]
        linked_hosts = {
            item.removeprefix("subdomain:")
            for item in neighbors
            if item.startswith("subdomain:")
        }
        if kind == "subdomain":
            linked_hosts = {node_id.removeprefix("subdomain:")}
        tri = max((tri_by_host.get(host, 0.0) for host in linked_hosts), default=0.0)
        penalty = max(
            (posture_by_host.get(host, 0.0) for host in linked_hosts), default=0.0
        )
        cves = sorted(
            {cve for host in linked_hosts for cve in cves_by_host.get(host, [])}
        )
        degree = int(degree_map.get(node_id, len(neighbors)))
        if kind == "saas":
            risk = min(10.0, tri * 0.65 + penalty + 0.4 + min(10, degree) * 0.22)
        elif kind in {"ip", "asn"}:
            risk = min(10.0, tri * 0.8 + penalty + min(10, degree) * 0.14)
        else:
            risk = min(10.0, tri * 0.72 + penalty + min(10, degree) * 0.18)
        cascade = min(10.0, risk * (1.0 + math.log1p(degree) * 0.38))
        reasons = [
            edge.dependency_reason
            for edge in correlation_edges
            if edge.source == node_id or edge.target == node_id
        ]
        choke_candidates.append(
            ChokePoint(
                node_id=node_id,
                kind=kind,
                label=str(attrs.get("label") or node_id),
                degree=degree,
                tri=tri,
                posture_penalty=penalty,
                risk_score=round(risk, 2),
                cascade_score=round(cascade, 2),
                cve_ids=cves[:12],
                dependency_reasons=reasons[:5],
                neighbors=neighbors[:12],
            )
        )
    choke_candidates.sort(
        key=lambda point: (
            point.cascade_score,
            point.risk_score,
            point.degree,
            point.node_id,
        ),
        reverse=True,
    )
    choke_points = choke_candidates[:5]

    edge_counts: dict[str, int] = {}
    for edge in correlation_edges:
        for edge_type in edge.edge_types:
            edge_counts[edge_type] = edge_counts.get(edge_type, 0) + 1
    summary = {
        "target": target,
        "correlated_edges": len(correlation_edges),
        "edge_types": edge_counts,
        "shared_ip_groups": sum(1 for hosts in shared_ips.values() if len(hosts) > 1),
        "shared_asn_groups": sum(1 for hosts in asn_hosts.values() if len(hosts) > 1),
        "certificate_groups": len(certificate_groups),
        "saas_dependencies": len(saas_nodes),
        "choke_points": [point.node_id for point in choke_points],
    }
    return CorrelationResult(
        nodes=sorted(saas_nodes.values(), key=lambda node: node.id),
        edges=correlation_edges,
        choke_points=choke_points,
        summary=summary,
    )


__all__ = [
    "ChokePoint",
    "CorrelationEdge",
    "CorrelationNode",
    "CorrelationResult",
    "correlate_assets",
]
