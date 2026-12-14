"""NetworkX asset graph and export formats.

Graph model::

    Domain → Subdomain → IP → Service → Technology/CPE → CVE

Exports are provided for Cytoscape.js, generic JSON (node-link) and GraphML.
All GraphML attributes are coerced to primitive values for portability.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

import networkx as nx


def _safe(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _add_node(graph: nx.DiGraph, node_id: str, **attrs: Any) -> None:
    clean = {key: _safe(value) for key, value in attrs.items()}
    if graph.has_node(node_id):
        existing = graph.nodes[node_id]
        for key, value in clean.items():
            if key not in existing or existing[key] in ("", None):
                existing[key] = value
    else:
        graph.add_node(node_id, **clean)


def _add_edge(
    graph: nx.DiGraph,
    source: str,
    target: str,
    label: str,
    **attrs: Any,
) -> None:
    if not (graph.has_node(source) and graph.has_node(target)):
        return
    clean = {key: _edge_value(value) for key, value in attrs.items()}
    if graph.has_edge(source, target):
        existing = graph.edges[source, target]
        if label and not existing.get("label"):
            existing["label"] = label
        for key, value in clean.items():
            if key in {"edge_types", "dependency_reason", "forecast_path_ids"}:
                current = str(existing.get(key) or "")
                values = [item for item in [*current.split("; "), *str(value).split("; ")] if item]
                existing[key] = "; ".join(dict.fromkeys(values))
            elif key in {"ai_forecast_path", "forecast_probability"}:
                if key == "ai_forecast_path":
                    existing[key] = bool(existing.get(key) or value)
                else:
                    existing[key] = max(
                        float(existing.get(key) or 0), float(value or 0)
                    )
            elif existing.get(key) in (None, "", 0, 0.0):
                existing[key] = value
        return
    graph.add_edge(source, target, label=label, **clean)


def _edge_value(value: Any) -> Any:
    if isinstance(value, (list, tuple, set)):
        return "; ".join(str(item) for item in value if str(item).strip())
    if isinstance(value, Mapping):
        return "; ".join(f"{key}={item}" for key, item in value.items())
    return _safe(value)


def build_asset_graph(
    target: str,
    subdomains: Sequence[Mapping[str, Any]],
    vulnerabilities: Sequence[Mapping[str, Any]] | None = None,
    *,
    ips: Sequence[Mapping[str, Any]] | None = None,
    correlations: Mapping[str, Any] | None = None,
) -> nx.DiGraph:
    graph = nx.DiGraph()
    graph.graph.update({"target": target, "schema": "twilight-asset-graph/v1"})
    domain_id = f"domain:{target}"
    _add_node(graph, domain_id, kind="domain", label=target, node_type="domain", target=target)

    ip_enrichment: dict[str, Mapping[str, Any]] = {}
    for ip_record in ips or []:
        address = str(ip_record.get("address") or "")
        if not address:
            continue
        osint = ip_record.get("osint") if isinstance(ip_record.get("osint"), Mapping) else {}
        ip_enrichment[address] = osint
        _add_node(
            graph,
            f"ip:{address}",
            kind="ip",
            label=address,
            node_type="ip",
            address=address,
            asn=str(osint.get("asn") or ""),
            asn_org=str(osint.get("asn_name") or osint.get("org") or ""),
            prefix=str(osint.get("prefix") or ""),
            shodan_tags=", ".join(str(item) for item in osint.get("tags") or []),
        )

    tech_nodes: dict[int, str] = {}
    for subdomain in subdomains:
        name = str(subdomain.get("name") or "")
        if not name:
            continue
        subdomain_id = f"subdomain:{name}"
        _add_node(
            graph,
            subdomain_id,
            kind="subdomain",
            label=name,
            node_type="subdomain",
            resolved=bool(subdomain.get("resolved")),
            wildcard=bool(subdomain.get("wildcard")),
            sources=", ".join(str(item) for item in subdomain.get("sources") or []),
        )
        _add_edge(graph, domain_id, subdomain_id, "has_subdomain")

        dns = subdomain.get("dns") or {}
        addresses: list[str] = []
        for record_type in ("A", "AAAA"):
            for value in dns.get(record_type) or []:
                if isinstance(value, str) and value not in addresses:
                    addresses.append(value)
        ip_ids: list[str] = []
        for address in addresses:
            ip_id = f"ip:{address}"
            osint = ip_enrichment.get(address, {})
            _add_node(
                graph,
                ip_id,
                kind="ip",
                label=address,
                node_type="ip",
                address=address,
                asn=str(osint.get("asn") or ""),
                asn_org=str(osint.get("asn_name") or osint.get("org") or ""),
                prefix=str(osint.get("prefix") or ""),
                shodan_tags=", ".join(str(item) for item in osint.get("tags") or []),
            )
            ip_ids.append(ip_id)
            _add_edge(graph, subdomain_id, ip_id, "resolves_to")

        for service in subdomain.get("services") or []:
            port = int(service.get("port") or 0)
            service_id = f"service:{name}:{port}"
            _add_node(
                graph,
                service_id,
                kind="service",
                label=f"{name}:{port}",
                node_type="service",
                host=name,
                port=port,
                scheme=str(service.get("scheme") or ""),
                status_code=int(service.get("status_code") or 0),
                title=str(service.get("title") or ""),
                url=str(service.get("url") or ""),
            )
            service_ip = service.get("ip")
            if service_ip and f"ip:{service_ip}" in graph:
                _add_edge(graph, f"ip:{service_ip}", service_id, "exposes")
            else:
                _add_edge(graph, subdomain_id, service_id, "exposes")
            for tech in service.get("technologies") or []:
                cpe = str(tech.get("cpe") or tech.get("name") or "")
                tech_id = f"technology:{cpe}"
                tech_nodes[int(tech.get("id") or 0)] = tech_id
                _add_node(
                    graph,
                    tech_id,
                    kind="technology",
                    label=str(tech.get("name") or tech.get("product") or cpe),
                    node_type="technology",
                    name=str(tech.get("name") or ""),
                    vendor=str(tech.get("vendor") or ""),
                    product=str(tech.get("product") or ""),
                    version=str(tech.get("version") or ""),
                    cpe=cpe,
                    confidence=float(tech.get("confidence") or 0.0),
                )
                _add_edge(graph, service_id, tech_id, "runs")

    for address, osint in ip_enrichment.items():
        asn = str(osint.get("asn") or "").strip()
        if not asn:
            continue
        org = str(osint.get("asn_name") or osint.get("org") or "").strip()
        asn_id = f"asn:{asn}"
        _add_node(
            graph,
            asn_id,
            kind="asn",
            label=f"AS{asn} · {org}" if org else f"AS{asn}",
            node_type="asn",
            asn=asn,
            org=org,
            prefix=str(osint.get("prefix") or ""),
        )
        _add_edge(graph, f"ip:{address}", asn_id, "announces")

    for vulnerability in vulnerabilities or []:
        cve_id = str(vulnerability.get("cve_id") or "")
        if not cve_id:
            continue
        node_id = f"cve:{cve_id}"
        _add_node(
            graph,
            node_id,
            kind="cve",
            label=cve_id,
            node_type="cve",
            cvss=float(vulnerability.get("cvss_score") or 0.0),
            epss=float(vulnerability.get("epss") or 0.0),
            kev=bool(vulnerability.get("kev")),
            tri=float(vulnerability.get("tri") or 0.0),
            severity=str(vulnerability.get("severity") or ""),
            description=str(vulnerability.get("description") or "")[:500],
            ai_verdict=str(vulnerability.get("ai_verdict") or ""),
        )
        attached = False
        for affected in vulnerability.get("affected") or []:
            tech_id = tech_nodes.get(int(affected.get("technology_id") or 0))
            if tech_id:
                _add_edge(graph, tech_id, node_id, "vulnerable_to")
                attached = True
        if not attached:
            graph.add_node(node_id)

    if correlations:
        for node in correlations.get("nodes") or []:
            if not isinstance(node, Mapping):
                continue
            node_id = str(node.get("id") or "")
            if not node_id:
                continue
            attrs = {
                key: value
                for key, value in node.items()
                if key not in {"id", "node_type"}
            }
            _add_node(graph, node_id, **attrs)
        for edge in correlations.get("edges") or []:
            if not isinstance(edge, Mapping):
                continue
            source = str(edge.get("source") or "")
            target_id = str(edge.get("target") or "")
            if not source or not target_id:
                continue
            _add_edge(
                graph,
                source,
                target_id,
                str(edge.get("label") or edge.get("edge_type") or "dependency"),
                edge_type=str(edge.get("edge_type") or "dependency"),
                edge_types=edge.get("edge_types") or edge.get("edge_type") or "",
                weight=float(edge.get("weight") or 1.0),
                dependency_reason=str(edge.get("dependency_reason") or ""),
            )
    return graph


def apply_forecast_paths(
    graph: nx.DiGraph, forecast: Mapping[str, Any] | None
) -> nx.DiGraph:
    """Overlay AI forecast paths as directed magenta edges on the graph."""

    if not forecast:
        return graph
    paths: list[Mapping[str, Any]] = []
    if isinstance(forecast.get("attack_paths"), list):
        paths = [
            item for item in forecast["attack_paths"] if isinstance(item, Mapping)
        ]
    elif isinstance(forecast.get("forecast"), Mapping) and isinstance(
        forecast["forecast"].get("attack_paths"), list
    ):
        paths = [
            item
            for item in forecast["forecast"]["attack_paths"]
            if isinstance(item, Mapping)
        ]
    for path in paths:
        path_id = str(path.get("id") or "")
        nodes = [str(node) for node in path.get("node_ids") or [] if str(node)]
        probability = float(path.get("probability") or 0)
        for source, target in zip(nodes, nodes[1:], strict=False):
            if source not in graph or target not in graph:
                continue
            _add_edge(
                graph,
                source,
                target,
                "AI FORECAST PATH",
                edge_type=(
                    graph.edges[source, target].get("edge_type")
                    if graph.has_edge(source, target)
                    and graph.edges[source, target].get("edge_type")
                    else "ai_forecast_path"
                ),
                edge_types=(
                    graph.edges[source, target].get("edge_types")
                    if graph.has_edge(source, target)
                    and graph.edges[source, target].get("edge_types")
                    else "ai_forecast_path"
                ),
                weight=max(
                    1.0,
                    float(
                        (
                            graph.edges[source, target].get("weight")
                            if graph.has_edge(source, target)
                            else 1.0
                        )
                        or 1.0
                    ),
                ),
                dependency_reason=(
                    f"AI forecast: {path.get('title') or path_id or 'risk path'}"
                ),
                ai_forecast_path=True,
                forecast_path_ids=path_id,
                forecast_probability=probability,
            )
    graph.graph["forecast"] = {
        "id": forecast.get("id"),
        "status": forecast.get("status"),
        "overall_forecast": forecast.get("overall_forecast") or {},
        "attack_paths": [
            {
                "id": path.get("id"),
                "title": path.get("title"),
                "probability": path.get("probability"),
                "impact_score": path.get("impact_score"),
                "node_ids": path.get("node_ids") or [],
            }
            for path in paths
        ],
    }
    return graph


def graph_summary(graph: nx.DiGraph) -> dict[str, int]:
    counts: dict[str, int] = {}
    for _, attrs in graph.nodes(data=True):
        kind = str(attrs.get("kind") or "other")
        counts[kind] = counts.get(kind, 0) + 1
    counts["edges"] = graph.number_of_edges()
    return counts


def to_cytoscape(graph: nx.DiGraph) -> dict[str, Any]:
    nodes: list[dict[str, Any]] = []
    for node_id, attrs in graph.nodes(data=True):
        data = {"id": node_id, **attrs, "label": attrs.get("label", node_id)}
        nodes.append({"data": data})
    edges: list[dict[str, Any]] = []
    for source, target, attrs in graph.edges(data=True):
        edge_id = f"{source}->{target}"
        edges.append(
            {
                "data": {
                    "id": edge_id,
                    "source": source,
                    "target": target,
                    "label": attrs.get("label", ""),
                    **{
                        key: value
                        for key, value in attrs.items()
                        if key != "label"
                    },
                }
            }
        )
    payload = {
        "elements": {"nodes": nodes, "edges": edges},
        "summary": graph_summary(graph),
        "target": graph.graph.get("target", ""),
    }
    if graph.graph.get("forecast"):
        payload["forecast"] = graph.graph["forecast"]
    return payload


def to_json(graph: nx.DiGraph) -> dict[str, Any]:
    return {
        "directed": graph.is_directed(),
        "multigraph": graph.is_multigraph(),
        "graph": dict(graph.graph),
        "nodes": [
            {"id": node_id, **attrs} for node_id, attrs in graph.nodes(data=True)
        ],
        "edges": [
            {"source": source, "target": target, **attrs}
            for source, target, attrs in graph.edges(data=True)
        ],
        "summary": graph_summary(graph),
    }


def to_graphml(graph: nx.DiGraph) -> str:
    export = graph.copy()
    export.graph = {
        str(key): _safe(value) for key, value in graph.graph.items()
    }
    body = "".join(nx.generate_graphml(export))
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + body


def export_graph(
    graph: nx.DiGraph,
    format: str = "cytoscape",
    output: str | Path | None = None,
) -> str | dict[str, Any]:
    normalized = format.lower().strip()
    if normalized == "cytoscape":
        payload: str | dict[str, Any] = to_cytoscape(graph)
        text = _json_dump(payload)
    elif normalized == "json":
        payload = to_json(graph)
        text = _json_dump(payload)
    elif normalized == "graphml":
        payload = to_graphml(graph)
        text = payload
    else:
        raise ValueError(f"unsupported graph format: {format}")
    if output is not None:
        destination = Path(output)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text, encoding="utf-8")
        return payload
    return payload


def _json_dump(value: Any) -> str:
    import json

    return json.dumps(value, ensure_ascii=False, indent=2, default=str)


__all__ = [
    "apply_forecast_paths",
    "build_asset_graph",
    "export_graph",
    "graph_summary",
    "to_cytoscape",
    "to_graphml",
    "to_json",
]
