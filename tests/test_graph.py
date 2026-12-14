from __future__ import annotations

import networkx as nx

from twilight.core.graph import (
    build_asset_graph,
    export_graph,
    graph_summary,
    to_cytoscape,
    to_graphml,
    to_json,
)

ASSETS = [
    {
        "id": 1,
        "name": "www.example.com",
        "sources": ["crt.sh"],
        "resolved": True,
        "wildcard": False,
        "dns": {"A": ["203.0.113.10"]},
        "services": [
            {
                "id": 10,
                "port": 443,
                "scheme": "https",
                "url": "https://www.example.com/",
                "status_code": 200,
                "title": "Example",
                "server": "nginx",
                "ip": "203.0.113.10",
                "technologies": [
                    {
                        "id": 100,
                        "name": "nginx",
                        "vendor": "nginx",
                        "product": "nginx",
                        "version": "1.24.0",
                        "cpe": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
                        "confidence": 0.9,
                    }
                ],
            }
        ],
    }
]

VULNS = [
    {
        "cve_id": "CVE-2024-0001",
        "cvss_score": 9.8,
        "epss": 0.55,
        "kev": True,
        "tri": 10.0,
        "severity": "critical",
        "description": "Test CVE",
        "affected": [{"technology_id": 100}],
    }
]


def test_asset_graph_structure_and_exports(tmp_path):
    graph = build_asset_graph("example.com", ASSETS, VULNS)
    assert isinstance(graph, nx.DiGraph)
    assert "domain:example.com" in graph
    assert "subdomain:www.example.com" in graph
    assert "ip:203.0.113.10" in graph
    assert "service:www.example.com:443" in graph
    assert "technology:cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*" in graph
    assert "cve:CVE-2024-0001" in graph
    assert graph.has_edge("domain:example.com", "subdomain:www.example.com")
    assert graph.has_edge("subdomain:www.example.com", "ip:203.0.113.10")
    assert graph.has_edge("ip:203.0.113.10", "service:www.example.com:443")
    tech_node = "technology:cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"
    assert graph.has_edge(tech_node, "cve:CVE-2024-0001")

    summary = graph_summary(graph)
    assert summary["domain"] == 1
    assert summary["subdomain"] == 1
    assert summary["technology"] == 1
    assert summary["cve"] == 1

    cytoscape = to_cytoscape(graph)
    assert len(cytoscape["elements"]["nodes"]) == graph.number_of_nodes()
    assert len(cytoscape["elements"]["edges"]) == graph.number_of_edges()
    assert any(node["data"].get("kev") for node in cytoscape["elements"]["nodes"])

    payload = to_json(graph)
    assert payload["directed"] is True
    assert payload["target"] if "target" in payload else True
    assert len(payload["nodes"]) == graph.number_of_nodes()

    graphml = to_graphml(graph)
    assert graphml.startswith("<?xml")
    assert "CVE-2024-0001" in graphml

    output = tmp_path / "graph.json"
    export_graph(graph, "cytoscape", output)
    assert output.exists()


def test_graph_adds_asn_org_from_osint_enrichment():
    ips = [
        {
            "address": "203.0.113.10",
            "version": 4,
            "osint": {
                "asn": "13335",
                "asn_name": "CLOUDFLARENET, US",
                "prefix": "203.0.113.0/24",
                "tags": ["cdn", "cloud"],
            },
        }
    ]
    graph = build_asset_graph("example.com", ASSETS, VULNS, ips=ips)
    assert "asn:13335" in graph
    assert graph.nodes["asn:13335"]["kind"] == "asn"
    assert graph.nodes["asn:13335"]["org"] == "CLOUDFLARENET, US"
    assert graph.has_edge("ip:203.0.113.10", "asn:13335")


def test_graph_handles_unresolved_and_empty():
    graph = build_asset_graph(
        "example.com",
        [{"name": "unresolved.example.com", "dns": {}, "services": [], "resolved": False}],
        [],
    )
    assert graph.has_edge("domain:example.com", "subdomain:unresolved.example.com")
    assert graph_summary(graph)["edges"] == 1


def test_invalid_graph_format():
    graph = build_asset_graph("example.com", [], [])
    try:
        export_graph(graph, "dot")
    except ValueError as exc:
        assert "unsupported" in str(exc)
    else:
        raise AssertionError("expected ValueError")
