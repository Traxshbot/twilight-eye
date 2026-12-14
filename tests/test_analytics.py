from __future__ import annotations

from twilight.intel.analytics import detect_score_conflict, enrich_item, map_weaknesses


def test_score_conflict_and_alias_merge():
    item = {
        "cve_id": "CVE-2024-3333",
        "aliases": ["GHSA-aaaa-bbbb-cccc"],
        "cvss_score": 9.8,
        "nvd_cvss": 9.8,
        "cna_cvss": 7.2,
        "cwe": ["CWE-78"],
        "sources": ["NVD"],
        "references": ["https://example.test/advisory"],
    }
    conflict = detect_score_conflict(item)
    assert conflict["has_conflict"] is True
    assert conflict["diff"] == 2.6
    enriched = enrich_item(
        item,
        regional_refs=[
            {
                "source": "JVN iPedia",
                "advisory_id": "JVNDB-2024-000001",
                "cve_ids": ["CVE-2024-3333"],
                "cvss_score": 7.2,
            }
        ],
    )
    assert "JVNDB-2024-000001" in enriched["aliases"]
    assert "JVN iPedia" in enriched["sources"]
    assert any(tech["id"] == "T1059" for tech in enriched["mitre_attack"])
    assert any(capec["id"] == "CAPEC-88" for capec in enriched["capec"])


def test_mapper_supports_ssrf_path_and_deserialization():
    techniques, capec = map_weaknesses(["CWE-918", "CWE-22", "CWE-502"])
    attack_ids = {item["id"] for item in techniques}
    capec_ids = {item["id"] for item in capec}
    assert "T1190" in attack_ids
    assert {"CAPEC-664", "CAPEC-126", "CAPEC-586"} <= capec_ids
