from __future__ import annotations

from twilight.intel.cve_lookup import build_remediation_matrix


def test_remediation_matrix_groups_cves_and_estimates_tri_reduction():
    items = [
        {
            "cve_id": "CVE-2024-0001",
            "tri": 9.0,
            "kev": True,
            "affected": [
                {
                    "cpe": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
                    "package": "",
                }
            ],
            "patched_versions": ["1.25.0"],
        },
        {
            "cve_id": "CVE-2024-0002",
            "tri": 7.5,
            "kev": False,
            "affected": [
                {
                    "cpe": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
                    "package": "",
                }
            ],
            "patched_versions": ["1.26.0"],
        },
        {
            "cve_id": "CVE-2024-0003",
            "tri": 4.0,
            "kev": False,
            "affected": [
                {"package": "requests", "ecosystem": "PyPI"},
            ],
            "patched_versions": [],
        },
    ]
    matrix = build_remediation_matrix(items)
    assert matrix[0]["product"] == "nginx:nginx"
    assert matrix[0]["cve_count"] == 2
    assert matrix[0]["tri_reduction"] == 16.5
    assert matrix[0]["recommended_version"] == "1.26.0"
    assert matrix[0]["advisory_required"] is False
    assert matrix[1]["product"] == "requests"
    assert matrix[1]["advisory_required"] is True
    assert matrix[1]["tri_reduction"] == 0.0
