from __future__ import annotations

from twilight.intel.vex import parse_vex_document, vex_status_for


def test_parse_openvex_and_apply_not_affected():
    document = parse_vex_document(
        {
            "@id": "openvex-demo",
            "statements": [
                {
                    "vulnerability": {"name": "CVE-2024-0001"},
                    "products": [{"@id": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"}],
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_in_execute_path",
                    "status_notes": "nginx worker does not load the affected module",
                }
            ],
        }
    )
    assert document.format == "openvex"
    assert document.statements[0].status == "not_affected"
    result = vex_status_for(
        {
            "cve_id": "CVE-2024-0001",
            "affected": [
                {"cpe": "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"}
            ],
        },
        document.statements,
    )
    assert result["vex_status"] == "not_affected"
    assert result["vex_justification"] == "vulnerable_code_not_in_execute_path"


def test_parse_csaf_product_status():
    document = parse_vex_document(
        {
            "document": {
                "category": "csaf_vex",
                "title": "Vendor VEX",
                "tracking": {"id": "vendor-2024-1"},
            },
            "product_tree": {
                "branches": [
                    {
                        "product": {
                            "product_id": "prod-1",
                            "name": "Example",
                            "product_identification_helper": {
                                "cpe": "cpe:2.3:a:vendor:product:2.0:*:*:*:*:*:*:*"
                            },
                        }
                    }
                ]
            },
            "vulnerabilities": [
                {
                    "cve": "CVE-2024-2222",
                    "product_status": {"known_affected": ["prod-1"]},
                }
            ],
        }
    )
    assert document.format == "csaf"
    assert document.document_id == "vendor-2024-1"
    assert document.statements[0].status == "affected"
    assert "cpe:2.3:a:vendor:product:2.0" in document.statements[0].product_key
