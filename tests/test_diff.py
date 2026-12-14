from __future__ import annotations

from twilight.core.diff import ScanSnapshot, compute_diff


def test_compute_diff_all_categories():
    previous = ScanSnapshot(
        scan_id="prev",
        target="example.com",
        subdomains={"example.com", "old.example.com"},
        ips={"203.0.113.1"},
        ports={"example.com:80"},
        technologies={"www.example.com|nginx:nginx|1.23.0"},
        cves={"CVE-2024-0001"},
    )
    current = ScanSnapshot(
        scan_id="cur",
        target="example.com",
        subdomains={"example.com", "new.example.com"},
        ips={"203.0.113.2"},
        ports={"example.com:443"},
        technologies={"www.example.com|nginx:nginx|1.24.0"},
        cves={"CVE-2024-0002"},
    )
    diff = compute_diff(current, previous)
    assert diff.previous_scan_id == "prev"
    assert diff.has_changes
    assert diff.added_subdomains == ["new.example.com"]
    assert diff.removed_subdomains == ["old.example.com"]
    assert diff.added_ips == ["203.0.113.2"]
    assert diff.removed_ips == ["203.0.113.1"]
    assert diff.added_ports == ["example.com:443"]
    assert diff.removed_ports == ["example.com:80"]
    assert diff.added_cves == ["CVE-2024-0002"]
    assert diff.removed_cves == ["CVE-2024-0001"]
    payload = diff.as_dict()
    assert payload["summary"]["total_changes"] == 10
    assert payload["added"]["cves"] == ["CVE-2024-0002"]


def test_compute_diff_without_previous():
    current = ScanSnapshot(
        scan_id="cur",
        target="example.com",
        subdomains={"example.com"},
        cves={"CVE-2024-0001"},
    )
    diff = compute_diff(current, None)
    assert diff.previous_scan_id is None
    assert diff.added_subdomains == ["example.com"]
    assert diff.added_cves == ["CVE-2024-0001"]
    assert diff.has_changes
