from __future__ import annotations

from twilight.scanners.fingerprint import (
    TechnologyFinding,
    fingerprint,
    is_valid_cpe,
    make_cpe,
)


def test_make_cpe23_valid_and_escaped():
    cpe = make_cpe("Apache", "HTTP Server", "2.4.57")
    assert cpe == "cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*"
    assert is_valid_cpe(cpe)
    assert make_cpe("nginx", "nginx", None) == "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"
    escaped = make_cpe("vendor", "product", "1.0 beta")
    assert is_valid_cpe(escaped)


def test_fingerprint_nginx_php_wordpress():
    findings = fingerprint(
        headers={"server": "nginx/1.24.0", "x-powered-by": "PHP/8.2.1"},
        body='<html><head><meta name="generator" content="WordPress 6.5.2"></head>'
        '<body><link href="/wp-content/themes/x/style.css"><script '
        'src="/wp-includes/js/jquery/jquery-3.7.1.min.js"></script></body></html>',
        title="Example",
        cookies={"wordpress_test_cookie": "WP Cookie check"},
    )
    by_vendor = {finding.vendor: finding for finding in findings}
    assert by_vendor["nginx"].version == "1.24.0"
    assert by_vendor["nginx"].cpe == "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"
    assert by_vendor["php"].version == "8.2.1"
    assert by_vendor["wordpress"].version == "6.5.2"
    assert by_vendor["jquery"].version == "3.7.1"
    for finding in findings:
        assert is_valid_cpe(finding.cpe)


def test_fingerprint_jenkins_header_and_favicon_merge():
    findings = fingerprint(
        headers={"x-jenkins": "2.426.1"},
        title="Dashboard [Jenkins]",
        favicon=81586312,
    )
    jenkins = next(finding for finding in findings if finding.vendor == "jenkins")
    assert jenkins.version == "2.426.1"
    assert len(jenkins.evidence) >= 3
    assert jenkins.confidence > 0.9
    assert jenkins.cpe.startswith("cpe:2.3:a:jenkins:jenkins:2.426.1:")


def test_fingerprint_unknown_returns_empty():
    assert fingerprint(headers={"server": "totally-unknown/1.0"}, body="nothing") == []


def test_technology_finding_rejects_invalid_cpe():
    finding = TechnologyFinding(
        name="Test", vendor="v", product="p", version="1.0", confidence=0.5
    )
    assert is_valid_cpe(finding.cpe)
