from __future__ import annotations

import pytest

from twilight.core.risk import (
    compute_tri,
    normalize_epss,
    risk_breakdown,
    severity_for,
)


@pytest.mark.parametrize(
    ("epss", "expected"),
    [
        (None, 0.0),
        (0.0, 0.0),
        (0.00001, 0.10),
        (0.0009, 0.10),
        (0.001, 0.25),
        (0.009, 0.25),
        (0.01, 0.50),
        (0.099, 0.50),
        (0.1, 0.80),
        (0.499, 0.80),
        (0.5, 1.00),
        (0.97, 1.00),
        (1.0, 1.00),
    ],
)
def test_epss_piecewise_normalization(epss, expected):
    assert normalize_epss(epss) == pytest.approx(expected)


def test_tri_external_formula():
    # 10 * (.45*.8 + .25*.8 + 0) * 1.1 = 6.16
    assert compute_tri(8.0, 0.20, False, "external") == pytest.approx(6.16)


def test_tri_internal_formula_with_kev_floor():
    # Formula alone yields ~5.95 internal; KEV floor must win.
    assert compute_tri(9.8, 0.97, True, "internal") == pytest.approx(8.0)
    assert compute_tri(9.8, 0.97, True, "external") == pytest.approx(10.0)


def test_tri_is_clamped_and_rounded():
    assert compute_tri(10, 1.0, True, "external") == 10.0
    assert compute_tri(0, 0, False, "external") == 0.0
    assert compute_tri(None, None, False, "internal") == 0.0


def test_severity_bands():
    assert severity_for(9.0) == "critical"
    assert severity_for(8.99) == "high"
    assert severity_for(7.0) == "high"
    assert severity_for(4.0) == "medium"
    assert severity_for(0.1) == "low"
    assert severity_for(0) == "none"


def test_risk_breakdown_auditable():
    breakdown = risk_breakdown(8.0, 0.2, False, "external")
    assert breakdown["cvss_n"] == 0.8
    assert breakdown["epss_n"] == 0.8
    assert breakdown["exposure_multiplier"] == 1.1
    assert breakdown["tri"] == pytest.approx(6.16)
    assert breakdown["severity"] == "medium"
