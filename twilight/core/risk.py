"""Twilight Risk Index (TRI).

Canonical formula from the product specification::

    TRI = 10 × (0.45·CVSSₙ + 0.25·EPSSₙ + 0.30·KEV) × exposure
    exposure: external = 1.1, internal = 0.6
    CISA KEV floor = 8.0
    EPSSₙ piecewise:
        >= 0.50  -> 1.00
        >= 0.10  -> 0.80
        >= 0.01  -> 0.50
        >= 0.001 -> 0.25
        >  0     -> 0.10
        0        -> 0.00
"""

from __future__ import annotations

from typing import Literal

Exposure = Literal["external", "internal"]

EXPOSURE_MULTIPLIER: dict[str, float] = {"external": 1.1, "internal": 0.6}
KEV_FLOOR = 8.0
CVSS_WEIGHT = 0.45
EPSS_WEIGHT = 0.25
KEV_WEIGHT = 0.30
EPSS_SPIKE_BONUS = 0.5

# Descending thresholds; the first matching tier wins.
EPSS_TIERS: tuple[tuple[float, float], ...] = (
    (0.50, 1.00),
    (0.10, 0.80),
    (0.01, 0.50),
    (0.001, 0.25),
    (0.0001, 0.10),
)


def clamp(value: float, low: float = 0.0, high: float = 10.0) -> float:
    return max(low, min(high, value))


def normalize_epss(epss: float | None) -> float:
    """Piecewise-normalize an EPSS probability into the 0..1 risk weight."""

    if epss is None:
        return 0.0
    try:
        probability = float(epss)
    except (TypeError, ValueError):
        return 0.0
    if probability <= 0:
        return 0.0
    for threshold, weight in EPSS_TIERS:
        if probability >= threshold:
            return weight
    return 0.10


def normalize_cvss(cvss: float | None) -> float:
    if cvss is None:
        return 0.0
    try:
        score = float(cvss)
    except (TypeError, ValueError):
        return 0.0
    return clamp(score, 0.0, 10.0) / 10.0


def compute_tri(
    cvss: float | None,
    epss: float | None,
    kev: bool,
    exposure: Exposure = "external",
    *,
    epss_spike: bool = False,
) -> float:
    """Compute the 0..10 Twilight Risk Index.

    The score is rounded to two decimals after applying the KEV floor so the
    deterministic value can be persisted and displayed consistently.
    """

    multiplier = EXPOSURE_MULTIPLIER.get(exposure, EXPOSURE_MULTIPLIER["external"])
    kev_weight = 1.0 if kev else 0.0
    raw = 10.0 * (
        CVSS_WEIGHT * normalize_cvss(cvss)
        + EPSS_WEIGHT * normalize_epss(epss)
        + KEV_WEIGHT * kev_weight
    ) * multiplier
    score = clamp(raw)
    if kev:
        score = max(score, KEV_FLOOR)
    if epss_spike:
        score = clamp(score + EPSS_SPIKE_BONUS)
    return round(clamp(score), 2)


def severity_for(score: float) -> str:
    """Map a TRI (or CVSS) score to the documented severity bands."""

    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def severity_rank(severity: str) -> int:
    return {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(
        severity.lower(), 0
    )


def cvss_severity(cvss: float | None) -> str:
    if cvss is None:
        return "none"
    return severity_for(float(cvss))


def risk_breakdown(
    cvss: float | None,
    epss: float | None,
    kev: bool,
    exposure: Exposure = "external",
    *,
    epss_spike: bool = False,
) -> dict[str, float | bool | str]:
    """Return the full, auditable risk calculation for UI/API consumers."""

    cvss_normalized = normalize_cvss(cvss)
    epss_normalized = normalize_epss(epss)
    kev_weight = 1.0 if kev else 0.0
    multiplier = EXPOSURE_MULTIPLIER.get(exposure, EXPOSURE_MULTIPLIER["external"])
    weighted = (
        CVSS_WEIGHT * cvss_normalized
        + EPSS_WEIGHT * epss_normalized
        + KEV_WEIGHT * kev_weight
    )
    tri = compute_tri(
        cvss, epss, kev, exposure, epss_spike=epss_spike
    )
    return {
        "cvss_n": round(cvss_normalized, 4),
        "epss_n": epss_normalized,
        "kev": bool(kev),
        "weighted": round(weighted, 4),
        "exposure": exposure,
        "exposure_multiplier": multiplier,
        "tri": tri,
        "severity": severity_for(tri),
        "kev_floor_applied": bool(kev and tri >= KEV_FLOOR),
        "epss_spike": bool(epss_spike),
        "epss_spike_bonus": EPSS_SPIKE_BONUS if epss_spike else 0.0,
    }
