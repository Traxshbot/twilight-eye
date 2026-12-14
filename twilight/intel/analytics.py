"""CVE provenance, score-conflict detection and ATT&CK/CAPEC mapping."""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping, Sequence

from twilight.intel.regional_feeds import extract_exploit_refs

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
GHSA_RE = re.compile(r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b", re.IGNORECASE)
JVNDB_RE = re.compile(r"\bJVNDB-\d{4}-\d{4,7}\b", re.IGNORECASE)
CERTFR_RE = re.compile(r"\bCERTFR-\d{4}-(?:AVI|ALE|ACT|INC)-\d{3,5}\b", re.IGNORECASE)
EUVD_RE = re.compile(r"\bEUVD-\d{4}-\d{4,7}\b", re.IGNORECASE)

ATTACK_TECHNIQUES: dict[str, dict[str, str]] = {
    "T1190": {"id": "T1190", "name": "Exploit Public-Facing Application"},
    "T1059": {"id": "T1059", "name": "Command and Scripting Interpreter"},
    "T1203": {"id": "T1203", "name": "Exploitation for Client Execution"},
    "T1078": {"id": "T1078", "name": "Valid Accounts"},
    "T1505": {"id": "T1505", "name": "Server Software Component"},
    "T1552": {"id": "T1552", "name": "Unsecured Credentials"},
    "T1027": {"id": "T1027", "name": "Obfuscated Files or Information"},
    "T1105": {"id": "T1105", "name": "Ingress Tool Transfer"},
}

CAPEC_NAMES: dict[str, str] = {
    "CAPEC-1": "Accessing Functionality Not Properly Constrained by ACLs",
    "CAPEC-62": "Cross Site Request Forgery",
    "CAPEC-63": "Cross-Site Scripting (XSS)",
    "CAPEC-66": "SQL Injection",
    "CAPEC-88": "OS Command Injection",
    "CAPEC-115": "Authentication Bypass",
    "CAPEC-126": "Path Traversal",
    "CAPEC-209": "XSS Using MIME Type Mismatch",
    "CAPEC-242": "Code Injection",
    "CAPEC-586": "Object Injection",
    "CAPEC-664": "Server Side Request Forgery",
}

CWE_MAP: dict[str, dict[str, list[str]]] = {
    "CWE-20": {"capec": ["CAPEC-1"], "attack": ["T1190"]},
    "CWE-22": {"capec": ["CAPEC-126"], "attack": ["T1190"]},
    "CWE-77": {"capec": ["CAPEC-88"], "attack": ["T1059", "T1190"]},
    "CWE-78": {"capec": ["CAPEC-88"], "attack": ["T1059", "T1190"]},
    "CWE-79": {"capec": ["CAPEC-63", "CAPEC-209"], "attack": ["T1059", "T1190"]},
    "CWE-89": {"capec": ["CAPEC-66"], "attack": ["T1190"]},
    "CWE-94": {"capec": ["CAPEC-242"], "attack": ["T1059", "T1190"]},
    "CWE-119": {"capec": ["CAPEC-1"], "attack": ["T1203", "T1190"]},
    "CWE-120": {"capec": ["CAPEC-1"], "attack": ["T1203", "T1190"]},
    "CWE-125": {"capec": ["CAPEC-1"], "attack": ["T1203"]},
    "CWE-287": {"capec": ["CAPEC-115"], "attack": ["T1078", "T1190"]},
    "CWE-306": {"capec": ["CAPEC-115"], "attack": ["T1078", "T1190"]},
    "CWE-352": {"capec": ["CAPEC-62"], "attack": ["T1190"]},
    "CWE-416": {"capec": ["CAPEC-1"], "attack": ["T1203"]},
    "CWE-434": {"capec": ["CAPEC-1"], "attack": ["T1505", "T1190"]},
    "CWE-476": {"capec": ["CAPEC-1"], "attack": ["T1203"]},
    "CWE-502": {"capec": ["CAPEC-586"], "attack": ["T1059", "T1190"]},
    "CWE-918": {"capec": ["CAPEC-664"], "attack": ["T1190"]},
}


def _unique(values: Iterable[Any]) -> list[str]:
    return list(dict.fromkeys(str(value) for value in values if value))


def merge_aliases(
    item: Mapping[str, Any],
    regional_refs: Sequence[Mapping[str, Any]] | None = None,
) -> list[str]:
    values: list[str] = [
        str(item.get("cve_id") or ""),
        *(str(alias) for alias in item.get("aliases") or []),
        str(item.get("ghsa_id") or ""),
        str(item.get("jvndb_id") or ""),
        str(item.get("euvd_id") or ""),
        str(item.get("certfr_id") or ""),
    ]
    for advisory in regional_refs or []:
        values.append(str(advisory.get("advisory_id") or advisory.get("id") or ""))
        values.extend(str(value) for value in advisory.get("cve_ids") or [])
    joined = " ".join(values)
    values.extend(match.upper() for match in CVE_RE.findall(joined))
    values.extend(match.upper() for match in GHSA_RE.findall(joined))
    values.extend(match.upper() for match in JVNDB_RE.findall(joined))
    values.extend(match.upper() for match in EUVD_RE.findall(joined))
    values.extend(match.upper() for match in CERTFR_RE.findall(joined))
    return sorted(_unique(values))


def detect_score_conflict(
    item: Mapping[str, Any],
    regional_refs: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    nvd = item.get("nvd_cvss")
    if nvd is None:
        nvd = item.get("cvss_score")
    cna = item.get("cna_cvss")
    if cna is None:
        for advisory in regional_refs or []:
            value = advisory.get("cvss_score")
            if value is not None:
                cna = value
                break
    try:
        nvd_value = float(nvd) if nvd is not None else None
        cna_value = float(cna) if cna is not None else None
    except (TypeError, ValueError):
        return {"has_conflict": False, "nvd": None, "cna": None, "diff": 0.0}
    if nvd_value is None or cna_value is None:
        return {
            "has_conflict": False,
            "nvd": nvd_value,
            "cna": cna_value,
            "diff": 0.0,
        }
    difference = round(abs(nvd_value - cna_value), 2)
    return {
        "has_conflict": difference >= 1.5,
        "nvd": nvd_value,
        "cna": cna_value,
        "diff": difference,
    }


def map_weaknesses(cwe_ids: Iterable[Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    techniques: dict[str, dict[str, Any]] = {}
    capec: dict[str, dict[str, Any]] = {}
    for raw in cwe_ids or []:
        cwe = str(raw).upper()
        mapping = CWE_MAP.get(cwe)
        if not mapping:
            continue
        for attack_id in mapping.get("attack", []):
            technique = ATTACK_TECHNIQUES.get(attack_id)
            if technique:
                techniques[attack_id] = {**technique, "cwe": cwe}
        for capec_id in mapping.get("capec", []):
            capec[capec_id] = {
                "id": capec_id,
                "name": CAPEC_NAMES.get(capec_id, capec_id),
                "cwe": cwe,
            }
    return list(techniques.values()), list(capec.values())


def enrich_item(
    item: Mapping[str, Any],
    *,
    regional_refs: Sequence[Mapping[str, Any]] | None = None,
    exploit_refs: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Attach provenance, scoring conflict, MITRE/CAPEC and exploit metadata."""

    payload = dict(item)
    refs = [dict(ref) for ref in (regional_refs or [])]
    existing_refs = [
        dict(ref) for ref in (payload.get("regional_refs") or []) if isinstance(ref, Mapping)
    ]
    for ref in existing_refs:
        if ref not in refs:
            refs.append(ref)
    payload["regional_refs"] = refs
    payload["aliases"] = merge_aliases(payload, refs)
    source_values: list[str] = []
    for value in [payload.get("source"), *(payload.get("sources") or [])]:
        if value:
            source_values.append(str(value))
    for ref in refs:
        if ref.get("source"):
            source_values.append(str(ref["source"]))
    payload["sources"] = sorted(set(source_values))
    if payload.get("nvd_cvss") is not None or payload.get("cna_cvss") is not None:
        payload["sources"] = sorted(set(payload["sources"]) | {"CVE 5.0"})
    payload["score_conflict"] = detect_score_conflict(payload, refs)
    techniques, capec = map_weaknesses(payload.get("cwe") or [])
    payload["mitre_attack"] = techniques
    payload["capec"] = capec
    all_refs = [
        *(payload.get("exploit_refs") or []),
        *(exploit_refs or []),
    ]
    all_refs.extend(extract_exploit_refs(payload.get("references") or []))
    deduped: dict[tuple[str, str], dict[str, Any]] = {}
    for ref in all_refs:
        if not isinstance(ref, Mapping):
            continue
        key = (str(ref.get("type") or ""), str(ref.get("id") or ref.get("url") or ""))
        if key[0] and key[1]:
            deduped[key] = dict(ref)
    payload["exploit_refs"] = sorted(
        deduped.values(), key=lambda ref: (str(ref.get("type")), str(ref.get("id")))
    )
    return payload


__all__ = [
    "CWE_MAP",
    "detect_score_conflict",
    "enrich_item",
    "map_weaknesses",
    "merge_aliases",
]
