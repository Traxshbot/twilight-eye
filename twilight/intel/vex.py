"""OpenVEX and CSAF 2.0 VEX parsing plus asset applicability matching."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
GHSA_RE = re.compile(r"\bGHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}\b", re.IGNORECASE)
VALID_STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}
STATUS_ALIASES = {
    "not_affected": "not_affected",
    "notaffected": "not_affected",
    "known_not_affected": "not_affected",
    "affected": "affected",
    "known_affected": "affected",
    "fixed": "fixed",
    "under_investigation": "under_investigation",
    "underinvestigation": "under_investigation",
}


@dataclass(slots=True)
class VexStatement:
    cve_id: str
    product_key: str = ""
    product_name: str = ""
    status: str = "under_investigation"
    justification: str = ""
    status_notes: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "product_key": self.product_key,
            "product_name": self.product_name,
            "status": self.status,
            "justification": self.justification,
            "status_notes": self.status_notes,
        }


@dataclass(slots=True)
class VexDocument:
    document_id: str
    document_name: str
    format: str
    statements: list[VexStatement] = field(default_factory=list)
    source: str = "upload"

    def as_dict(self) -> dict[str, Any]:
        return {
            "document_id": self.document_id,
            "document_name": self.document_name,
            "format": self.format,
            "source": self.source,
            "statements": [statement.as_dict() for statement in self.statements],
        }


def _normalize_status(value: Any) -> str:
    return STATUS_ALIASES.get(str(value or "").strip().lower(), "under_investigation")


def _vulnerability_id(value: Any) -> str:
    if isinstance(value, Mapping):
        value = value.get("name") or value.get("@id") or value.get("id") or ""
    text = str(value or "")
    cve = CVE_RE.search(text)
    if cve:
        return cve.group(0).upper()
    ghsa = GHSA_RE.search(text)
    if ghsa:
        return ghsa.group(0).upper()
    return text.strip()


def _product_key(product: Any) -> tuple[str, str]:
    if isinstance(product, str):
        return product.strip(), product.strip()
    if not isinstance(product, Mapping):
        return "", ""
    identifiers = product.get("identifiers")
    keys: list[str] = []
    if isinstance(identifiers, Mapping):
        keys.extend(str(value) for value in identifiers.values() if value)
    for key in ("@id", "id", "purl", "cpe"):
        value = product.get(key)
        if value:
            keys.append(str(value))
    helper = product.get("product_identification_helper")
    if isinstance(helper, Mapping):
        for key in ("cpe", "purl"):
            if helper.get(key):
                keys.append(str(helper[key]))
    for key in ("product_id", "productId"):
        value = product.get(key)
        if value:
            keys.append(str(value))
    names: list[str] = []
    for key in ("name", "product_name", "product"):
        if product.get(key):
            names.append(str(product[key]))
    return (keys[0] if keys else "").strip(), (names[0] if names else (keys[0] if keys else "")).strip()


def _openvex(payload: Mapping[str, Any]) -> list[VexStatement]:
    statements: list[VexStatement] = []
    for entry in payload.get("statements") or []:
        if not isinstance(entry, Mapping):
            continue
        cve = _vulnerability_id(entry.get("vulnerability"))
        if not cve:
            continue
        products = entry.get("products") or []
        if not products:
            products = [{}]
        for product in products:
            key, name = _product_key(product)
            statements.append(
                VexStatement(
                    cve_id=cve,
                    product_key=key.lower(),
                    product_name=name,
                    status=_normalize_status(entry.get("status")),
                    justification=str(entry.get("justification") or ""),
                    status_notes=str(entry.get("status_notes") or entry.get("impact_statement") or ""),
                )
            )
    return statements


def _csaf_products(payload: Mapping[str, Any]) -> dict[str, tuple[str, str]]:
    products: dict[str, tuple[str, str]] = {}

    def walk(node: Any) -> None:
        if not isinstance(node, Mapping):
            return
        product = node.get("product")
        if isinstance(product, Mapping):
            product_id = str(product.get("product_id") or product.get("productId") or "")
            key, name = _product_key(product)
            if product_id:
                products[product_id] = (key.lower(), name)
        if node.get("product_id") or node.get("productId"):
            key, name = _product_key(node)
            products[str(node.get("product_id") or node.get("productId"))] = (key.lower(), name)
        for branch in node.get("branches") or []:
            walk(branch)
        for child in node.get("products") or []:
            walk(child)

    walk(payload.get("product_tree") or {})
    return products


def _csaf(payload: Mapping[str, Any]) -> list[VexStatement]:
    products = _csaf_products(payload)
    statements: list[VexStatement] = []
    for vulnerability in payload.get("vulnerabilities") or []:
        if not isinstance(vulnerability, Mapping):
            continue
        cve = _vulnerability_id(
            vulnerability.get("cve")
            or vulnerability.get("id")
            or vulnerability.get("vulnerability")
        )
        if not cve:
            continue
        notes = " ".join(
            str(threat.get("details") or "")
            for threat in vulnerability.get("threats") or []
            if isinstance(threat, Mapping)
        ).strip()
        product_status = vulnerability.get("product_status") or {}
        if not isinstance(product_status, Mapping):
            continue
        for category, product_ids in product_status.items():
            status = _normalize_status(category)
            for product_id in product_ids or []:
                key, name = products.get(str(product_id), ("", str(product_id)))
                statements.append(
                    VexStatement(
                        cve_id=cve,
                        product_key=key,
                        product_name=name,
                        status=status,
                        justification=str(
                            vulnerability.get("justification")
                            or vulnerability.get("impact_statement")
                            or ""
                        ),
                        status_notes=notes,
                    )
                )
    return statements


def parse_vex_document(
    payload: str | bytes | Mapping[str, Any],
    *,
    source: str = "upload",
    document_name: str = "",
) -> VexDocument:
    if isinstance(payload, (str, bytes)):
        try:
            data = json.loads(
                payload.decode("utf-8", errors="replace")
                if isinstance(payload, bytes)
                else payload
            )
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid VEX JSON: {exc}") from exc
    else:
        data = dict(payload)
    if not isinstance(data, Mapping):
        raise ValueError("VEX document must be a JSON object")
    if isinstance(data.get("statements"), list):
        doc_id = str(data.get("@id") or data.get("id") or hashlib.sha256(
            json.dumps(data, sort_keys=True, default=str).encode()
        ).hexdigest()[:24])
        statements = _openvex(data)
        return VexDocument(
            document_id=doc_id,
            document_name=document_name or str(data.get("name") or doc_id),
            format="openvex",
            statements=statements,
            source=source,
        )
    if isinstance(data.get("document"), Mapping) or isinstance(
        data.get("product_tree"), Mapping
    ):
        document = data.get("document") if isinstance(data.get("document"), Mapping) else {}
        doc_id = str(
            data.get("document", {}).get("tracking", {}).get("id")
            if isinstance(data.get("document"), Mapping)
            else ""
        ) or hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()[:24]
        statements = _csaf(data)
        return VexDocument(
            document_id=doc_id,
            document_name=document_name
            or str(document.get("title") or document.get("category") or doc_id),
            format="csaf",
            statements=statements,
            source=source,
        )
    raise ValueError("unsupported VEX document: expected OpenVEX statements or CSAF document")


def _matches_product(
    statement: VexStatement,
    *,
    cve_id: str,
    cpes: Iterable[str],
    products: Iterable[str],
) -> bool:
    if statement.cve_id.upper() != str(cve_id or "").upper():
        return False
    scope = statement.product_key.lower().strip()
    if not scope:
        return True
    candidates = {
        str(value).lower().strip()
        for value in [*cpes, *products]
        if str(value).strip()
    }
    if scope in candidates:
        return True
    for candidate in candidates:
        if scope and (scope in candidate or candidate in scope):
            return True
    return False


def vex_status_for(
    item: Mapping[str, Any],
    rules: Sequence[VexStatement | Mapping[str, Any]],
) -> dict[str, Any]:
    cve = str(item.get("cve_id") or "").upper()
    cpes: list[str] = []
    products: list[str] = []
    for affected in item.get("affected") or []:
        if not isinstance(affected, Mapping):
            continue
        for key in ("cpe", "criteria"):
            if affected.get(key):
                cpes.append(str(affected[key]))
        for key in ("product", "technology", "package", "name"):
            if affected.get(key):
                products.append(str(affected[key]))
    for key in ("cpe", "product"):
        if item.get(key):
            products.append(str(item[key]))
    for raw in rules:
        statement = raw if isinstance(raw, VexStatement) else VexStatement(
            cve_id=str(raw.get("cve_id") or ""),
            product_key=str(raw.get("product_key") or ""),
            product_name=str(raw.get("product_name") or ""),
            status=str(raw.get("status") or "under_investigation"),
            justification=str(raw.get("justification") or ""),
            status_notes=str(raw.get("status_notes") or ""),
        )
        if _matches_product(statement, cve_id=cve, cpes=cpes, products=products):
            document = ""
            if isinstance(raw, Mapping):
                document = str(
                    raw.get("document_name")
                    or raw.get("document_id")
                    or ""
                )
            return {
                "vex_status": statement.status,
                "vex_justification": statement.justification,
                "vex_document": document or statement.status_notes,
            }
    return {"vex_status": "", "vex_justification": "", "vex_document": ""}


__all__ = [
    "VexDocument",
    "VexStatement",
    "parse_vex_document",
    "vex_status_for",
]
