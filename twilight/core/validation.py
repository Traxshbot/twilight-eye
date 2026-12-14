"""Shared validation and normalization helpers."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$"
)
_URL_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)


class TargetValidationError(ValueError):
    """Raised when a scan target is not a safe registrable domain."""


def normalize_domain(value: str) -> str:
    """Normalize a domain or URL-like target into a lowercase ASCII name.

    Wildcards are stripped (``*.example.com`` → ``example.com``), trailing dots
    removed and IDN labels converted to punycode.  IP addresses are rejected:
    Twilight Eye inventories domains, not arbitrary network ranges.
    """

    if value is None:
        raise TargetValidationError("target is required")
    raw = value.strip().lower()
    if not raw:
        raise TargetValidationError("target is required")
    if _URL_SCHEME_RE.match(raw):
        parsed = urlparse(raw)
        raw = parsed.hostname or ""
    if raw.startswith("*."):
        raw = raw[2:]
    raw = raw.rstrip(".").strip()
    if "/" in raw or "@" in raw or " " in raw:
        raise TargetValidationError(f"invalid domain: {value!r}")
    try:
        parsed_address = ipaddress.ip_address(raw)
    except ValueError:
        parsed_address = None
    if parsed_address is not None:
        raise TargetValidationError("IP addresses are not valid scan targets; use a domain name")
    try:
        ascii_name = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise TargetValidationError(f"invalid internationalized domain: {value!r}") from exc
    if len(ascii_name) > 253 or "." not in ascii_name:
        raise TargetValidationError(f"invalid domain: {value!r}")
    if not _DOMAIN_RE.match(ascii_name):
        raise TargetValidationError(f"invalid domain: {value!r}")
    labels = ascii_name.split(".")
    if any(not label for label in labels):
        raise TargetValidationError(f"invalid domain: {value!r}")
    if labels[-1].isdigit():
        raise TargetValidationError("IP addresses are not valid scan targets")
    return ascii_name


def is_within_domain(name: str, domain: str) -> bool:
    """Return True iff ``name`` equals ``domain`` or is a true subdomain.

    The check prevents certificate-transparency name confusion such as
    ``evilexample.com`` matching ``example.com`` via a naive suffix test.
    """

    candidate = name.strip().lower().rstrip(".")
    root = domain.strip().lower().rstrip(".")
    if not candidate or not root:
        return False
    if candidate.startswith("*."):
        candidate = candidate[2:]
    return candidate == root or candidate.endswith(f".{root}")


def normalize_hostname(name: str) -> str | None:
    """Normalize a CT/DNS hostname, returning ``None`` for invalid entries."""

    raw = name.strip().lower().rstrip(".")
    if raw.startswith("*."):
        raw = raw[2:]
    if not raw or len(raw) > 253:
        return None
    if "@" in raw or " " in raw or "/" in raw or ":" in raw and not _is_ipv6(raw):
        return None
    try:
        ascii_name = raw.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if not _DOMAIN_RE.match(ascii_name):
        return None
    return ascii_name


def _is_ipv6(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv6Address)
    except ValueError:
        return False


def safe_port(port: int) -> bool:
    return 1 <= int(port) <= 65535


def is_public_address(value: str) -> bool:
    """Return True only for globally routable unicast addresses.

    Used before HTTP probing to prevent SSRF via hostile DNS records pointing at
    loopback, RFC1918, link-local, CGNAT or cloud metadata endpoints.
    """

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return bool(
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
    )


def all_addresses_public(values: list[str]) -> bool:
    return bool(values) and all(is_public_address(value) for value in values)
