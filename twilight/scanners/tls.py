"""Non-invasive TLS certificate inspection.

The module performs a standard TLS handshake (no vulnerability checks, no
protocol downgrade attacks) and extracts certificate metadata for reporting:
subject/issuer, SANs, validity, key type/size, signature algorithm and the TLS
version/cipher negotiated by the server.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import ssl
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class TlsCertificate:
    subject: str = ""
    issuer: str = ""
    common_name: str = ""
    serial_number: str = ""
    not_before: str | None = None
    not_after: str | None = None
    days_remaining: int | None = None
    expired: bool = False
    self_signed: bool = False
    sans: list[str] = field(default_factory=list)
    signature_algorithm: str = ""
    key_type: str = ""
    key_size: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "common_name": self.common_name,
            "serial_number": self.serial_number,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "days_remaining": self.days_remaining,
            "expired": self.expired,
            "self_signed": self.self_signed,
            "sans": self.sans,
            "signature_algorithm": self.signature_algorithm,
            "key_type": self.key_type,
            "key_size": self.key_size,
        }


@dataclass(slots=True)
class TlsInfo:
    host: str
    port: int
    enabled: bool = False
    version: str | None = None
    cipher: str | None = None
    certificate: TlsCertificate | None = None
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "version": self.version,
            "cipher": self.cipher,
            "certificate": self.certificate.as_dict() if self.certificate else None,
            "error": self.error,
        }


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat(timespec="seconds")


def parse_certificate(der: bytes) -> TlsCertificate:
    """Parse DER bytes into a serializable certificate summary."""

    cert = x509.load_der_x509_certificate(der)
    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    common_name = ""
    for attribute in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        common_name = str(attribute.value)
        break
    not_before = getattr(cert, "not_valid_before_utc", None)
    if not_before is None:
        not_before = _utc(cert.not_valid_before)
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:
        not_after = _utc(cert.not_valid_after)
    now = datetime.now(timezone.utc)
    days_remaining = (not_after - now).days
    sans: list[str] = []
    with suppress(x509.ExtensionNotFound):
        extension = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san = extension.value
        sans.extend(str(name) for name in san.get_values_for_type(x509.DNSName))
        for ip in san.get_values_for_type(x509.IPAddress):
            sans.append(str(ip))
    key_type = ""
    key_size: int | None = None
    public_key = cert.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        key_type = "RSA"
        key_size = public_key.key_size
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        key_type = "EC"
        key_size = public_key.curve.key_size
    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        key_type = "Ed25519"
    elif isinstance(public_key, ed448.Ed448PublicKey):
        key_type = "Ed448"
    elif isinstance(public_key, dsa.DSAPublicKey):
        key_type = "DSA"
        key_size = public_key.key_size
    else:  # pragma: no cover - future algorithms
        key_type = type(public_key).__name__

    signature_algorithm = ""
    try:
        signature_algorithm = cert.signature_algorithm_oid._name  # type: ignore[attr-defined]
    except AttributeError:
        signature_algorithm = cert.signature_algorithm_oid.dotted_string
    if signature_algorithm in {"", "Undefined"}:
        try:
            signature_algorithm = cert.signature_hash_algorithm.name
        except Exception:  # noqa: BLE001
            signature_algorithm = ""

    return TlsCertificate(
        subject=subject,
        issuer=issuer,
        common_name=common_name,
        serial_number=format(cert.serial_number, "x"),
        not_before=_iso(not_before),
        not_after=_iso(not_after),
        days_remaining=days_remaining,
        expired=not_after < now,
        self_signed=subject == issuer,
        sans=sans[:100],
        signature_algorithm=signature_algorithm,
        key_type=key_type,
        key_size=key_size,
    )


async def inspect_tls(
    host: str,
    port: int = 443,
    *,
    timeout: float = 10.0,
    limiter: Any | None = None,
    server_hostname: str | None = None,
) -> TlsInfo:
    """Open a single TLS connection and return certificate + cipher metadata."""

    info = TlsInfo(host=host, port=port)
    if limiter is not None:
        await limiter.acquire()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    except ValueError:  # pragma: no cover - ancient OpenSSL
        logger.debug("TLSv1.2 minimum unavailable; using runtime default")

    sni = server_hostname
    if sni is None:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            sni = host
        else:
            sni = None
    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                host,
                port,
                ssl=context,
                server_hostname=sni,
                ssl_handshake_timeout=max(timeout, 1.0),
            ),
            timeout=timeout,
        )
        del reader
        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is not None:
            info.enabled = True
            info.version = ssl_object.version()
            cipher = ssl_object.cipher()
            if cipher:
                info.cipher = f"{cipher[0]} ({cipher[1]}, {cipher[2]} bits)"
            der = ssl_object.getpeercert(binary_form=True)
            if der:
                info.certificate = parse_certificate(der)
    except (OSError, asyncio.TimeoutError, ssl.SSLError, ValueError) as exc:
        info.error = f"{type(exc).__name__}: {exc}"[:512]
        logger.debug("TLS inspection failed for %s:%s: %s", host, port, exc)
    finally:
        if writer is not None:
            writer.close()
            with suppress(OSError, ssl.SSLError):
                await writer.wait_closed()
    return info


async def inspect_many(
    targets: list[tuple[str, int]],
    *,
    timeout: float = 10.0,
    limiter: Any | None = None,
) -> list[TlsInfo]:
    return await asyncio.gather(
        *(inspect_tls(host, port, timeout=timeout, limiter=limiter) for host, port in targets)
    )


__all__ = ["TlsCertificate", "TlsInfo", "inspect_many", "inspect_tls", "parse_certificate"]
