"""SQLAlchemy 2.0 ORM models for Twilight Eye.

The schema is intentionally normalized around the asset graph::

    Scan → Subdomain → DNS records
                     → Service → Technology → Vulnerability (CVE)
                                → IP

All timestamps are stored as naive UTC for portable SQLite behaviour and are
serialized with a trailing ``Z`` at the API boundary.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    """Naive UTC now, used consistently by SQLite-backed models."""

    return datetime.now(timezone.utc).replace(tzinfo=None)


def new_id() -> str:
    return str(uuid4())


class Base(DeclarativeBase):
    """Declarative base shared by every persisted entity."""


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    target: Mapped[str] = mapped_column(String(253), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending", index=True)
    use_ai: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    deep: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    brute: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    exposure: Mapped[str] = mapped_column(String(16), nullable=False, default="external")
    max_subdomains: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    stats: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    osint: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    subdomains: Mapped[list["Subdomain"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    ips: Mapped[list["IP"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    services: Mapped[list["Service"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    technologies: Mapped[list["Technology"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    ai_reports: Mapped[list["AIReport"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )
    risk_forecasts: Mapped[list["RiskForecast"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )


class Subdomain(Base):
    __tablename__ = "subdomains"
    __table_args__ = (UniqueConstraint("scan_id", "name", name="uq_subdomain_scan_name"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(253), nullable=False, index=True)
    sources: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    wildcard: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    resolved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    osint: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    scan: Mapped[Scan] = relationship(back_populates="subdomains")
    dns_records: Mapped[list["DnsRecord"]] = relationship(
        back_populates="subdomain", cascade="all, delete-orphan", passive_deletes=True
    )
    services: Mapped[list["Service"]] = relationship(
        back_populates="subdomain", cascade="all, delete-orphan", passive_deletes=True
    )


class DnsRecord(Base):
    __tablename__ = "dns_records"
    __table_args__ = (
        UniqueConstraint("subdomain_id", "record_type", "value", name="uq_dns_record"),
        Index("ix_dns_scan_type", "scan_id", "record_type"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    subdomain_id: Mapped[int] = mapped_column(
        ForeignKey("subdomains.id", ondelete="CASCADE"), nullable=False, index=True
    )
    record_type: Mapped[str] = mapped_column(String(10), nullable=False)
    value: Mapped[str] = mapped_column(String(1024), nullable=False)
    priority: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ttl: Mapped[int | None] = mapped_column(Integer, nullable=True)

    subdomain: Mapped[Subdomain] = relationship(back_populates="dns_records")


class IP(Base):
    __tablename__ = "ips"
    __table_args__ = (UniqueConstraint("scan_id", "address", name="uq_ip_scan_address"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    address: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=4)
    osint: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    scan: Mapped[Scan] = relationship(back_populates="ips")
    services: Mapped[list["Service"]] = relationship(back_populates="ip")


class Service(Base):
    __tablename__ = "services"
    __table_args__ = (
        UniqueConstraint("scan_id", "subdomain_id", "port", name="uq_service_scan_host_port"),
        Index("ix_service_scan_port", "scan_id", "port"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    subdomain_id: Mapped[int] = mapped_column(
        ForeignKey("subdomains.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ip_id: Mapped[int | None] = mapped_column(
        ForeignKey("ips.id", ondelete="SET NULL"), nullable=True, index=True
    )
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    scheme: Mapped[str] = mapped_column(String(8), nullable=False, default="https")
    url: Mapped[str] = mapped_column(String(1024), nullable=False)
    open: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    server: Mapped[str | None] = mapped_column(String(256), nullable=True)
    headers: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    tls: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    favicon_hash: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str | None] = mapped_column(String(512), nullable=True)
    probed_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    scan: Mapped[Scan] = relationship(back_populates="services")
    subdomain: Mapped[Subdomain] = relationship(back_populates="services")
    ip: Mapped[IP | None] = relationship(back_populates="services")
    technologies: Mapped[list["Technology"]] = relationship(
        back_populates="service", cascade="all, delete-orphan", passive_deletes=True
    )


class Technology(Base):
    __tablename__ = "technologies"
    __table_args__ = (
        UniqueConstraint("service_id", "cpe", name="uq_technology_service_cpe"),
        Index("ix_technology_scan_product", "scan_id", "vendor", "product"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    service_id: Mapped[int] = mapped_column(
        ForeignKey("services.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    vendor: Mapped[str] = mapped_column(String(128), nullable=False)
    product: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cpe: Mapped[str] = mapped_column(String(256), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    evidence: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)

    service: Mapped[Service] = relationship(back_populates="technologies")
    scan: Mapped[Scan] = relationship(back_populates="technologies")
    vulnerabilities: Mapped[list["Vulnerability"]] = relationship(
        back_populates="technology", cascade="all, delete-orphan", passive_deletes=True
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("scan_id", "technology_id", "cve_id", name="uq_vuln_scan_tech_cve"),
        Index("ix_vuln_scan_cve", "scan_id", "cve_id"),
        Index("ix_vuln_scan_kev_tri", "scan_id", "kev", "tri"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    technology_id: Mapped[int] = mapped_column(
        ForeignKey("technologies.id", ondelete="CASCADE"), nullable=False, index=True
    )
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(256), nullable=True)
    cvss_severity: Mapped[str] = mapped_column(String(16), nullable=False, default="none")
    cwe: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    published: Mapped[str | None] = mapped_column(String(32), nullable=True)
    modified: Mapped[str | None] = mapped_column(String(32), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_due_date: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kev_required_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    tri: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)
    tri_severity: Mapped[str] = mapped_column(String(16), nullable=False, default="none")
    references: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    reference_tags: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    has_public_poc_ref: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False
    )
    match_evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    match_confidence: Mapped[str] = mapped_column(String(16), nullable=False, default="confirmed")
    aliases: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    sources: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    exploit_refs: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    regional_refs: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    score_conflict: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    mitre_attack: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    capec: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    epss_delta: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_spike: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    vex_status: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    vex_justification: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    vex_document: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    ai_applicable: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    ai_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    ai_verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    ai_reasoning: Mapped[str | None] = mapped_column(Text, nullable=True)
    ai_recommendation: Mapped[str | None] = mapped_column(Text, nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="vulnerabilities")
    technology: Mapped[Technology] = relationship(back_populates="vulnerabilities")


class CveTriage(Base):
    """Operator triage memory scoped to a target and optional CPE/product."""

    __tablename__ = "cve_triage"
    __table_args__ = (
        UniqueConstraint(
            "target", "cpe_or_product", "cve_id", name="uq_triage_target_scope_cve"
        ),
        Index("ix_triage_target_cve", "target", "cve_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target: Mapped[str] = mapped_column(String(253), nullable=False, index=True)
    cpe_or_product: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class EpssHistory(Base):
    __tablename__ = "epss_history"
    __table_args__ = (Index("ix_epss_history_cve_time", "cve_id", "recorded_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    epss_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)


class VexRule(Base):
    __tablename__ = "vex_rules"
    __table_args__ = (
        UniqueConstraint(
            "document_id", "cve_id", "product_key", name="uq_vex_document_cve_product"
        ),
        Index("ix_vex_rule_cve", "cve_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    document_id: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    document_name: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    format: Mapped[str] = mapped_column(String(32), nullable=False, default="openvex")
    source: Mapped[str] = mapped_column(String(128), nullable=False, default="upload")
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    product_key: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    product_name: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="under_investigation")
    justification: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    status_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    imported_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class Watchlist(Base):
    __tablename__ = "watchlists"
    __table_args__ = (UniqueConstraint("name", name="uq_watchlist_name"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    query_type: Mapped[str] = mapped_column(String(32), nullable=False, default="keyword")
    query_value: Mapped[str] = mapped_column(String(512), nullable=False)
    min_tri: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class AIReport(Base):
    __tablename__ = "ai_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    model: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    language: Mapped[str] = mapped_column(String(8), nullable=False, default="ru")
    executive_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    triage: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    remediation_plan: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_response: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="ai_reports")


class RiskForecast(Base):
    """Persisted AI attack-surface and dependency risk forecast."""

    __tablename__ = "risk_forecasts"
    __table_args__ = (Index("ix_risk_forecast_scan_created", "scan_id", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    model: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    language: Mapped[str] = mapped_column(String(8), nullable=False, default="ru")
    overall_forecast: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    attack_paths: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    choke_points_analysis: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    dependencies: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    raw_response: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    scan: Mapped[Scan] = relationship(back_populates="risk_forecasts")


class ChatMessage(Base):
    """Persisted AI chat turn with optional UI filter action."""

    __tablename__ = "chat_messages"
    __table_args__ = (Index("ix_chat_scan_created", "scan_id", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False, default="")
    ui_action: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, index=True
    )


class IntelCache(Base):
    __tablename__ = "intel_cache"
    __table_args__ = (Index("ix_intel_cache_expires", "expires_at"),)

    key: Mapped[str] = mapped_column(String(512), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)


__all__ = [
    "AIReport",
    "Base",
    "ChatMessage",
    "CveTriage",
    "DnsRecord",
    "EpssHistory",
    "IP",
    "IntelCache",
    "RiskForecast",
    "Scan",
    "Service",
    "Subdomain",
    "Technology",
    "VexRule",
    "Vulnerability",
    "Watchlist",
    "new_id",
    "utcnow",
]
