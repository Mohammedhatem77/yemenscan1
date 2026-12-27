"""
Database Models Module for YemenScan.

Defines normalized SQLAlchemy ORM models according to official reference security
standards: Targets, ScanSessions, Assets, VulnerabilityCatalog, FindingCVELink,
VulnerabilityFindings, CWEDefinition, CISAKEVEntry, EnrichmentSyncMetadata,
AIReports, and SystemSettings.
"""

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from database import Base

# Dialect-adaptive JSONB type (defaults to JSONB on PostgreSQL, falls back to JSON elsewhere)
JSON_TYPE = JSON().with_variant(JSONB, "postgresql")


def utc_now() -> datetime:
    """Helper to return current UTC timestamp."""
    return datetime.now(timezone.utc)


class Targets(Base):
    """
    Targets Table.
    Stores domains and targets tracked by YemenScan, strictly scoped per owner.
    Uniqueness is enforced on (owner_id, domain_name) so different users can scan
    the same domain independently without cross-user target/data mixing.
    """
    __tablename__ = "targets"
    __table_args__ = (
        UniqueConstraint("owner_id", "domain_name", name="uq_targets_owner_domain"),
        Index("ix_targets_domain_name_lookup", "domain_name"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    domain_name = Column(String(255), nullable=False)
    organization = Column(String(255), nullable=True)
    description = Column(Text, nullable=True)
    last_scanned_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=func.now(), nullable=False)

    # Ownership Isolation (RBAC — DB3-compatible NOT NULL + RESTRICT)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True)

    # Relationships
    owner = relationship("User", back_populates="targets")
    scan_sessions = relationship(
        "ScanSessions",
        back_populates="target",
        cascade="all, delete-orphan",
        passive_deletes=True
    )

    def __repr__(self) -> str:
        return f"<Target(id={self.id}, owner_id={self.owner_id}, domain='{self.domain_name}')>"


class ScanSessions(Base):
    """
    ScanSessions Table.
    Tracks individual scan lifecycle executions, associating them with a target
    and an authoritative non-null owner_id in PostgreSQL.
    """
    __tablename__ = "scan_sessions"
    __table_args__ = (
        Index("ix_scan_sessions_owner_started", "owner_id", "started_at"),
        Index("ix_scan_sessions_status", "status"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(100), unique=True, index=True, nullable=False)
    target_id = Column(
        Integer,
        ForeignKey("targets.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    status = Column(String(50), nullable=False, default="pending")  # pending, queued, running, completed, failed, stopped
    current_stage = Column(String(50), nullable=True)
    progress = Column(Integer, default=0, nullable=False)
    stats_summary = Column(JSON_TYPE, nullable=True)
    execution_logs = Column(JSON_TYPE, nullable=True)
    started_at = Column(DateTime(timezone=True), default=func.now(), nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    # Ownership Isolation (RBAC — DB3-compatible NOT NULL + RESTRICT)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True)

    # Relationships
    owner = relationship("User", back_populates="scan_sessions")
    target = relationship("Targets", back_populates="scan_sessions")
    assets = relationship(
        "Assets",
        back_populates="session",
        cascade="all, delete-orphan",
        passive_deletes=True
    )
    findings = relationship(
        "VulnerabilityFindings",
        back_populates="session",
        cascade="all, delete-orphan",
        passive_deletes=True
    )
    ai_reports = relationship(
        "AIReports",
        back_populates="session",
        cascade="all, delete-orphan",
        passive_deletes=True
    )

    def __repr__(self) -> str:
        return f"<ScanSession(scan_id='{self.scan_id}', status='{self.status}')>"


class Assets(Base):
    """
    Assets Table.
    Stores discovered subdomains, endpoints, open ports, and tech stacks for a scan session.
    """
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(
        String(100),
        ForeignKey("scan_sessions.scan_id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    url = Column(String(2048), nullable=False)
    open_ports = Column(Text, nullable=True)
    tech_stack = Column(JSON_TYPE, nullable=True)
    is_api = Column(Boolean, default=False, nullable=False)
    asset_type = Column(String(50), default="web_service", nullable=True)
    status_code = Column(Integer, nullable=True)

    # Relationships
    session = relationship("ScanSessions", back_populates="assets")

    def __repr__(self) -> str:
        return f"<Asset(id={self.id}, url='{self.url}', is_api={self.is_api})>"


class VulnerabilityCatalog(Base):
    """
    VulnerabilityCatalog Table.
    Master encyclopedia of reference vulnerability records keyed by official CVE ID
    (for CVE findings) or normalized non-CVE title. Stores ONLY officially verified
    reference metrics (NIST NVD, MITRE CVE Program, MITRE CWE, OWASP 2025/2021/API 2023,
    FIRST EPSS, CISA KEV) with full per-source provenance and explicit missing-data states.

    Note: `risk_priority` is deprecated and kept nullable solely for non-destructive
    schema compatibility; custom risk formulas are strictly prohibited.
    """
    __tablename__ = "vulnerability_catalog"

    id = Column(Integer, primary_key=True, autoincrement=True)
    cve_id = Column(String(50), unique=True, index=True, nullable=True)
    cve_ids = Column(JSON_TYPE, nullable=True)
    cwe_id = Column(String(50), index=True, nullable=True)
    cwe_ids = Column(JSON_TYPE, nullable=True)
    cwe_status = Column(String(30), default="UNAVAILABLE", nullable=False)
    nvd_cwe_placeholders = Column(JSON_TYPE, nullable=True)

    # Official Published CVSS Reference Fields (ZERO local calculation/defaults)
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(255), nullable=True)
    cvss_version = Column(String(10), nullable=True)
    cvss_severity = Column(String(20), nullable=True)
    cvss_source = Column(String(120), nullable=True)
    cvss_source_type = Column(String(50), nullable=True)
    cvss_reference_url = Column(String(500), nullable=True)
    cvss_fetched_at = Column(DateTime(timezone=True), nullable=True)
    cvss_last_modified = Column(String(60), nullable=True)
    cvss_status = Column(String(30), default="UNAVAILABLE", nullable=False, index=True)
    cvss_assessments = Column(JSON_TYPE, nullable=True)

    # Official OWASP Classifications (Web 2025 primary + Web 2021 historical + API 2023 context-only)
    owasp_category = Column(String(255), index=True, nullable=True)
    owasp_api_category = Column(String(255), nullable=True)
    owasp_2025_categories = Column(JSON_TYPE, nullable=True)
    owasp_2021_categories = Column(JSON_TYPE, nullable=True)
    owasp_api_2023_categories = Column(JSON_TYPE, nullable=True)
    owasp_mapping_version = Column(String(120), nullable=True)
    owasp_mapping_source = Column(String(160), nullable=True)
    owasp_status = Column(String(30), default="UNAVAILABLE", nullable=False)

    severity = Column(String(20), nullable=True)
    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    standard_remediation = Column(Text, nullable=True)
    reference_links = Column(JSON_TYPE, nullable=True)

    # Official CISA KEV (Tri-state: True / False / None)
    is_cisa_kev = Column(Boolean, default=None, nullable=True, index=True)
    kev_status = Column(String(30), default="NOT_APPLICABLE", nullable=False)
    kev_checked_at = Column(DateTime(timezone=True), nullable=True)
    cisa_kev_date_added = Column(String(30), nullable=True)
    cisa_kev_due_date = Column(String(30), nullable=True)
    cisa_ransomware_use = Column(String(50), nullable=True)

    # Official FIRST.org EPSS (Independent Daily Sync)
    epss_score = Column(Float, nullable=True)
    epss_percentile = Column(Float, nullable=True)
    epss_date = Column(String(30), nullable=True)
    epss_status = Column(String(30), default="NOT_APPLICABLE", nullable=False)
    epss_fetched_at = Column(DateTime(timezone=True), nullable=True)

    # Deprecated column kept nullable for non-destructive compatibility (always None)
    risk_priority = Column(String(100), nullable=True)

    # Official Lifecycle & Per-Source Provenance
    vuln_status = Column(String(50), nullable=True)
    is_disputed = Column(Boolean, default=False, nullable=False)
    enrichment_status = Column(String(30), default="PENDING", nullable=False, index=True)
    enrichment_source = Column(String(160), nullable=True)
    enrichment_error = Column(Text, nullable=True)
    source_provenance = Column(JSON_TYPE, nullable=True)
    legacy_audit_snapshot = Column(JSON_TYPE, nullable=True)
    last_enriched_at = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    findings = relationship("VulnerabilityFindings", back_populates="catalog_entry")
    finding_links = relationship(
        "FindingCVELink",
        back_populates="catalog_entry",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def __repr__(self) -> str:
        return f"<VulnerabilityCatalog(id={self.id}, cve='{self.cve_id}', title='{self.title}')>"


class FindingCVELink(Base):
    """
    FindingCVELink Join Table.
    Supports findings associated with multiple CVEs while keeping each CVE's
    reference record (CVSS, EPSS, KEV, CWE, status, provenance) completely
    independent in `vulnerability_catalog` (never merged or averaged).
    """
    __tablename__ = "finding_cve_links"
    __table_args__ = (
        UniqueConstraint("finding_id", "cve_id", name="uq_finding_cve_links_finding_cve"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(
        Integer,
        ForeignKey("vulnerability_findings.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    catalog_id = Column(
        Integer,
        ForeignKey("vulnerability_catalog.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    cve_id = Column(String(50), nullable=False, index=True)
    is_primary = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=func.now(), nullable=False)

    finding = relationship("VulnerabilityFindings", back_populates="cve_links")
    catalog_entry = relationship("VulnerabilityCatalog", back_populates="finding_links")

    def __repr__(self) -> str:
        return f"<FindingCVELink(finding_id={self.finding_id}, cve='{self.cve_id}')>"


class CWEDefinition(Base):
    """
    CWEDefinition Table.
    Authoritative local reference mirror of official MITRE CWE definitions
    (versioned, including Status & MappingNotes.Usage) mapped directly to
    OWASP Top 10:2025, OWASP Top 10:2021, and OWASP API Security Top 10:2023.
    Contains ZERO default CVSS scores or vectors.
    """
    __tablename__ = "cwe_definitions"

    cwe_id = Column(String(20), primary_key=True)
    name = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    abstraction = Column(String(50), nullable=True)
    status = Column(String(50), nullable=True)
    cwe_version = Column(String(20), nullable=True)
    mapping_usage = Column(String(50), nullable=True)
    mapping_rationale = Column(Text, nullable=True)
    owasp_2025 = Column(JSON_TYPE, nullable=True)
    owasp_2021 = Column(String(120), index=True, nullable=True)
    owasp_2021_list = Column(JSON_TYPE, nullable=True)
    owasp_api_2023 = Column(String(120), nullable=True)
    owasp_api_2023_list = Column(JSON_TYPE, nullable=True)
    remediation = Column(Text, nullable=True)
    parent_cwe_ids = Column(JSON_TYPE, nullable=True)
    source = Column(String(50), default="mitre_cwe_official", nullable=False)
    source_url = Column(String(500), nullable=True)
    updated_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now(), nullable=False)

    def __repr__(self) -> str:
        return f"<CWEDefinition(cwe_id='{self.cwe_id}', version='{self.cwe_version}', status='{self.status}')>"


class CISAKEVEntry(Base):
    """
    CISAKEVEntry Table.
    Atomic local mirror of the official CISA Known Exploited Vulnerabilities
    (KEV) JSON catalog. Tracks withdrawn entries via `is_active` and `removed_at`
    without losing audit history.
    """
    __tablename__ = "cisa_kev_entries"

    cve_id = Column(String(50), primary_key=True)
    vendor_project = Column(String(255), nullable=True)
    product = Column(String(255), nullable=True)
    vulnerability_name = Column(String(500), nullable=True)
    short_description = Column(Text, nullable=True)
    required_action = Column(Text, nullable=True)
    date_added = Column(String(30), nullable=True)
    due_date = Column(String(30), nullable=True)
    known_ransomware_campaign_use = Column(String(50), nullable=True, index=True)
    cwe_ids = Column(JSON_TYPE, nullable=True)
    notes = Column(Text, nullable=True)
    catalog_version = Column(String(50), nullable=True)
    date_released = Column(String(30), nullable=True)
    source_url = Column(String(500), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False, index=True)
    removed_at = Column(DateTime(timezone=True), nullable=True)
    synced_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now(), nullable=False)

    def __repr__(self) -> str:
        return f"<CISAKEVEntry(cve_id='{self.cve_id}', active={self.is_active})>"


class EnrichmentSyncMetadata(Base):
    """
    EnrichmentSyncMetadata Table.
    Tracks per-source reference synchronization status, upstream versions,
    release dates, record counts, and last sync timestamps for full traceability.
    """
    __tablename__ = "enrichment_sync_metadata"

    source_name = Column(String(80), primary_key=True)
    source_url = Column(String(500), nullable=True)
    source_version = Column(String(80), nullable=True)
    source_published_at = Column(String(60), nullable=True)
    last_successful_sync = Column(DateTime(timezone=True), nullable=True)
    last_attempt_at = Column(DateTime(timezone=True), nullable=True)
    record_count = Column(Integer, nullable=True)
    status = Column(String(30), default="PENDING", nullable=False)
    last_error = Column(Text, nullable=True)
    details = Column(JSON_TYPE, nullable=True)

    def __repr__(self) -> str:
        return f"<EnrichmentSyncMetadata(source='{self.source_name}', status='{self.status}')>"


class VulnerabilityFindings(Base):
    """
    VulnerabilityFindings Table.
    Stores concrete vulnerability instances discovered during a scan session,
    preserving original scanner severity separately from official CVSS severity
    and linking multi-CVE findings via `FindingCVELink`.
    """
    __tablename__ = "vulnerability_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(
        String(100),
        ForeignKey("scan_sessions.scan_id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    catalog_id = Column(
        Integer,
        ForeignKey("vulnerability_catalog.id", ondelete="SET NULL"),
        nullable=True,
        index=True
    )
    affected_url = Column(String(2048), nullable=False)
    severity = Column(String(20), nullable=False)  # Lowercase effective severity for compatibility
    scanner_severity = Column(String(20), nullable=True)  # Original scanner-reported severity (immutable)
    effective_severity = Column(String(20), nullable=True)  # Official CVSS severity if verified, else scanner_severity
    severity_source = Column(String(80), nullable=True)  # e.g. 'official_cvss_v3.1_nvd@nist.gov' or 'scanner_wapiti'
    is_api_context = Column(Boolean, default=False, nullable=False)
    source = Column(String(100), default="Vulnerability Engine", nullable=True, index=True)
    status = Column(String(50), default="open", nullable=False)  # open, confirmed, false_positive, resolved
    evidence = Column(Text, nullable=True)
    raw_output = Column(JSON_TYPE, nullable=True)
    discovered_at = Column(DateTime(timezone=True), default=func.now(), nullable=False)

    # Relationships
    session = relationship("ScanSessions", back_populates="findings")
    catalog_entry = relationship("VulnerabilityCatalog", back_populates="findings")
    cve_links = relationship(
        "FindingCVELink",
        back_populates="finding",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def __repr__(self) -> str:
        return f"<Finding(id={self.id}, effective_severity='{self.effective_severity or self.severity}', url='{self.affected_url}')>"


class AIReports(Base):
    """
    AIReports Table.
    LEGACY / DEPRECATED (read-only historical data): written only by the removed legacy AI engine.
    Retained untouched for historical records; never attributed to ISAE. Superseded by DB3 	arget_reports/	arget_analyses.
    Stores generated executive and technical reports produced by Gemini AI
    alongside an immutable reference snapshot inside `report_metadata`.
    """
    __tablename__ = "ai_reports"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(
        String(100),
        ForeignKey("scan_sessions.scan_id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    executive_report = Column(Text, nullable=True)
    technical_report = Column(Text, nullable=True)
    model_used = Column(String(100), nullable=True)
    report_metadata = Column(JSON_TYPE, nullable=True)
    created_at = Column(DateTime(timezone=True), default=func.now(), nullable=False)

    # Relationships
    session = relationship("ScanSessions", back_populates="ai_reports")

    def __repr__(self) -> str:
        return f"<AIReport(id={self.id}, scan_id='{self.scan_id}')>"


class SystemSettings(Base):
    """
    SystemSettings Table.
    Key-Value dynamic configuration store for operational platform settings.
    """
    __tablename__ = "system_settings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    key = Column(String(100), unique=True, index=True, nullable=False)
    value = Column(Text, nullable=True)
    description = Column(Text, nullable=True)
    updated_at = Column(DateTime(timezone=True), default=func.now(), onupdate=func.now(), nullable=False)

    def __repr__(self) -> str:
        return f"<SystemSetting(key='{self.key}', value='{self.value}')>"
