"""
Isolated Target Relational Schema (DB.1-DB.2 Alignment) for YemenScan.

Defines the approved 14-entity, 130-attribute PostgreSQL relational target schema
on an isolated ``TargetBase`` declarative registry (separate ``MetaData``) so
importing or testing this module NEVER alters ``database.Base.metadata``,
never triggers ``Base.metadata.create_all`` on application startup, and leaves all
active legacy tables and Phase 7.2/7.3 catalog models untouched until DB.3.

Design Alignment Decisions Applied:
  1. Preserved PKs keep exact live PostgreSQL types:
       - users.id -> INTEGER
       - template_repository_versions.id -> VARCHAR(36)
       - nuclei_templates.id -> UUID
     All newly introduced entities use PostgreSQL native UUID primary keys,
     except composite-PK join tables (asset_relationships, finding_references).
  2. Target `users` model maintains the exact 9 approved attributes inside this
     isolated target schema; legacy `users.email` / `routers/auth.py` remain intact
     until DB.3 convergence.
  3. Confirmed CHECK constraints (`reports` lifecycle + completeness, catalog rules)
     are strictly enforced; pending scan engine / Phase 4 enum values remain
     flexible VARCHAR until final convergence before DB.3 (with sequential mode
     unified without Safe/Deep tiers).
  4. `findings.asset_id` is NOT NULL (paired with a `Root Target Asset` pattern
     for target-wide findings) and cross-scan protected via composite FKs.
"""

from __future__ import annotations

import uuid
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import declarative_base, relationship
from sqlalchemy.sql import func

# Completely isolated MetaData registry — NEVER touches database.Base.metadata
target_metadata = MetaData()
TargetBase = declarative_base(metadata=target_metadata)

UUID_TYPE = UUID(as_uuid=True)
JSONB_TYPE = JSONB()
ARRAY_STR_TYPE = ARRAY(String)


# ==============================================================================
# PART 1: Core Identity, Scan Orchestration, Assets & Catalog (8 Entities / 87 Fields)
# ==============================================================================


class TargetUser(TargetBase):
    """
    Target `users` entity (9 attributes).
    Isolated target definition preserving INTEGER primary key compatibility with live `users.id`.
    """

    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(100), nullable=False)
    full_name = Column(String(255), nullable=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(50), nullable=False, default="User")
    status = Column(String(50), nullable=False, default="active")
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
    # Structural JSONB envelope slot: {nonce, tag, wrapped_key, kek_version, algorithm}
    encryption_metadata = Column(JSONB_TYPE, nullable=True)

    scan_jobs = relationship(
        "TargetScanJob",
        back_populates="owner",
        passive_deletes=True,
    )

    __table_args__ = (
        UniqueConstraint("username", name="uq_target_users_username"),
        Index("ix_target_users_role_status", "role", "status"),
    )


class TargetTemplateRepositoryVersion(TargetBase):
    """
    Isolated target mirror of preserved `template_repository_versions` (10 attributes).
    Retains VARCHAR(36) PK to match live PostgreSQL table; shared catalog files remain untouched.
    """

    __tablename__ = "template_repository_versions"

    id = Column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
        nullable=False,
    )
    upstream_version = Column(String(50), nullable=False)
    upstream_commit = Column(String(64), nullable=False)
    repository_path = Column(String(500), nullable=False)
    snapshot_hash = Column(String(64), nullable=False)
    policy_version = Column(String(50), nullable=True)
    status = Column(String(20), nullable=False, default="staging")
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    published_at = Column(DateTime(timezone=True), nullable=True)
    error_message = Column(Text, nullable=True)

    templates = relationship(
        "TargetNucleiTemplate",
        back_populates="repository_version",
        passive_deletes=True,
    )
    scan_jobs = relationship(
        "TargetScanJob",
        back_populates="repository_version",
        passive_deletes=True,
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('staging', 'active', 'retained', 'failed')",
            name="ck_template_repo_version_status",
        ),
        Index(
            "uq_template_repo_single_active",
            "status",
            unique=True,
            postgresql_where=text("status = 'active'"),
        ),
        Index("ix_template_repo_version_upstream_version", "upstream_version"),
        Index("ix_template_repo_version_upstream_commit", "upstream_commit"),
        Index("ix_template_repo_version_snapshot_hash", "snapshot_hash"),
        Index("ix_template_repo_version_status", "status"),
    )


class TargetNucleiTemplate(TargetBase):
    """
    Isolated target mirror of preserved `nuclei_templates` (17 attributes).
    Retains UUID PK and VARCHAR(36) FK to `template_repository_versions.id`.
    """

    __tablename__ = "nuclei_templates"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    repository_version_id = Column(
        String(36),
        ForeignKey("template_repository_versions.id", ondelete="RESTRICT"),
        nullable=False,
    )
    template_id = Column(String(255), nullable=False)
    name = Column(String(500), nullable=True)
    description = Column(Text, nullable=True)
    severity = Column(String(20), nullable=False, default="unknown")
    tags = Column(ARRAY_STR_TYPE, nullable=False, default=list)
    protocols = Column(ARRAY_STR_TYPE, nullable=False, default=list)
    cve_ids = Column(ARRAY_STR_TYPE, nullable=False, default=list)
    cwe_ids = Column(ARRAY_STR_TYPE, nullable=False, default=list)
    relative_path = Column(String(500), nullable=False)
    content_hash = Column(String(64), nullable=False)
    security_status = Column(String(20), nullable=False, default="ineligible")
    sequential_eligible = Column(Boolean, nullable=False, default=False)
    independent_eligible = Column(Boolean, nullable=False, default=False)
    template_metadata = Column("metadata", JSONB_TYPE, nullable=False, default=dict)
    policy_details = Column(JSONB_TYPE, nullable=False, default=dict)

    repository_version = relationship(
        "TargetTemplateRepositoryVersion",
        back_populates="templates",
    )
    finding_sources = relationship(
        "TargetFindingSource",
        back_populates="nuclei_template",
        passive_deletes=True,
    )

    __table_args__ = (
        UniqueConstraint("repository_version_id", "template_id", name="uq_nuclei_templates_repo_tid"),
        UniqueConstraint("repository_version_id", "relative_path", name="uq_nuclei_templates_repo_path"),
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical', 'unknown')",
            name="ck_nuclei_templates_severity",
        ),
        CheckConstraint(
            "security_status IN ('eligible', 'ineligible', 'conditional')",
            name="ck_nuclei_templates_security_status",
        ),
        CheckConstraint(
            "length(content_hash) = 64 AND content_hash ~ '^[0-9a-fA-F]{64}$'",
            name="ck_nuclei_templates_content_hash",
        ),
        CheckConstraint(
            "relative_path NOT LIKE '/%' AND relative_path NOT LIKE '\\\\%' "
            "AND relative_path NOT LIKE '..%' AND relative_path NOT LIKE '%/..%' "
            "AND relative_path NOT LIKE '%\\\\..%'",
            name="ck_nuclei_templates_path_safety",
        ),
        CheckConstraint(
            "(security_status = 'eligible') OR (sequential_eligible = FALSE AND independent_eligible = FALSE)",
            name="ck_nuclei_templates_ineligible_execution",
        ),
        Index("ix_nuclei_templates_repo_sev", "repository_version_id", "severity"),
        Index("ix_nuclei_templates_repo_status", "repository_version_id", "security_status"),
        Index("ix_nuclei_templates_template_id", "template_id"),
        Index(
            "ix_nuclei_templates_seq_eligible",
            "repository_version_id",
            postgresql_where=text("sequential_eligible = TRUE"),
        ),
        Index(
            "ix_nuclei_templates_ind_eligible",
            "repository_version_id",
            postgresql_where=text("independent_eligible = TRUE"),
        ),
        Index("ix_nuclei_templates_tags_gin", "tags", postgresql_using="gin"),
        Index("ix_nuclei_templates_protocols_gin", "protocols", postgresql_using="gin"),
        Index("ix_nuclei_templates_cve_ids_gin", "cve_ids", postgresql_using="gin"),
        Index(
            "ix_nuclei_templates_name_fts",
            text("to_tsvector('english', COALESCE(name, ''))"),
            postgresql_using="gin",
        ),
    )


class TargetScanJob(TargetBase):
    """
    Target `scan_jobs` entity (15 attributes).
    Unified scan execution header replacing legacy `targets` + `scan_sessions`.
    Supports unified Sequential Scanning (no Safe/Deep split) and Independent Scanning.
    """

    __tablename__ = "scan_jobs"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    repository_version_id = Column(
        String(36),
        ForeignKey("template_repository_versions.id", ondelete="RESTRICT"),
        nullable=True,
    )
    target = Column(String(512), nullable=False)
    target_type = Column(String(50), nullable=False)
    scan_mode = Column(String(50), nullable=False)
    status = Column(String(50), nullable=False)
    configuration = Column(JSONB_TYPE, nullable=False, default=dict)
    task_id = Column(String(255), nullable=True)
    error_details = Column(JSONB_TYPE, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    scheduled_at = Column(DateTime(timezone=True), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    owner = relationship("TargetUser", back_populates="scan_jobs")
    repository_version = relationship("TargetTemplateRepositoryVersion", back_populates="scan_jobs")
    stages = relationship(
        "TargetScanStage",
        back_populates="scan_job",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    artifacts = relationship(
        "TargetScanArtifact",
        back_populates="scan_job",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    assets = relationship(
        "TargetAsset",
        back_populates="scan_job",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    findings = relationship(
        "TargetFinding",
        back_populates="scan_job",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    ai_analyses = relationship(
        "TargetAIAnalysis",
        back_populates="scan_job",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    reports = relationship(
        "TargetReport",
        back_populates="scan_job",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    __table_args__ = (
        Index("ix_scan_jobs_user_created", "user_id", text("created_at DESC")),
        Index("ix_scan_jobs_status", "status"),
        Index("ix_scan_jobs_mode_status", "scan_mode", "status"),
        Index("ix_scan_jobs_repo_version", "repository_version_id"),
        Index(
            "ix_scan_jobs_task_id",
            "task_id",
            postgresql_where=text("task_id IS NOT NULL"),
        ),
    )


class TargetScanStage(TargetBase):
    """
    Target `scan_stages` entity (13 attributes).
    Tracks ordered stage/tool executions within a `scan_job`.
    """

    __tablename__ = "scan_stages"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    scan_id = Column(
        UUID_TYPE,
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    stage_name = Column(String(100), nullable=False)
    tool_name = Column(String(100), nullable=False)
    execution_order = Column(Integer, nullable=False)
    status = Column(String(50), nullable=False)
    configuration = Column(JSONB_TYPE, nullable=False, default=dict)
    attempt_count = Column(Integer, nullable=False, default=0)
    execution_summary = Column(JSONB_TYPE, nullable=True)
    error_details = Column(JSONB_TYPE, nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    scan_job = relationship("TargetScanJob", back_populates="stages")

    __table_args__ = (
        UniqueConstraint("id", "scan_id", name="uq_scan_stages_id_scan"),
        UniqueConstraint("scan_id", "execution_order", name="uq_scan_stages_scan_order"),
        CheckConstraint("execution_order >= 0", name="ck_scan_stages_order_nonneg"),
        CheckConstraint("attempt_count >= 0", name="ck_scan_stages_attempts_nonneg"),
        Index("ix_scan_stages_scan_status", "scan_id", "status"),
    )


class TargetScanArtifact(TargetBase):
    """
    Target `scan_artifacts` entity (10 attributes).
    Indexes every raw, normalized, and manifest file generated during a scan.
    """

    __tablename__ = "scan_artifacts"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    scan_id = Column(
        UUID_TYPE,
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    stage_id = Column(UUID_TYPE, nullable=True)
    artifact_type = Column(String(100), nullable=False)
    file_path = Column(String(1024), nullable=False)
    file_format = Column(String(50), nullable=False)
    file_size_bytes = Column(BigInteger, nullable=False)
    content_hash = Column(String(64), nullable=False)
    attempt_number = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    scan_job = relationship("TargetScanJob", back_populates="artifacts")

    __table_args__ = (
        UniqueConstraint("id", "scan_id", name="uq_scan_artifacts_id_scan"),
        UniqueConstraint("scan_id", "file_path", name="uq_scan_artifacts_scan_path"),
        ForeignKeyConstraint(
            ["stage_id", "scan_id"],
            ["scan_stages.id", "scan_stages.scan_id"],
            name="fk_scan_artifacts_stage_scan",
            ondelete="SET NULL (stage_id)",
        ),
        CheckConstraint("file_size_bytes >= 0", name="ck_scan_artifacts_size_nonneg"),
        CheckConstraint("attempt_number >= 1", name="ck_scan_artifacts_attempt_pos"),
        CheckConstraint(
            "content_hash ~ '^[0-9a-fA-F]{64}$'",
            name="ck_scan_artifacts_hash_hex",
        ),
        Index("ix_scan_artifacts_scan_type", "scan_id", "artifact_type"),
        Index("ix_scan_artifacts_stage", "stage_id"),
    )


class TargetAsset(TargetBase):
    """
    Target `assets` entity (9 attributes).
    Represents normalized discovered assets including the `Root Target Asset`
    used to anchor target-wide findings cleanly.
    """

    __tablename__ = "assets"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    scan_id = Column(
        UUID_TYPE,
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    discovered_stage_id = Column(UUID_TYPE, nullable=True)
    asset_type = Column(String(50), nullable=False)
    value = Column(String(2048), nullable=False)
    scope_status = Column(String(50), nullable=False)
    scope_reason = Column(Text, nullable=True)
    asset_metadata = Column("metadata", JSONB_TYPE, nullable=False, default=dict)
    discovered_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    scan_job = relationship("TargetScanJob", back_populates="assets")

    __table_args__ = (
        UniqueConstraint("id", "scan_id", name="uq_assets_id_scan"),
        UniqueConstraint("scan_id", "asset_type", "value", name="uq_assets_scan_type_value"),
        ForeignKeyConstraint(
            ["discovered_stage_id", "scan_id"],
            ["scan_stages.id", "scan_stages.scan_id"],
            name="fk_assets_stage_scan",
            ondelete="SET NULL (discovered_stage_id)",
        ),
        Index("ix_assets_scan_scope", "scan_id", "asset_type", "scope_status"),
        Index("ix_assets_discovered_stage", "discovered_stage_id"),
    )


class TargetAssetRelationship(TargetBase):
    """
    Target `asset_relationships` entity (4 attributes, composite PK).
    Models topological links strictly within the same scan job.
    """

    __tablename__ = "asset_relationships"

    scan_id = Column(
        UUID_TYPE,
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        primary_key=True,
        nullable=False,
    )
    source_asset_id = Column(UUID_TYPE, primary_key=True, nullable=False)
    target_asset_id = Column(UUID_TYPE, primary_key=True, nullable=False)
    relationship_type = Column(String(100), primary_key=True, nullable=False)

    __table_args__ = (
        ForeignKeyConstraint(
            ["source_asset_id", "scan_id"],
            ["assets.id", "assets.scan_id"],
            name="fk_asset_rel_source_scan",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["target_asset_id", "scan_id"],
            ["assets.id", "assets.scan_id"],
            name="fk_asset_rel_target_scan",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "source_asset_id <> target_asset_id",
            name="ck_asset_rel_no_self_loop",
        ),
        Index("ix_asset_rel_source", "scan_id", "source_asset_id"),
        Index("ix_asset_rel_target", "scan_id", "target_asset_id"),
    )


# ==============================================================================
# PART 2: Findings, Provenance, References, AI Analyses & Reports (6 Entities / 43 Fields)
# ==============================================================================


class TargetFinding(TargetBase):
    """
    Target `findings` entity (11 attributes).
    `asset_id` is strictly NOT NULL (Decision 4: general target-wide findings bind
    to the scan's Root Target Asset row inside `assets`).
    """

    __tablename__ = "findings"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    scan_id = Column(
        UUID_TYPE,
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    asset_id = Column(UUID_TYPE, nullable=False)
    finding_key = Column(String(255), nullable=False)
    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(50), nullable=False)
    detection_status = Column(String(50), nullable=False)
    remediation = Column(Text, nullable=True)
    details = Column(JSONB_TYPE, nullable=False, default=dict)
    detected_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    scan_job = relationship("TargetScanJob", back_populates="findings")
    sources = relationship(
        "TargetFindingSource",
        back_populates="finding",
        cascade="all, delete-orphan",
        passive_deletes=True,
        overlaps="scan_job",
    )
    finding_references = relationship(
        "TargetFindingReference",
        back_populates="finding",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    __table_args__ = (
        UniqueConstraint("id", "scan_id", name="uq_findings_id_scan"),
        UniqueConstraint("scan_id", "finding_key", name="uq_findings_scan_key"),
        ForeignKeyConstraint(
            ["asset_id", "scan_id"],
            ["assets.id", "assets.scan_id"],
            name="fk_findings_asset_scan",
            ondelete="NO ACTION",
        ),
        Index("ix_findings_scan_sev_status", "scan_id", "severity", "detection_status"),
        Index("ix_findings_asset_id", "asset_id"),
    )


class TargetFindingSource(TargetBase):
    """
    Target `finding_sources` entity (6 attributes).
    Preserves multi-tool evidence provenance (e.g. Nuclei template + Wapiti artifact)
    for a normalized finding without cross-scan corruption.
    """

    __tablename__ = "finding_sources"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    scan_id = Column(
        UUID_TYPE,
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    finding_id = Column(UUID_TYPE, nullable=False)
    artifact_id = Column(UUID_TYPE, nullable=True)
    nuclei_template_id = Column(
        UUID_TYPE,
        ForeignKey("nuclei_templates.id", ondelete="RESTRICT"),
        nullable=True,
    )
    source_locator = Column(String(512), nullable=False)

    finding = relationship(
        "TargetFinding",
        back_populates="sources",
        overlaps="scan_job",
    )
    nuclei_template = relationship("TargetNucleiTemplate", back_populates="finding_sources")

    __table_args__ = (
        ForeignKeyConstraint(
            ["finding_id", "scan_id"],
            ["findings.id", "findings.scan_id"],
            name="fk_finding_sources_finding_scan",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["artifact_id", "scan_id"],
            ["scan_artifacts.id", "scan_artifacts.scan_id"],
            name="fk_finding_sources_artifact_scan",
            ondelete="SET NULL (artifact_id)",
        ),
        # PG15 NULLS NOT DISTINCT prevents duplicate identical source entries while permitting
        # multiple distinct sources/artifacts/templates for the same finding.
        Index(
            "uq_finding_sources_dedup",
            "finding_id",
            "artifact_id",
            "nuclei_template_id",
            "source_locator",
            unique=True,
            postgresql_nulls_not_distinct=True,
        ),
        Index("ix_finding_sources_finding", "finding_id"),
        Index("ix_finding_sources_artifact", "artifact_id"),
        Index(
            "ix_finding_sources_template",
            "nuclei_template_id",
            postgresql_where=text("nuclei_template_id IS NOT NULL"),
        ),
    )


class TargetSecurityReference(TargetBase):
    """
    Target `security_references` entity (5 attributes).
    Normalized CVE / CWE / OWASP / advisory catalog replacing legacy single `cve_id`.
    """

    __tablename__ = "security_references"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    reference_type = Column(String(50), nullable=False)
    identifier = Column(String(128), nullable=False)
    title = Column(String(500), nullable=True)
    reference_url = Column(String(2048), nullable=True)

    finding_links = relationship(
        "TargetFindingReference",
        back_populates="security_reference",
        passive_deletes=True,
    )

    __table_args__ = (
        UniqueConstraint("reference_type", "identifier", name="uq_security_refs_type_ident"),
        Index("ix_security_refs_identifier", "identifier"),
    )


class TargetFindingReference(TargetBase):
    """
    Target `finding_references` entity (3 attributes, composite PK).
    N:M mapping connecting normalized findings to security references.
    """

    __tablename__ = "finding_references"

    finding_id = Column(
        UUID_TYPE,
        ForeignKey("findings.id", ondelete="CASCADE"),
        primary_key=True,
        nullable=False,
    )
    reference_id = Column(
        UUID_TYPE,
        ForeignKey("security_references.id", ondelete="RESTRICT"),
        primary_key=True,
        nullable=False,
    )
    mapping_details = Column(JSONB_TYPE, nullable=False, default=dict)

    finding = relationship("TargetFinding", back_populates="finding_references")
    security_reference = relationship("TargetSecurityReference", back_populates="finding_links")

    __table_args__ = (
        Index("ix_finding_refs_reference_id", "reference_id"),
    )


class TargetAIAnalysis(TargetBase):
    """
    Target `ai_analyses` entity (DB3 Revision 2 — Phase 11 ISAE Persistence Contract).
    Separates all four lifecycle axes (`status`, `validation_status`, `coverage_status`,
    `publishable`), enforces atomic active-run deduplication via partial unique index
    `uq_ai_analyses_active_run`, and preserves `ADR-007` centralized data protection slots.
    """

    __tablename__ = "ai_analyses"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    scan_id = Column(
        UUID_TYPE,
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    provider_name = Column(String(100), nullable=False, default="gemini")
    model_name = Column(String(100), nullable=False)
    input_fingerprint = Column(String(64), nullable=False)
    effective_config_hash = Column(String(64), nullable=False)
    content_hash = Column(String(64), nullable=True)

    # Four strictly separated lifecycle axes (ISAE v2.2 Section 13 & 15)
    status = Column(String(32), nullable=False, default="pending")
    validation_status = Column(String(32), nullable=False, default="not_validated")
    coverage_status = Column(String(40), nullable=False, default="incomplete")
    publishable = Column(Boolean, nullable=False, default=False)

    repair_attempts_used = Column(Integer, nullable=False, default=0)
    versions_manifest = Column(JSONB_TYPE, nullable=False, default=dict)
    reference_snapshot = Column(JSONB_TYPE, nullable=True)
    validation_report = Column(JSONB_TYPE, nullable=True)
    analysis_result = Column(JSONB_TYPE, nullable=True)

    # ADR-007 integration metadata slot for future Centralized Data Protection & Key Management
    data_protection_envelope = Column(JSONB_TYPE, nullable=True)

    celery_task_id = Column(String(255), nullable=True)
    worker_claim_id = Column(String(128), nullable=True)
    lease_expires_at = Column(DateTime(timezone=True), nullable=True)
    cancel_requested = Column(Boolean, nullable=False, default=False)
    error_message = Column(Text, nullable=True)

    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    cancelled_at = Column(DateTime(timezone=True), nullable=True)

    scan_job = relationship("TargetScanJob", back_populates="ai_analyses")
    reports = relationship(
        "TargetReport",
        back_populates="analysis",
        passive_deletes=True,
        overlaps="scan_job,reports",
    )
    checkpoints = relationship(
        "TargetAIAnalysisCheckpoint",
        back_populates="analysis",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    repair_budgets = relationship(
        "TargetAIAnalysisRepairBudget",
        back_populates="analysis",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    human_reviews = relationship(
        "TargetAIHumanReview",
        back_populates="analysis",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    __table_args__ = (
        UniqueConstraint("id", "scan_id", name="uq_ai_analyses_id_scan"),
        CheckConstraint(
            "status IN ('pending', 'preparing', 'analyzing', 'validating', 'completed', 'rejected', 'failed', 'cancelled')",
            name="ck_ai_analyses_status",
        ),
        CheckConstraint(
            "validation_status IN ('not_validated', 'accepted', 'accepted_with_warnings', 'review_required', 'rejected')",
            name="ck_ai_analyses_validation_status",
        ),
        CheckConstraint(
            "coverage_status IN ('complete', 'incomplete', 'zero_findings_completed_scan', "
            "'zero_findings_incomplete_scan', 'zero_findings_failed_scan', 'zero_findings_no_vuln_scanner')",
            name="ck_ai_analyses_coverage_status",
        ),
        CheckConstraint(
            "input_fingerprint ~ '^[0-9a-fA-F]{64}$'",
            name="ck_ai_analyses_input_fp_hex",
        ),
        CheckConstraint(
            "effective_config_hash ~ '^[0-9a-fA-F]{64}$'",
            name="ck_ai_analyses_config_hash_hex",
        ),
        CheckConstraint(
            "content_hash IS NULL OR content_hash ~ '^[0-9a-fA-F]{64}$'",
            name="ck_ai_analyses_content_hash_hex",
        ),
        CheckConstraint(
            "repair_attempts_used >= 0 AND repair_attempts_used <= 2",
            name="ck_ai_analyses_repair_attempts_bounds",
        ),
        CheckConstraint(
            "(publishable = FALSE) OR ("
            "status = 'completed' "
            "AND validation_status IN ('accepted', 'accepted_with_warnings') "
            "AND coverage_status IN ('complete', 'zero_findings_completed_scan') "
            "AND content_hash IS NOT NULL "
            "AND completed_at IS NOT NULL"
            ")",
            name="ck_ai_analyses_publishable_invariants",
        ),
        # Atomic duplicate active-run prevention across concurrent requests while preserving history
        Index(
            "uq_ai_analyses_active_run",
            "scan_id",
            "input_fingerprint",
            "provider_name",
            "model_name",
            "effective_config_hash",
            unique=True,
            postgresql_where=text("status IN ('pending', 'preparing', 'analyzing', 'validating')"),
        ),
        Index("ix_ai_analyses_scan_status", "scan_id", "status"),
        Index("ix_ai_analyses_scan_created", "scan_id", text("created_at DESC")),
        Index(
            "ix_ai_analyses_celery_task",
            "celery_task_id",
            postgresql_where=text("celery_task_id IS NOT NULL"),
        ),
    )


class TargetAIAnalysisCheckpoint(TargetBase):
    """
    Target `ai_analysis_checkpoints` entity (DB3 Revision 2 — Phase 11 Resumable Batch Checkpoints).
    Strictly bound to `(analysis_id, scan_id)` + `owner_id` + fingerprints/versions.
    NEVER stores `PseudonymizationMap` or HMAC signing keys.
    """

    __tablename__ = "ai_analysis_checkpoints"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    checkpoint_key = Column(String(128), nullable=False)
    analysis_id = Column(UUID_TYPE, nullable=False)
    scan_id = Column(UUID_TYPE, nullable=False)
    owner_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    batch_index = Column(Integer, nullable=False)
    batch_id = Column(String(64), nullable=False)
    unit_keys = Column(ARRAY_STR_TYPE, nullable=False, default=list)
    input_fingerprint = Column(String(64), nullable=False)
    snapshot_digest = Column(String(64), nullable=False)
    context_versions_hash = Column(String(64), nullable=False)
    provider_config_hash = Column(String(64), nullable=False)
    validation_policy_version = Column(String(64), nullable=False)
    pseudonymizer_context_digest = Column(String(64), nullable=False)
    checkpoint_hash = Column(String(64), nullable=False)
    status = Column(String(32), nullable=False, default="saved")
    invalidation_reason = Column(String(256), nullable=True)
    batch_payload = Column(JSONB_TYPE, nullable=True)
    data_protection_envelope = Column(JSONB_TYPE, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    analysis = relationship(
        "TargetAIAnalysis",
        back_populates="checkpoints",
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["analysis_id", "scan_id"],
            ["ai_analyses.id", "ai_analyses.scan_id"],
            name="fk_ai_checkpoints_analysis_scan",
            ondelete="CASCADE",
        ),
        UniqueConstraint("analysis_id", "checkpoint_key", name="uq_ai_checkpoints_analysis_key"),
        CheckConstraint("batch_index >= 0", name="ck_ai_checkpoints_batch_index_nonneg"),
        CheckConstraint(
            "status IN ('saved', 'invalidated', 'superseded')",
            name="ck_ai_checkpoints_status",
        ),
        CheckConstraint(
            "checkpoint_hash ~ '^[0-9a-fA-F]{64}$'",
            name="ck_ai_checkpoints_hash_hex",
        ),
        Index("ix_ai_checkpoints_analysis_batch", "analysis_id", "batch_index", "status"),
        Index("ix_ai_checkpoints_owner_scan", "owner_id", "scan_id"),
    )


class TargetAIAnalysisRepairBudget(TargetBase):
    """
    Target `ai_analysis_repair_budgets` entity (DB3 Revision 2 — Durable Non-Resettable Repair Ledger).
    Survives Celery worker restarts, task redeliveries, and batch_id/claim_id renaming.
    """

    __tablename__ = "ai_analysis_repair_budgets"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    analysis_id = Column(UUID_TYPE, nullable=False)
    scan_id = Column(UUID_TYPE, nullable=False)
    owner_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    input_fingerprint = Column(String(64), nullable=False)
    scope_kind = Column(String(32), nullable=False)
    scope_key = Column(String(255), nullable=False)
    attempts_used = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    analysis = relationship(
        "TargetAIAnalysis",
        back_populates="repair_budgets",
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["analysis_id", "scan_id"],
            ["ai_analyses.id", "ai_analyses.scan_id"],
            name="fk_ai_repair_budgets_analysis_scan",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "analysis_id",
            "input_fingerprint",
            "scope_kind",
            "scope_key",
            name="uq_ai_repair_budgets_scope",
        ),
        CheckConstraint(
            "scope_kind IN ('analysis_global', 'subject_signature', 'batch')",
            name="ck_ai_repair_budgets_scope_kind",
        ),
        CheckConstraint("attempts_used >= 0", name="ck_ai_repair_budgets_used_nonneg"),
        CheckConstraint("max_attempts >= 1 AND max_attempts <= 50", name="ck_ai_repair_budgets_max_bounds"),
        CheckConstraint("attempts_used <= max_attempts", name="ck_ai_repair_budgets_within_cap"),
        Index("ix_ai_repair_budgets_analysis_owner", "analysis_id", "owner_id"),
    )


class TargetAIHumanReview(TargetBase):
    """
    Target `ai_human_reviews` entity (DB3 Revision 2 — Scoped AI Claim Human Review Audit).
    Strictly separate from Security Knowledge Base (SKB) human sign-off (`review_scope_kind`).
    """

    __tablename__ = "ai_human_reviews"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    review_id = Column(String(128), nullable=False)
    analysis_id = Column(UUID_TYPE, nullable=False)
    scan_id = Column(UUID_TYPE, nullable=False)
    owner_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    reviewer_user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    reviewer_role = Column(String(64), nullable=False)
    authorization_token_id = Column(String(128), nullable=False)
    claim_id = Column(String(64), nullable=False)
    claim_content_hash = Column(String(64), nullable=False)
    evidence_context_digest = Column(String(64), nullable=False)
    knowledge_versions_digest = Column(String(64), nullable=True)
    validation_policy_version = Column(String(64), nullable=False)
    reviewed_violation_codes = Column(ARRAY_STR_TYPE, nullable=False, default=list)
    review_decision = Column(String(32), nullable=False)
    review_rationale = Column(Text, nullable=False)
    versions_manifest = Column(JSONB_TYPE, nullable=False, default=dict)
    review_scope_kind = Column(String(40), nullable=False, default="ai_claim_human_review")
    data_protection_envelope = Column(JSONB_TYPE, nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    analysis = relationship(
        "TargetAIAnalysis",
        back_populates="human_reviews",
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["analysis_id", "scan_id"],
            ["ai_analyses.id", "ai_analyses.scan_id"],
            name="fk_ai_human_reviews_analysis_scan",
            ondelete="CASCADE",
        ),
        UniqueConstraint("analysis_id", "review_id", name="uq_ai_human_reviews_analysis_review_id"),
        CheckConstraint(
            "review_decision IN ('approved_after_review', 'rejected_after_review', 'needs_more_evidence')",
            name="ck_ai_human_reviews_decision",
        ),
        CheckConstraint(
            "review_scope_kind = 'ai_claim_human_review'",
            name="ck_ai_human_reviews_scope_kind",
        ),
        CheckConstraint(
            "claim_content_hash ~ '^[0-9a-fA-F]{64}$'",
            name="ck_ai_human_reviews_claim_hash_hex",
        ),
        CheckConstraint(
            "evidence_context_digest ~ '^[0-9a-fA-F]{64}$'",
            name="ck_ai_human_reviews_ev_digest_hex",
        ),
        Index("ix_ai_human_reviews_analysis_claim", "analysis_id", "claim_id"),
        Index("ix_ai_human_reviews_owner_scan", "owner_id", "scan_id"),
    )


class TargetPrivacyAttestationUse(TargetBase):
    """
    Target `ai_privacy_attestation_uses` entity (DB3 Revision 2 — Atomic Cross-Worker Replay Guard).
    Stores ONLY opaque attestation nonces and use counts (ZERO raw target data or secrets).
    """

    __tablename__ = "ai_privacy_attestation_uses"

    nonce = Column(String(64), primary_key=True, nullable=False)
    uses_count = Column(Integer, nullable=False, default=1)
    max_uses = Column(Integer, nullable=False, default=1)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        CheckConstraint("uses_count >= 1", name="ck_ai_att_uses_pos"),
        CheckConstraint("max_uses >= 1 AND max_uses <= 3", name="ck_ai_att_max_bounds"),
        CheckConstraint("uses_count <= max_uses", name="ck_ai_att_within_max"),
        Index("ix_ai_att_uses_expires", "expires_at"),
    )


class TargetReport(TargetBase):
    """
    Target `reports` entity (DB3 Revision 2 — Phase 11 Schema Readiness; generation in Phase 12).
    Supports BOTH:
      - `report_origin = 'ai_assisted_validated'` (`analysis_id NOT NULL`, bound via composite FK
        `(analysis_id, scan_id) -> ai_analyses(id, scan_id)`)
      - `report_origin = 'deterministic_rule_engine'` (`analysis_id IS NULL`, strictly independent of AI)
    """

    __tablename__ = "reports"

    id = Column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
        nullable=False,
    )
    scan_id = Column(
        UUID_TYPE,
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    analysis_id = Column(UUID_TYPE, nullable=True)
    report_origin = Column(String(40), nullable=False, default="ai_assisted_validated")
    report_type = Column(String(50), nullable=False)
    file_path = Column(String(1024), nullable=True)
    content_hash = Column(String(64), nullable=True)
    status = Column(String(50), nullable=False, default="created")
    error_message = Column(Text, nullable=True)
    data_protection_envelope = Column(JSONB_TYPE, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)

    scan_job = relationship("TargetScanJob", back_populates="reports")
    analysis = relationship(
        "TargetAIAnalysis",
        back_populates="reports",
        overlaps="scan_job,reports",
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["analysis_id", "scan_id"],
            ["ai_analyses.id", "ai_analyses.scan_id"],
            name="fk_reports_analysis_scan",
            ondelete="NO ACTION",
        ),
        CheckConstraint(
            "report_origin IN ('ai_assisted_validated', 'deterministic_rule_engine')",
            name="ck_reports_origin",
        ),
        CheckConstraint(
            "(report_origin = 'deterministic_rule_engine' AND analysis_id IS NULL) OR "
            "(report_origin = 'ai_assisted_validated' AND analysis_id IS NOT NULL)",
            name="ck_reports_origin_analysis_binding",
        ),
        CheckConstraint(
            "status IN ('created', 'scheduled', 'running', 'completed', 'failed')",
            name="ck_reports_status",
        ),
        CheckConstraint(
            "content_hash IS NULL OR content_hash ~ '^[0-9a-fA-F]{64}$'",
            name="ck_reports_content_hash_hex",
        ),
        CheckConstraint(
            "(status <> 'completed') OR ("
            "file_path IS NOT NULL AND length(trim(file_path)) > 0 "
            "AND content_hash IS NOT NULL "
            "AND completed_at IS NOT NULL"
            ")",
            name="ck_reports_completed_fields",
        ),
        Index("ix_reports_scan_type_status", "scan_id", "report_type", "status"),
        Index("ix_reports_analysis_id", "analysis_id"),
    )


__all__ = [
    "target_metadata",
    "TargetBase",
    "TargetUser",
    "TargetTemplateRepositoryVersion",
    "TargetNucleiTemplate",
    "TargetScanJob",
    "TargetScanStage",
    "TargetScanArtifact",
    "TargetAsset",
    "TargetAssetRelationship",
    "TargetFinding",
    "TargetFindingSource",
    "TargetSecurityReference",
    "TargetFindingReference",
    "TargetAIAnalysis",
    "TargetAIAnalysisCheckpoint",
    "TargetAIAnalysisRepairBudget",
    "TargetAIHumanReview",
    "TargetPrivacyAttestationUse",
    "TargetReport",
]
