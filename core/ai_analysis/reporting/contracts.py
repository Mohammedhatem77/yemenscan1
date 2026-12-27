"""
Typed Immutable Reporting Contracts for YemScan ISAE (Phase 12 — Sections 3, 4, 7, 9, 10).

Design Guarantees:
- 100% pure domain Pydantic v2 contracts (`extra="forbid"`, `frozen=True`).
- ZERO database, FastAPI, Celery, Redis, Gemini SDK, HTTP, or cryptographic-at-rest imports.
- Strictly separates:
  * Observed/Enriched Facts (authoritative from `DeepImmutableSnapshot` / `reference_snapshot`)
  * System-Computed Statistics (`ComputedStatistics` — never model-computed, never CVSS 0.0 for missing)
  * Accepted AI Security Claims (post-VG-01..VG-15 validated `SecurityClaim` ONLY — zero raw AI/draft claims!)
  * Limitations, Missing Information & Uncertainty
  * Report Origins: `ai_assisted_validated` vs explicit `deterministic_rule_engine` (Non-AI)
"""

from __future__ import annotations

from datetime import datetime
from typing import Dict, Literal, Optional, Tuple

from pydantic import Field, field_validator, model_validator

from core.ai_analysis.contracts.base import (
    SHA256_HEX_PATTERN,
    StrictImmutableModel,
    reject_bool_as_int,
    reject_bool_or_non_finite_float,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.contracts.inputs import ComputedStatistics, ToolExecutionSummary, VersionManifest
from core.ai_analysis.contracts.provenance import DataLimitationRecord
from core.ai_analysis.enums import CoverageStatus, ExecutionStatus, ValidationDecision

REPORTING_ENGINE_VERSION: str = "reporting-2.0.0"
REPORT_TEMPLATE_VERSION: str = "template-2.0.0"

ReportAudience = Literal["executive", "technical"]
ReportFormat = Literal["html", "markdown", "json", "pdf"]
ReportOrigin = Literal["ai_assisted_validated", "deterministic_rule_engine"]
ReportLanguage = Literal["ar", "en"]
ReportExecutionEnv = Literal["isolated_dev_test", "external_synthetic_test", "production"]

DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT: int = 5


class ReportEligibilityResult(StrictImmutableModel):
    """Structured fail-closed outcome of `ReportEligibilityVerifier` (Section 3)."""

    eligible: bool
    operational_production_eligible: bool
    analysis_id: str = Field(..., min_length=2, max_length=128)
    scan_id: str = Field(..., min_length=2, max_length=128)
    owner_id: int = Field(..., ge=1)
    execution_environment: ReportExecutionEnv
    provider_provenance_summary: Tuple[str, ...] = ()
    contains_fake_provider_output: bool = False
    verified_content_hash: Optional[str] = Field(default=None, pattern=SHA256_HEX_PATTERN)
    verified_snapshot_digest: Optional[str] = Field(default=None, pattern=SHA256_HEX_PATTERN)
    verified_input_fingerprint: Optional[str] = Field(default=None, pattern=SHA256_HEX_PATTERN)
    blocking_reasons: Tuple[str, ...] = ()
    warnings: Tuple[str, ...] = ()
    checked_at: datetime

    @field_validator("eligible", "operational_production_eligible", "contains_fake_provider_output", mode="before")
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @field_validator("owner_id", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)

    @model_validator(mode="after")
    def _check_eligibility_invariants(self) -> "ReportEligibilityResult":
        if self.eligible and self.blocking_reasons:
            raise ValueError("ReportEligibilityResult cannot be eligible=True when blocking_reasons is non-empty.")
        if self.operational_production_eligible and not self.eligible:
            raise ValueError("operational_production_eligible cannot be True when eligible is False.")
        if self.operational_production_eligible and self.contains_fake_provider_output:
            raise ValueError("Fake provider output can NEVER be operational_production_eligible.")
        return self


class ReportChartBar(StrictImmutableModel):
    """Single deterministic bar/slice value in a report chart."""

    key: str = Field(..., min_length=1, max_length=80)
    label: str = Field(..., min_length=1, max_length=160)
    count: int = Field(..., ge=0)
    percentage: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    color_hex: str = Field(..., pattern=r"^#[0-9a-fA-F]{6}$")

    @field_validator("count", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)

    @field_validator("percentage", mode="before")
    @classmethod
    def _strict_float(cls, v):
        if v is None:
            return None
        return reject_bool_or_non_finite_float(v)


class ReportChartDataset(StrictImmutableModel):
    """System-computed chart dataset with explicit data-availability note."""

    chart_id: str = Field(..., min_length=2, max_length=64)
    title: str = Field(..., min_length=2, max_length=200)
    subtitle: str = Field(..., min_length=2, max_length=300)
    total_denominator: int = Field(..., ge=0)
    data_available: bool = True
    availability_note: Optional[str] = Field(default=None, max_length=300)
    bars: Tuple[ReportChartBar, ...] = ()

    @field_validator("total_denominator", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)

    @field_validator("data_available", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)


class ReportChartsBundle(StrictImmutableModel):
    """All 6 deterministic system-computed report charts (Section 7)."""

    severity_distribution: ReportChartDataset
    finding_categories: ReportChartDataset
    asset_service_distribution: ReportChartDataset
    enrichment_coverage: ReportChartDataset
    scan_coverage: ReportChartDataset
    analysis_coverage: ReportChartDataset


class ReportParsedEvidenceItem(StrictImmutableModel):
    """Structured fields extracted deterministically from a sanitized scanner evidence excerpt (zero fabrication)."""

    method: Optional[str] = Field(default=None, max_length=24)
    path: Optional[str] = Field(default=None, max_length=512)
    parameter: Optional[str] = Field(default=None, max_length=256)
    module: Optional[str] = Field(default=None, max_length=120)
    wstg_tags: Tuple[str, ...] = ()
    subkey: Optional[str] = Field(default=None, max_length=320)
    severity: Optional[str] = Field(default=None, max_length=32)
    status_code: Optional[int] = None
    info: Optional[str] = Field(default=None, max_length=1000)
    curl_command: Optional[str] = Field(default=None, max_length=1000)
    http_request_summary: Optional[str] = Field(default=None, max_length=512)
    partial_item: bool = False


class ReportEvidenceEntry(StrictImmutableModel):
    """Sanitized, secret-redacted evidence item linked to a finding or scan coverage."""

    evidence_alias: str = Field(..., min_length=2, max_length=64)
    evidence_source: str = Field(..., min_length=1, max_length=80)
    evidence_type: str = Field(..., min_length=1, max_length=80)
    representation_type: str = Field(..., min_length=1, max_length=64)
    sanitized_excerpt: str = Field(..., min_length=1, max_length=4000)
    parsed_items: Tuple[ReportParsedEvidenceItem, ...] = ()
    collection_truncated: bool = False
    display_truncated: bool = False
    redaction_applied: bool = True
    integrity_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    collection_timestamp: datetime

    @field_validator("redaction_applied", "collection_truncated", "display_truncated", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)


class ReportEnrichmentEntry(StrictImmutableModel):
    """Authoritative read-only enrichment reference (CVSS unavailable stays None — NEVER 0.0!)."""

    enrichment_ref_alias: str = Field(..., min_length=2, max_length=64)
    cve_id: Optional[str] = Field(default=None, max_length=40)
    cve_status: str = Field(..., min_length=1, max_length=40)
    cwe_id: Optional[str] = Field(default=None, max_length=40)
    cwe_name: Optional[str] = Field(default=None, max_length=256)
    cwe_status: str = Field(..., min_length=1, max_length=40)
    cvss_score: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    cvss_version: Optional[str] = Field(default=None, max_length=16)
    cvss_severity: Optional[str] = Field(default=None, max_length=32)
    cvss_vector: Optional[str] = Field(default=None, max_length=256)
    cvss_source: Optional[str] = Field(default=None, max_length=200)
    cvss_status: str = Field(..., min_length=1, max_length=40)
    epss_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    epss_percentile: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    epss_status: str = Field(..., min_length=1, max_length=40)
    is_cisa_kev: Optional[bool] = None
    kev_status: str = Field(..., min_length=1, max_length=40)
    owasp_2025_categories: Tuple[str, ...] = ()
    owasp_2021_categories: Tuple[str, ...] = ()
    owasp_api_2023_categories: Tuple[str, ...] = ()
    owasp_status: str = Field(..., min_length=1, max_length=40)
    enrichment_status: str = Field(..., min_length=1, max_length=40)
    enrichment_source: Optional[str] = Field(default=None, max_length=200)
    enrichment_version: Optional[str] = Field(default=None, max_length=120)
    is_stale: bool = False
    is_disputed: bool = False
    has_source_divergence: bool = False
    official_source_urls: Tuple[str, ...] = ()

    @field_validator("cvss_score", "epss_score", "epss_percentile", mode="before")
    @classmethod
    def _strict_opt_floats(cls, v):
        if v is None:
            return None
        return reject_bool_or_non_finite_float(v)

    @field_validator("is_stale", "is_disputed", "has_source_divergence", mode="before")
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)


class ReportClaimEntry(StrictImmutableModel):
    """Accepted post-validation SecurityClaim projection (NEVER raw AI or draft claims!)."""

    claim_id: str = Field(..., min_length=2, max_length=128)
    claim_type: str = Field(..., min_length=2, max_length=64)
    subject_refs: Tuple[str, ...] = ()
    statement: str = Field(..., min_length=3, max_length=4000)
    evidence_refs: Tuple[str, ...] = ()
    enrichment_refs: Tuple[str, ...] = ()
    knowledge_refs: Tuple[str, ...] = ()
    uncertainty_level: str = Field(..., min_length=2, max_length=64)
    verification_requirement: str = Field(..., min_length=2, max_length=64)
    claim_validation_status: str = Field(..., min_length=2, max_length=64)
    limitations: Tuple[str, ...] = ()
    remediation_priority: Optional[str] = Field(default=None, max_length=32)
    priority_rationale: Optional[str] = Field(default=None, max_length=1500)
    remediation_steps: Tuple[str, ...] = ()
    merged_claim_ids: Tuple[str, ...] = ()
    affected_asset_aliases: Tuple[str, ...] = ()
    original_statement: Optional[str] = Field(default=None, max_length=4000)
    translation_status: Literal["native", "deterministic_arabic", "original_preserved"] = "native"


class ReportAssetEntry(StrictImmutableModel):
    """Discovered asset/service/technology entry strictly from authoritative scan snapshot."""

    asset_alias: str = Field(..., min_length=2, max_length=64)
    asset_type: str = Field(..., min_length=1, max_length=64)
    display_value: str = Field(..., min_length=1, max_length=2048)
    scope_status: str = Field(..., min_length=1, max_length=64)
    is_api: bool = False
    open_ports: Tuple[int, ...] = ()
    status_code: Optional[int] = None
    webserver: Optional[str] = None
    technologies: Tuple[str, ...] = ()
    is_swagger_or_doc: bool = False


class ReportFindingEntry(StrictImmutableModel):
    """Unified finding entry uniting authoritative observed/enriched facts + accepted claims."""

    finding_alias: str = Field(..., min_length=2, max_length=64)
    asset_alias: str = Field(..., min_length=2, max_length=64)
    finding_category: Literal["vulnerability", "technology_detection", "informational"]
    title: str = Field(..., min_length=1, max_length=512)
    description: Optional[str] = Field(default=None, max_length=4000)
    source_tool: str = Field(..., min_length=1, max_length=64)
    source_rule: str = Field(..., min_length=1, max_length=256)
    affected_location: str = Field(..., min_length=1, max_length=2048)
    scanner_severity: str = Field(..., min_length=1, max_length=32)
    effective_severity: str = Field(..., min_length=1, max_length=32)
    severity_source: str = Field(..., min_length=1, max_length=128)
    verification_status: str = Field(..., min_length=1, max_length=64)
    is_api_context: bool = False
    enrichment_references: Tuple[ReportEnrichmentEntry, ...] = ()
    evidence_entries: Tuple[ReportEvidenceEntry, ...] = ()
    accepted_analysis_claims: Tuple[ReportClaimEntry, ...] = ()
    accepted_precondition_claims: Tuple[ReportClaimEntry, ...] = ()
    accepted_impact_claims: Tuple[ReportClaimEntry, ...] = ()
    accepted_remediation_claims: Tuple[ReportClaimEntry, ...] = ()
    accepted_priority_claims: Tuple[ReportClaimEntry, ...] = ()
    preconditions_status: Literal["covered", "not_applicable", "insufficient_evidence", "not_analyzed"] = "not_analyzed"
    impact_status: Literal["covered", "not_applicable", "insufficient_evidence", "not_analyzed"] = "not_analyzed"
    remediation_status: Literal["covered", "not_applicable", "insufficient_evidence", "not_analyzed"] = "not_analyzed"


class ReportKnowledgeCitationEntry(StrictImmutableModel):
    """Referenced PKB/SKB entry metadata (URL stays None for repo-backed PKB — never fabricated!)."""

    knowledge_id: str = Field(..., min_length=3, max_length=64)
    knowledge_type: Literal["project_kb", "security_kb"]
    title: str = Field(..., min_length=2, max_length=300)
    source_name: str = Field(..., min_length=2, max_length=200)
    source_url: Optional[str] = Field(default=None, max_length=2048)
    source_version: str = Field(..., min_length=1, max_length=120)


class ReportProvenanceBlock(StrictImmutableModel):
    """Truthful provenance & audit metadata (NEVER attributes Fake Provider or Non-AI to Gemini!)."""

    report_origin: ReportOrigin
    is_ai_assisted: bool
    is_fallback_for_ai: Literal[False] = False
    provenance_label: str = Field(..., min_length=3, max_length=200)
    execution_environment: ReportExecutionEnv
    operational_production_eligible: bool
    analysis_id: Optional[str] = Field(default=None, max_length=128)
    provider_name: Optional[str] = Field(default=None, max_length=100)
    requested_model_id: Optional[str] = Field(default=None, max_length=120)
    actual_model_id: Optional[str] = Field(default=None, max_length=120)
    provider_provenance_summary: Tuple[str, ...] = ()
    contains_fake_provider_output: bool = False
    analysis_status: Optional[ExecutionStatus] = None
    validation_status: Optional[ValidationDecision] = None
    coverage_status: CoverageStatus
    analysis_content_hash: Optional[str] = Field(default=None, pattern=SHA256_HEX_PATTERN)
    binding_proof_validation_id: Optional[str] = Field(default=None, max_length=128)
    binding_proof_verified: bool = False
    reference_snapshot_digest: str = Field(..., pattern=SHA256_HEX_PATTERN)
    input_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    versions: Optional[VersionManifest] = None
    reporting_engine_version: str = REPORTING_ENGINE_VERSION
    template_version: str = REPORT_TEMPLATE_VERSION
    stale_enrichment_notice: Optional[str] = Field(default=None, max_length=400)
    generated_at: datetime

    @field_validator(
        "is_ai_assisted",
        "operational_production_eligible",
        "contains_fake_provider_output",
        "binding_proof_verified",
        mode="before",
    )
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @model_validator(mode="after")
    def _check_origin_truthfulness(self) -> "ReportProvenanceBlock":
        if self.report_origin == "deterministic_rule_engine":
            if self.is_ai_assisted:
                raise ValueError("deterministic_rule_engine reports must have is_ai_assisted=False.")
            if self.analysis_id is not None:
                raise ValueError("deterministic_rule_engine reports must have analysis_id=None.")
            if self.provider_name is not None or self.actual_model_id is not None:
                raise ValueError("deterministic_rule_engine reports must never attribute an AI provider or model.")
        else:
            if not self.is_ai_assisted:
                raise ValueError("ai_assisted_validated reports must have is_ai_assisted=True.")
            if not self.analysis_id or not self.binding_proof_verified:
                raise ValueError("ai_assisted_validated reports require verified analysis_id and binding_proof_verified=True.")
            if self.contains_fake_provider_output and self.provider_name and "gemini" in self.provider_name.lower():
                raise ValueError("Fake Provider output must NEVER be attributed to Gemini.")
        return self


class ReportDocument(StrictImmutableModel):
    """
    Unified, immutable structured Report Document built by `ReportDataBuilder` (Section 4)
    and rendered across HTML, Markdown, JSON, and PDF by `renderers.py` (Section 8).
    """

    report_id: str = Field(..., min_length=2, max_length=128)
    owner_id: int = Field(..., ge=1)
    scan_id: str = Field(..., min_length=2, max_length=128)
    audience: ReportAudience
    language: ReportLanguage = "ar"
    title: str = Field(..., min_length=3, max_length=300)
    target_display: str = Field(..., min_length=1, max_length=512)
    scan_mode: str = Field(..., min_length=1, max_length=64)
    scan_status: str = Field(..., min_length=1, max_length=64)
    raw_observation_count: int = Field(..., ge=0)
    unique_finding_count: int = Field(..., ge=0)
    distinct_issue_type_count: int = Field(default=0, ge=0)
    assets_with_findings_count: int = Field(default=0, ge=0)
    computed_statistics: ComputedStatistics
    tool_executions: Tuple[ToolExecutionSummary, ...] = ()
    tool_coverage_disclosure: Optional[str] = Field(default=None, max_length=600)
    translation_disclosure: Optional[str] = Field(default=None, max_length=600)
    charts: ReportChartsBundle
    assets: Tuple[ReportAssetEntry, ...] = ()
    findings: Tuple[ReportFindingEntry, ...] = ()
    executive_top_findings_limit: int = Field(default=DEFAULT_EXECUTIVE_TOP_FINDINGS_LIMIT, ge=1, le=50)
    executive_top_findings_policy_note: str = Field(..., min_length=10, max_length=500)
    executive_summary_points: Tuple[str, ...] = ()
    scan_level_claims: Tuple[ReportClaimEntry, ...] = ()
    dedup_analysis_claims: Tuple[ReportClaimEntry, ...] = ()
    dedup_impact_claims: Tuple[ReportClaimEntry, ...] = ()
    dedup_risk_claims: Tuple[ReportClaimEntry, ...] = ()
    remediation_priorities: Tuple[ReportClaimEntry, ...] = ()
    key_recommendations: Tuple[ReportClaimEntry, ...] = ()
    knowledge_citations: Tuple[ReportKnowledgeCitationEntry, ...] = ()
    data_limitations: Tuple[DataLimitationRecord, ...] = ()
    scan_wide_limitations: Tuple[str, ...] = ()
    finding_specific_limitations: Tuple[str, ...] = ()
    batch_scoped_notes: Tuple[str, ...] = ()
    uncertainties_summary: Tuple[str, ...] = ()
    missing_information: Tuple[str, ...] = ()
    analysis_limitations: Tuple[str, ...] = ()
    zero_findings_security_disclaimer: Optional[str] = Field(default=None, max_length=500)
    provenance: ReportProvenanceBlock

    @field_validator("owner_id", "raw_observation_count", "unique_finding_count", "executive_top_findings_limit", mode="before")
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)

    @field_validator("report_id", "scan_id", "title", "target_display", "scan_mode", "scan_status")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "report field")

    @model_validator(mode="after")
    def _check_findings_completeness(self) -> "ReportDocument":
        if len(self.findings) != self.unique_finding_count:
            raise ValueError(
                f"ReportDocument findings count ({len(self.findings)}) must equal unique_finding_count "
                f"({self.unique_finding_count}) — silent finding omission is forbidden."
            )
        if self.provenance.report_origin == "deterministic_rule_engine":
            if (
                self.scan_level_claims
                or self.dedup_analysis_claims
                or self.dedup_impact_claims
                or self.dedup_risk_claims
                or self.remediation_priorities
                or self.key_recommendations
            ):
                raise ValueError("deterministic_rule_engine report must contain zero AI claims.")
        return self


class RenderedReportArtifact(StrictImmutableModel):
    """Final exported report artifact with deterministic SHA-256 content hash & security headers."""

    report_id: str = Field(..., min_length=2, max_length=128)
    audience: ReportAudience
    report_format: ReportFormat
    report_type: str = Field(..., min_length=3, max_length=50)
    report_origin: ReportOrigin
    media_type: str = Field(..., min_length=3, max_length=120)
    filename: str = Field(..., min_length=5, max_length=180)
    content_bytes: bytes
    content_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    size_bytes: int = Field(..., ge=1)
    template_version: str = REPORT_TEMPLATE_VERSION
    csp_header: Optional[str] = None
    rendered_at: datetime
