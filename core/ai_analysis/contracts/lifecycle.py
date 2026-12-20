"""
Coverage, ExecutionMetadata, and AnalysisOutput Contracts for ISAE v2.1 (Section 8.3 & Section 13):
- CoverageUnitRecord (typed tracking unit across all 5 AnalysisUnitType categories)
- CoverageDetails (Contract 12)
- ExecutionMetadata (Contract 11 — SYSTEM-GENERATED ONLY)
- AnalysisOutput (Contract 3 — FINAL PERSISTED SYSTEM CONTRACT)

Enforces strict four-axis consistency (`status`, `validation_status`, `coverage_status`, `publishable`)
matching DB3 Revision 2 CHECK constraints from Section 15.1.
"""

from __future__ import annotations

from datetime import datetime
from typing import ClassVar, Literal, Optional, Tuple

from pydantic import Field, field_validator, model_validator

from core.ai_analysis.contracts.base import (
    SHA256_HEX_PATTERN,
    StrictImmutableModel,
    reject_bool_as_int,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.contracts.claims import SecurityClaim, _validate_bounded_disclosure_items
from core.ai_analysis.contracts.inputs import VersionManifest
from core.ai_analysis.contracts.validation import ValidationReport
from core.ai_analysis.enums import (
    AnalysisUnitType,
    CoverageStatus,
    ExecutionStatus,
    InformationTrustCategory,
    ValidationDecision,
)

PUBLISHABLE_VALIDATION_DECISIONS = frozenset(
    {ValidationDecision.ACCEPTED, ValidationDecision.ACCEPTED_WITH_WARNINGS}
)
PUBLISHABLE_COVERAGE_STATUSES = frozenset(
    {CoverageStatus.COMPLETE, CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN}
)


class CoverageUnitRecord(StrictImmutableModel):
    """Typed coverage status record for an individual analysis unit."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    unit_type: AnalysisUnitType
    unit_id: str = Field(..., min_length=1, max_length=128)
    state: Literal["expected", "processed", "accepted", "rejected", "failed", "missing", "duplicate", "unexpected"]
    attempts: int = Field(default=0, ge=0)
    insufficient_evidence: bool = False

    @field_validator("attempts", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)

    @field_validator("insufficient_evidence", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)


class CoverageDetails(StrictImmutableModel):
    """
    Contract 12 (v2.1 Section 8.3 & Section 13.2): System-computed coverage summary.
    Includes all 4 CoverageManifest axes (findings, assets, scan stages, synthesis) plus
    explicit unit-level tracking across all 5 AnalysisUnitTypes.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    coverage_status: CoverageStatus
    expected_finding_ids: Tuple[str, ...]
    processed_finding_ids: Tuple[str, ...]
    missing_finding_ids: Tuple[str, ...] = ()
    duplicate_finding_ids: Tuple[str, ...] = ()
    expected_asset_ids: Tuple[str, ...]
    processed_asset_ids: Tuple[str, ...]
    expected_stage_names: Tuple[str, ...]
    processed_stage_names: Tuple[str, ...]
    synthesis_completed: bool
    batches_total: int = Field(..., ge=0)
    batches_succeeded: int = Field(..., ge=0)
    batches_failed: int = Field(..., ge=0)
    # Extended multi-unit visibility (optional defaults preserve exact v2.1 JSON compatibility)
    expected_evidence_ids: Tuple[str, ...] = ()
    processed_evidence_ids: Tuple[str, ...] = ()
    accepted_unit_keys: Tuple[str, ...] = ()
    rejected_unit_keys: Tuple[str, ...] = ()
    failed_unit_keys: Tuple[str, ...] = ()
    missing_unit_keys: Tuple[str, ...] = ()
    duplicate_unit_keys: Tuple[str, ...] = ()
    unexpected_unit_keys: Tuple[str, ...] = ()

    @field_validator("synthesis_completed", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)

    @field_validator("batches_total", "batches_succeeded", "batches_failed", mode="before")
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)

    @model_validator(mode="after")
    def _validate_coverage_invariants(self) -> "CoverageDetails":
        if self.batches_succeeded + self.batches_failed > self.batches_total:
            raise ValueError("batches_succeeded + batches_failed cannot exceed batches_total.")

        if self.coverage_status == CoverageStatus.COMPLETE:
            if not self.expected_finding_ids:
                raise ValueError(
                    "coverage_status='complete' requires non-empty expected_finding_ids "
                    "(use an explicit zero_findings_* status when no findings exist)."
                )
            if not self.expected_stage_names:
                raise ValueError("coverage_status='complete' requires non-empty expected_stage_names.")
            if self.batches_total > 0 and self.batches_succeeded != self.batches_total:
                raise ValueError("coverage_status='complete' requires all planned batches to succeed.")
            if (
                self.missing_finding_ids
                or self.duplicate_finding_ids
                or self.batches_failed > 0
                or not self.synthesis_completed
                or self.rejected_unit_keys
                or self.failed_unit_keys
                or self.missing_unit_keys
                or self.duplicate_unit_keys
                or self.unexpected_unit_keys
            ):
                raise ValueError(
                    "coverage_status='complete' violates Strict Fail-Closed invariants "
                    "(missing/duplicate/rejected/failed/unexpected units or incomplete synthesis present)."
                )
            if set(self.expected_finding_ids) - set(self.processed_finding_ids):
                raise ValueError("coverage_status='complete' requires 100% of expected_finding_ids processed.")
            if set(self.expected_asset_ids) - set(self.processed_asset_ids):
                raise ValueError("coverage_status='complete' requires 100% of expected_asset_ids processed.")
            if set(self.expected_stage_names) - set(self.processed_stage_names):
                raise ValueError("coverage_status='complete' requires 100% of expected_stage_names processed.")
            if set(self.expected_evidence_ids) - set(self.processed_evidence_ids):
                raise ValueError("coverage_status='complete' requires 100% of expected_evidence_ids processed.")

        if self.coverage_status == CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN:
            if self.expected_finding_ids:
                raise ValueError("zero_findings_completed_scan is invalid when expected_finding_ids is non-empty.")
            if not self.expected_stage_names:
                raise ValueError("zero_findings_completed_scan requires non-empty expected_stage_names.")
            if self.batches_total > 0 and self.batches_succeeded != self.batches_total:
                raise ValueError("zero_findings_completed_scan requires all planned batches to succeed.")
            if (
                self.batches_failed > 0
                or not self.synthesis_completed
                or self.rejected_unit_keys
                or self.failed_unit_keys
                or self.missing_unit_keys
                or self.duplicate_unit_keys
                or self.unexpected_unit_keys
            ):
                raise ValueError("zero_findings_completed_scan violates Strict Fail-Closed invariants.")
            if set(self.expected_asset_ids) - set(self.processed_asset_ids):
                raise ValueError("zero_findings_completed_scan requires 100% of expected_asset_ids processed.")
            if set(self.expected_stage_names) - set(self.processed_stage_names):
                raise ValueError("zero_findings_completed_scan requires 100% of expected_stage_names processed.")
        return self


class ExecutionMetadata(StrictImmutableModel):
    """
    Contract 11 (v2.1 Section 8.3): SYSTEM-GENERATED ONLY.
    Never populated or editable by the AI model. Enforces four-axis publishability consistency.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    analysis_id: str = Field(..., min_length=2, max_length=128)
    scan_id: str = Field(..., min_length=2, max_length=128)
    provider_name: str = Field(..., min_length=1, max_length=100)
    model_name: str = Field(..., min_length=1, max_length=120)
    versions: VersionManifest
    input_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    content_hash: Optional[str] = Field(default=None, pattern=SHA256_HEX_PATTERN)
    status: ExecutionStatus
    validation_status: ValidationDecision
    coverage_status: CoverageStatus
    publishable: bool
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

    @field_validator("publishable", mode="before")
    @classmethod
    def _strict_publishable(cls, v):
        return reject_non_bool(v)

    @field_validator("analysis_id", "scan_id", "provider_name", "model_name")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "execution metadata field")

    @model_validator(mode="after")
    def _validate_four_axis_consistency(self) -> "ExecutionMetadata":
        # Strict publishability invariant matching DB3 Revision 2 CHECK constraint (v2.1 Section 15.1)
        if self.publishable:
            if self.status != ExecutionStatus.COMPLETED:
                raise ValueError(f"publishable=True requires status='completed', got {self.status.value!r}.")
            if self.validation_status not in PUBLISHABLE_VALIDATION_DECISIONS:
                raise ValueError(
                    f"publishable=True forbids validation_status={self.validation_status.value!r}."
                )
            if self.coverage_status not in PUBLISHABLE_COVERAGE_STATUSES:
                raise ValueError(
                    f"publishable=True forbids coverage_status={self.coverage_status.value!r}."
                )
            if self.content_hash is None:
                raise ValueError("publishable=True requires a non-null SHA-256 content_hash.")
            if self.completed_at is None:
                raise ValueError("publishable=True requires a non-null completed_at timestamp.")

        # Completed execution cannot have REJECTED/NOT_VALIDATED validation or INCOMPLETE/NOT_STARTED coverage
        if self.status == ExecutionStatus.COMPLETED:
            if self.validation_status in (ValidationDecision.NOT_VALIDATED, ValidationDecision.REJECTED):
                raise ValueError(
                    f"status='completed' cannot pair with validation_status={self.validation_status.value!r}."
                )
            if self.coverage_status in (CoverageStatus.NOT_STARTED, CoverageStatus.INCOMPLETE):
                raise ValueError(
                    f"status='completed' cannot pair with coverage_status={self.coverage_status.value!r}."
                )
            if self.completed_at is None:
                raise ValueError("status='completed' requires completed_at timestamp.")

        if self.status in (ExecutionStatus.PENDING, ExecutionStatus.PREPARING) and self.completed_at is not None:
            raise ValueError(f"Non-terminal status {self.status.value!r} cannot have completed_at set.")
        return self


class AnalysisOutput(StrictImmutableModel):
    """
    Contract 3 (v2.1 Section 8.3): FINAL PERSISTED SYSTEM CONTRACT combining
    system-generated ExecutionMetadata, CoverageDetails, ValidationReport, and finalized SecurityClaims.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    execution_metadata: ExecutionMetadata
    coverage_details: CoverageDetails
    validation_report: ValidationReport
    claims: Tuple[SecurityClaim, ...]
    uncertainties_summary: Tuple[str, ...] = Field(default=(), max_length=25)
    missing_information: Tuple[str, ...] = Field(default=(), max_length=25)
    analysis_limitations: Tuple[str, ...] = Field(default=(), max_length=25)

    @field_validator("uncertainties_summary")
    @classmethod
    def _bounded_uncertainties(cls, v: Tuple[str, ...]) -> Tuple[str, ...]:
        return _validate_bounded_disclosure_items(v, "uncertainties_summary")

    @field_validator("missing_information")
    @classmethod
    def _bounded_missing_info(cls, v: Tuple[str, ...]) -> Tuple[str, ...]:
        return _validate_bounded_disclosure_items(v, "missing_information")

    @field_validator("analysis_limitations")
    @classmethod
    def _bounded_analysis_limitations(cls, v: Tuple[str, ...]) -> Tuple[str, ...]:
        return _validate_bounded_disclosure_items(v, "analysis_limitations")

    @model_validator(mode="after")
    def _validate_cross_section_consistency(self) -> "AnalysisOutput":
        from core.ai_analysis.serialization import compute_content_hash

        # 1. ExecutionMetadata must agree with CoverageDetails and ValidationReport
        if self.execution_metadata.coverage_status != self.coverage_details.coverage_status:
            raise ValueError(
                "execution_metadata.coverage_status does not match coverage_details.coverage_status."
            )
        if self.execution_metadata.validation_status != self.validation_report.overall_decision:
            raise ValueError(
                "execution_metadata.validation_status does not match validation_report.overall_decision."
            )

        # 2. Unique claim_ids
        claim_ids = [c.claim_id for c in self.claims]
        if len(set(claim_ids)) != len(claim_ids):
            raise ValueError("Duplicate claim_id values found in AnalysisOutput.claims.")

        # 3. Verify actual content_hash integrity whenever content_hash is populated
        if self.execution_metadata.content_hash is not None:
            actual_hash = compute_content_hash(self)
            if self.execution_metadata.content_hash != actual_hash:
                raise ValueError(
                    "execution_metadata.content_hash does not match actual computed content hash "
                    "(a syntactically valid 64-hex string is insufficient without content match)."
                )

        # 4. If execution is publishable, NO blocking issues, NO rejected/review_required claims may exist
        if self.execution_metadata.publishable:
            if (
                self.validation_report.blocking_issue_count > 0
                or self.validation_report.rejected_claim_ids
                or self.validation_report.review_required_claim_ids
            ):
                raise ValueError(
                    "Publishable AnalysisOutput cannot have blocking issues, rejected claims, or pending mandatory review claims."
                )
            for c in self.claims:
                if not c.claim_publishable or c.claim_validation_status not in PUBLISHABLE_VALIDATION_DECISIONS:
                    raise ValueError(
                        f"Publishable AnalysisOutput contains non-publishable claim {c.claim_id!r} "
                        f"(status={c.claim_validation_status.value!r}, publishable={c.claim_publishable})."
                    )
        return self
