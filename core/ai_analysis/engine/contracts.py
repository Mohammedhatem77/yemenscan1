"""
Typed, Immutable Contracts for Phase 9 — Security Analysis Engine (`core/ai_analysis/engine/`).

Design invariants:
- Reuses Phase 3–8 canonical contracts (`AnalysisInput`, `DraftSecurityClaim`, `ExecutionMetadata`,
  `CoverageDetails`, `EvidenceRecord`, `EnrichmentReference`, `KnowledgeReference`, `ContextManifest`,
  `RetrievalManifest`, `SynthesisPlanContract`, `ComputedStatistics`, `ProviderErrorCode`) without
  duplicating or weakening any of them.
- Enforces `extra="forbid"` and deep immutability on every contract.
- Strictly maintains `publishable = False` and `validation_state = "pending_semantic_validation"`
  throughout Phase 9 (semantic validation `VG-01..VG-15` belongs strictly to Phase 10).
- Strictly separates AI Analysis outputs from Non-AI `DeterministicSummaryResult`.
- Zero SQLAlchemy, psycopg2, FastAPI, Celery, Redis, Gemini SDK, urllib3, or network imports.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal, Optional, Tuple

from pydantic import Field, field_validator, model_validator

from core.ai_analysis.context.contracts import (
    BatchPlan,
    ContextManifest,
    RetrievalManifest,
    SynthesisPlanContract,
)
from core.ai_analysis.contracts.base import (
    CONTRACT_VERSION,
    SHA256_HEX_PATTERN,
    StrictImmutableModel,
    reject_bool_as_int,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.contracts.claims import DraftSecurityClaim
from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import ComputedStatistics, ToolExecutionSummary
from core.ai_analysis.contracts.lifecycle import CoverageDetails, ExecutionMetadata
from core.ai_analysis.contracts.provenance import (
    DataLimitationRecord,
    EnrichmentReference,
    KnowledgeReference,
)
from core.ai_analysis.enums import (
    CoverageStatus,
    ExecutionStatus,
    ProviderErrorCode,
    ValidationDecision,
)
from core.ai_analysis.prompts.registry import AnalysisTaskType
from core.ai_analysis.providers.base import ResponseProvenance

ENGINE_VERSION: str = "1.0.0"
ENGINE_CONTRACT_VERSION: str = "1.0.0"
PHASE_9_FORBIDS_PUBLISHABLE: bool = True


class PreconditionState(str, Enum):
    """Explicit vulnerability applicability precondition states (Phase 9 — Section 9)."""

    SATISFIED = "SATISFIED"
    NOT_SATISFIED = "NOT_SATISFIED"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class RelationshipClassification(str, Enum):
    """Explicit classification separating observed facts from correlation hypotheses (Section 12)."""

    VERIFIED_RELATIONSHIP = "verified_relationship"
    OBSERVED_ASSOCIATION = "observed_association"
    CORRELATION_HYPOTHESIS = "correlation_hypothesis"
    UNKNOWN_RELATIONSHIP = "unknown_relationship"


class BatchExecutionState(str, Enum):
    """
    Fine-grained Phase 9 execution tracking states (Sections 13 & 14).
    NOTE: `STRUCTURALLY_VALID` and `PENDING_SEMANTIC_VALIDATION` are NEVER equivalent to
    Phase 10 `ACCEPTED` or `publishable=True`.
    """

    PLANNED = "planned"
    PREPARED = "prepared"
    ATTEMPTED = "attempted"
    RESPONSE_RECEIVED = "response_received"
    STRUCTURALLY_VALID = "structurally_valid"
    PENDING_SEMANTIC_VALIDATION = "pending_semantic_validation"
    BLOCKED = "blocked"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ObservedRelationshipSeed(StrictImmutableModel):
    """
    Factually observed structural relationship extracted strictly from `AnalysisInput`
    (e.g., finding-to-asset or multiple findings sharing the same asset).
    NEVER asserts a confirmed attack chain or exploitation path.
    """

    relationship_id: str = Field(..., min_length=3, max_length=64)
    classification: Literal["verified_relationship", "observed_association"]
    source_ref: str = Field(..., min_length=1, max_length=128)
    target_ref: str = Field(..., min_length=1, max_length=128)
    basis: str = Field(..., min_length=5, max_length=300)
    is_confirmed_attack_path: Literal[False] = False


class PreconditionAssessmentSeed(StrictImmutableModel):
    """
    Initial non-authoritative precondition framing for a finding (Section 9).
    Missing information ALWAYS maps to `PreconditionState.UNKNOWN` (never `NOT_SATISFIED`).
    """

    finding_id: str = Field(..., min_length=1, max_length=128)
    finding_category: Literal["vulnerability", "technology_detection", "informational"]
    network_reachability_state: PreconditionState = PreconditionState.UNKNOWN
    authentication_state: PreconditionState = PreconditionState.UNKNOWN
    evidence_sufficiency_state: PreconditionState = PreconditionState.UNKNOWN
    enrichment_grounding_state: PreconditionState = PreconditionState.UNKNOWN
    applicable_note: str = Field(..., min_length=5, max_length=400)


class AnalysisTaskSpec(StrictImmutableModel):
    """Typed specification for one planned analytical task (Phase 9 — Section 6)."""

    task_id: str = Field(..., min_length=3, max_length=64)
    task_type: AnalysisTaskType
    merged_analytical_functions: Tuple[str, ...] = Field(..., min_length=1)
    required_inputs: Tuple[str, ...] = Field(..., min_length=1)
    related_asset_ids: Tuple[str, ...] = ()
    related_finding_ids: Tuple[str, ...] = ()
    required_evidence_ids: Tuple[str, ...] = ()
    required_knowledge_hints: Tuple[str, ...] = ()
    expected_output_contract: Literal["AIAnalysisPayload"] = "AIAnalysisPayload"
    dependencies: Tuple[str, ...] = ()
    coverage_unit_keys: Tuple[str, ...] = ()
    limitations: Tuple[str, ...] = ()
    is_executable: bool = True
    skip_reason: Optional[str] = Field(default=None, max_length=300)

    @field_validator("is_executable", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)

    @field_validator("task_id")
    @classmethod
    def _non_blank_id(cls, v: str) -> str:
        return require_non_blank_str(v, "task_id")


class AnalysisTaskPlan(StrictImmutableModel):
    """Complete deterministic task plan generated by `AnalysisTaskPlanner` (Sections 6–12)."""

    engine_contract_version: str = Field(default=ENGINE_CONTRACT_VERSION, min_length=3, max_length=32)
    analysis_id: str = Field(..., min_length=2, max_length=128)
    scan_id: str = Field(..., min_length=2, max_length=128)
    scan_mode: Literal["sequential", "independent"]
    scan_status: str = Field(..., min_length=1, max_length=64)
    input_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    tasks: Tuple[AnalysisTaskSpec, ...] = Field(..., min_length=1)
    merge_and_split_rules_applied: Tuple[str, ...] = Field(..., min_length=1)
    precondition_seeds: Tuple[PreconditionAssessmentSeed, ...] = ()
    observed_relationships: Tuple[ObservedRelationshipSeed, ...] = ()
    prohibited_fabrications: Tuple[str, ...] = (
        "financial_loss_estimation",
        "business_criticality_assumption",
        "affected_user_count_fabrication",
        "regulatory_fine_estimation",
        "unverified_database_breach_or_data_exfiltration",
        "fabricated_numeric_confidence_or_risk_score",
        "fabricated_cvss_cve_cwe_epss_kev_owasp",
        "confirmed_attack_chain_without_proof",
    )
    limitations: Tuple[str, ...] = ()
    plan_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)


class BatchExecutionRecord(StrictImmutableModel):
    """Auditable execution outcome for a single planned batch (Sections 13, 14, 20)."""

    batch_id: str = Field(..., min_length=3, max_length=64)
    batch_index: int = Field(..., ge=0)
    task_id: str = Field(..., min_length=3, max_length=64)
    task_type: AnalysisTaskType
    state: BatchExecutionState
    owned_unit_keys: Tuple[str, ...] = Field(..., min_length=1)
    finding_ids: Tuple[str, ...] = ()
    asset_ids: Tuple[str, ...] = ()
    evidence_ids: Tuple[str, ...] = ()
    request_id: Optional[str] = Field(default=None, max_length=128)
    context_content_hash: Optional[str] = Field(default=None, pattern=SHA256_HEX_PATTERN)
    retrieval_fingerprint: Optional[str] = Field(default=None, pattern=SHA256_HEX_PATTERN)
    provider_name: Optional[str] = Field(default=None, max_length=100)
    requested_model_id: Optional[str] = Field(default=None, max_length=120)
    actual_model_id: Optional[str] = Field(default=None, max_length=120)
    reported_model_version: Optional[str] = Field(default=None, max_length=120)
    response_provenance: Optional[ResponseProvenance] = None
    provider_trace_id: Optional[str] = Field(default=None, max_length=256)
    finish_reason: Optional[str] = Field(default=None, max_length=64)
    prompt_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    thinking_tokens: Optional[int] = Field(default=None, ge=0)
    attempt_count: int = Field(default=0, ge=0)
    draft_claims_count: int = Field(default=0, ge=0)
    error_code: Optional[ProviderErrorCode] = None
    error_detail: Optional[str] = Field(default=None, max_length=500)
    reason_codes: Tuple[str, ...] = ()
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None

    @field_validator(
        "batch_index",
        "prompt_tokens",
        "output_tokens",
        "total_tokens",
        "attempt_count",
        "draft_claims_count",
        mode="before",
    )
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)


class CollectedDraftClaimRecord(StrictImmutableModel):
    """
    Wraps a raw, unmodified `DraftSecurityClaim` with its exact provenance for Phase 10 handoff.
    NEVER upgrades a draft claim to an accepted or publishable `SecurityClaim`.
    """

    batch_id: str = Field(..., min_length=3, max_length=64)
    batch_index: int = Field(..., ge=0)
    task_id: str = Field(..., min_length=3, max_length=64)
    task_type: AnalysisTaskType
    request_id: str = Field(..., min_length=2, max_length=128)
    context_content_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    provider_name: str = Field(..., min_length=1, max_length=100)
    requested_model_id: str = Field(..., min_length=1, max_length=120)
    actual_model_id: str = Field(..., min_length=1, max_length=120)
    response_provenance: ResponseProvenance
    claim: DraftSecurityClaim
    validation_state: Literal["pending_semantic_validation"] = "pending_semantic_validation"
    publishable: Literal[False] = False

    @field_validator("batch_index", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)


class UnitExecutionProgress(StrictImmutableModel):
    """Tracks one expected unit's Phase 9 execution progress separately from Phase 10 validation."""

    unit_key: str = Field(..., min_length=3, max_length=200)
    batch_id: Optional[str] = Field(default=None, max_length=64)
    execution_state: BatchExecutionState
    attempts: int = Field(default=0, ge=0)

    @field_validator("attempts", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)


class EngineCoverageTrackerState(StrictImmutableModel):
    """
    Explicitly separates the 4 coverage & publishability axes (Phase 9 — Section 14):
    1. Scan Coverage (observed tool runs & scan status)
    2. Analysis Execution Coverage (Phase 9 batch/unit execution progress)
    3. Analysis Validation Coverage (Phase 3 CoverageDetails — unvalidated in Phase 9!)
    4. Publishability (strictly False throughout Phase 9)
    """

    scan_status: str = Field(..., min_length=1, max_length=64)
    scan_coverage_preview: CoverageStatus
    total_expected_units: int = Field(..., ge=0)
    planned_units_count: int = Field(..., ge=0)
    pending_semantic_validation_units_count: int = Field(..., ge=0)
    blocked_units_count: int = Field(..., ge=0)
    failed_units_count: int = Field(..., ge=0)
    cancelled_units_count: int = Field(..., ge=0)
    duplicate_unit_keys: Tuple[str, ...] = ()
    unexpected_unit_keys: Tuple[str, ...] = ()
    unplanned_unit_keys: Tuple[str, ...] = ()
    unit_progress: Tuple[UnitExecutionProgress, ...] = ()
    validation_coverage_details: CoverageDetails
    all_batches_structurally_received: bool
    validation_completed: Literal[False] = False
    publishable: Literal[False] = False


class SynthesisReadinessAssessment(StrictImmutableModel):
    """
    Strict Fail-Closed synthesis gating decision (Phase 9 — Section 17).
    In Phase 9 (without Phase 10 validated claims), `is_synthesis_allowed` is ALWAYS False.
    """

    synthesis_plan: Optional[SynthesisPlanContract] = None
    required_prerequisite_batch_ids: Tuple[str, ...] = ()
    structurally_completed_batch_ids: Tuple[str, ...] = ()
    missing_or_failed_batch_ids: Tuple[str, ...] = ()
    accepted_validation_available: bool = False
    is_synthesis_allowed: bool = False
    synthesis_executed: Literal[False] = False
    blocking_reasons: Tuple[str, ...] = ()

    @field_validator("accepted_validation_available", "is_synthesis_allowed", mode="before")
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @model_validator(mode="after")
    def _enforce_fail_closed(self) -> "SynthesisReadinessAssessment":
        if self.is_synthesis_allowed:
            if (
                not self.accepted_validation_available
                or self.missing_or_failed_batch_ids
                or self.blocking_reasons
                or self.synthesis_plan is None
            ):
                raise ValueError(
                    "Synthesis cannot be allowed when prerequisite batches failed/missing, "
                    "validation is absent, or blocking reasons exist."
                )
        return self


class ValidationHandoffBundle(StrictImmutableModel):
    """
    Complete Phase 9 -> Phase 10 handoff contract (Section 16).
    Contains every immutable reference, manifest, batch record, and draft claim needed by
    future Validation Gateway (`VG-01..VG-15`), while strictly guaranteeing `publishable = False`
    and `execution_metadata.validation_status == ValidationDecision.NOT_VALIDATED`.
    """

    engine_version: str = Field(default=ENGINE_VERSION, min_length=3, max_length=32)
    contract_version: Literal["1.1.0"] = CONTRACT_VERSION  # type: ignore[assignment]
    handoff_id: str = Field(..., min_length=3, max_length=128)
    analysis_id: str = Field(..., min_length=2, max_length=128)
    owner_id: int = Field(..., gt=0)
    scan_id: str = Field(..., min_length=2, max_length=128)
    input_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    snapshot_digest: str = Field(..., pattern=SHA256_HEX_PATTERN)
    task_plan: AnalysisTaskPlan
    batch_plan: BatchPlan
    original_evidence_records: Tuple[EvidenceRecord, ...]
    enrichment_references: Tuple[EnrichmentReference, ...]
    selected_knowledge_references: Tuple[KnowledgeReference, ...]
    context_manifests: Tuple[ContextManifest, ...]
    retrieval_manifests: Tuple[RetrievalManifest, ...]
    batch_records: Tuple[BatchExecutionRecord, ...]
    draft_claims: Tuple[CollectedDraftClaimRecord, ...]
    uncertainties_summary: Tuple[str, ...] = ()
    missing_information: Tuple[str, ...] = ()
    analysis_limitations: Tuple[str, ...] = ()
    execution_metadata: ExecutionMetadata
    coverage_details: CoverageDetails
    engine_coverage: EngineCoverageTrackerState
    synthesis_readiness: SynthesisReadinessAssessment
    handoff_status: Literal[
        "pending_semantic_validation",
        "execution_failed",
        "execution_cancelled",
        "blocked_by_policy",
    ]
    provider_provenance_summary: Tuple[ResponseProvenance, ...] = ()
    contains_fake_provider_output: bool = False
    publishable: Literal[False] = False
    created_at: datetime

    @field_validator("owner_id", mode="before")
    @classmethod
    def _strict_owner(cls, v):
        return reject_bool_as_int(v)

    @field_validator("contains_fake_provider_output", mode="before")
    @classmethod
    def _strict_fake_bool(cls, v):
        return reject_non_bool(v)

    @model_validator(mode="after")
    def _enforce_phase9_unvalidated_invariants(self) -> "ValidationHandoffBundle":
        if self.execution_metadata.publishable:
            raise ValueError("Phase 9 ValidationHandoffBundle forbids execution_metadata.publishable=True.")
        if self.execution_metadata.status == ExecutionStatus.COMPLETED:
            raise ValueError("Phase 9 ValidationHandoffBundle forbids ExecutionStatus.COMPLETED before Phase 10.")
        if self.execution_metadata.validation_status != ValidationDecision.NOT_VALIDATED:
            raise ValueError(
                "Phase 9 ValidationHandoffBundle requires validation_status='not_validated' prior to Phase 10."
            )
        if "fake_provider" in self.provider_provenance_summary and not self.contains_fake_provider_output:
            raise ValueError("contains_fake_provider_output must be True whenever fake_provider provenance is present.")
        return self


class DeterministicSummaryResult(StrictImmutableModel):
    """
    Standalone, explicitly requested, Non-AI deterministic scan summary (Phase 9 — Section 21).
    NEVER acts as an automatic fallback when AI fails and is NEVER labeled as Gemini Analysis.
    Strictly preserves raw vs unique counts, finding categories, verified CVSS coverage,
    and scan coverage limitations without fabricating risks or financial losses.
    """

    summary_source: Literal["deterministic_non_ai_summary"] = "deterministic_non_ai_summary"
    is_ai_generated: Literal[False] = False
    is_fallback_for_ai: Literal[False] = False
    requires_explicit_user_request: Literal[True] = True
    analysis_id: str = Field(..., min_length=2, max_length=128)
    owner_id: int = Field(..., gt=0)
    scan_id: str = Field(..., min_length=2, max_length=128)
    input_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    scan_mode: Literal["sequential", "independent"]
    scan_status: str = Field(..., min_length=1, max_length=64)
    scan_coverage_classification: CoverageStatus
    total_assets_observed: int = Field(..., ge=0)
    asset_type_breakdown: Tuple[Tuple[str, int], ...] = ()
    raw_observation_count: int = Field(..., ge=0)
    unique_finding_count: int = Field(..., ge=0)
    computed_statistics: ComputedStatistics
    tool_executions: Tuple[ToolExecutionSummary, ...]
    data_limitations: Tuple[DataLimitationRecord, ...] = ()
    non_ai_disclaimers: Tuple[str, ...] = (
        "This summary is deterministically computed from observed/enriched scan facts ONLY and is NOT AI or Gemini analysis.",
        "Technical severity and verified CVSS scores do NOT establish organizational risk, business criticality, or financial loss.",
        "Missing CVSS scores are never treated as 0.0; absence from CISA KEV does not prove non-exploitation.",
        "Zero Findings does not prove the scanned target is secure or free of vulnerabilities.",
    )
    generated_at: datetime

    @field_validator("owner_id", "total_assets_observed", "raw_observation_count", "unique_finding_count", mode="before")
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)
