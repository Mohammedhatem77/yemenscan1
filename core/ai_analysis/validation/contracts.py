"""
Typed, Immutable Contracts for Phase 10 — Anti-Hallucination & Validation Gateway (`core/ai_analysis/validation/`).

Design invariants:
- Reuses Phase 3–9 canonical contracts (`ValidationIssue`, `ValidationReport`, `SecurityClaim`,
  `DraftSecurityClaim`, `AnalysisOutput`, `ExecutionMetadata`, `CoverageDetails`, `ValidationDecision`,
  `CoverageStatus`, `ExecutionStatus`, `VersionManifest`) without duplicating or weakening any of them.
- Enforces `extra="forbid"` and deep immutability on every contract.
- Explicitly classifies validation capability into 4 honest categories (`DETERMINISTIC`,
  `SEMANTIC_HEURISTIC`, `HUMAN_REVIEW_REQUIRED`, `CANNOT_BE_GUARANTEED_AUTOMATICALLY`) and
  NEVER claims 100% automated hallucination prevention.
- Mints process-authenticated `ValidationBindingProof` tokens via an internal HMAC-SHA-256 key so
  external callers cannot forge a `ValidationReport(overall_decision="accepted")` or reuse a report
  across different analyses, snapshots, or tampered outputs.
- Strictly maintains `PHASE_10_PRODUCTION_MODE_BLOCKED = True` separating logical validation
  eligibility from operational production publication.
- Zero SQLAlchemy, psycopg2, FastAPI, Celery, Redis, Gemini SDK, urllib3, or network imports.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime
from enum import Enum
from typing import ClassVar, Literal, Optional, Tuple

from pydantic import Field, field_validator, model_validator

from core.ai_analysis.contracts.base import (
    CONTRACT_VERSION,
    SHA256_HEX_PATTERN,
    StrictImmutableModel,
    reject_bool_as_int,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.contracts.claims import SecurityClaim
from core.ai_analysis.contracts.inputs import VersionManifest
from core.ai_analysis.contracts.lifecycle import AnalysisOutput, CoverageDetails
from core.ai_analysis.contracts.validation import ValidationIssue, ValidationReport
from core.ai_analysis.enums import (
    ClaimType,
    InformationTrustCategory,
    ValidationDecision,
)
from core.ai_analysis.prompts.registry import AnalysisTaskType
from core.ai_analysis.providers.base import ResponseProvenance
from core.ai_analysis.serialization import canonical_dumps, sha256_canonical

VALIDATION_ENGINE_VERSION: str = "1.0.0"
VALIDATION_POLICY_VERSION: str = "validation-1.0.0"
MAX_REPAIR_ATTEMPTS: int = 2
DEFAULT_MAX_ANALYSIS_REPAIR_ATTEMPTS: int = 6
PHASE_10_PRODUCTION_MODE_BLOCKED: bool = True

# Process-local fallback HMAC signing keys; in multi-process FastAPI + Celery deployments,
# `configure_validation_trust_keys(...)` injects purpose-separated operational keys from a
# trusted secret provider (never persisted in DB/Redis/repo, never mixed with DEK/KEK).
_GATEWAY_BINDING_KEY: bytes = secrets.token_bytes(32)
_CONTROL_PLANE_REVIEW_AUTH_KEY: bytes = secrets.token_bytes(32)


def configure_validation_trust_keys(
    *,
    binding_hmac_key: Optional[bytes] = None,
    review_auth_hmac_key: Optional[bytes] = None,
) -> None:
    """
    Configures purpose-separated HMAC-SHA-256 keys for cross-process verification between
    FastAPI and Celery Workers (Phase 11 — Section 10).
    Keys MUST be >= 32 bytes and strictly distinct by purpose.
    """
    global _GATEWAY_BINDING_KEY, _CONTROL_PLANE_REVIEW_AUTH_KEY
    new_binding = _GATEWAY_BINDING_KEY if binding_hmac_key is None else bytes(binding_hmac_key)
    new_review = _CONTROL_PLANE_REVIEW_AUTH_KEY if review_auth_hmac_key is None else bytes(review_auth_hmac_key)
    if len(new_binding) < 32:
        raise ValueError("binding_hmac_key must be at least 32 bytes.")
    if len(new_review) < 32:
        raise ValueError("review_auth_hmac_key must be at least 32 bytes.")
    if hmac.compare_digest(new_binding, new_review):
        raise ValueError("HMAC_KEY_PURPOSE_COLLISION: binding_hmac_key and review_auth_hmac_key MUST be distinct.")
    _GATEWAY_BINDING_KEY = new_binding
    _CONTROL_PLANE_REVIEW_AUTH_KEY = new_review


def reset_ephemeral_validation_trust_keys() -> None:
    """Resets validation HMAC keys to fresh process-local CSPRNG keys (isolated tests only)."""
    global _GATEWAY_BINDING_KEY, _CONTROL_PLANE_REVIEW_AUTH_KEY
    _GATEWAY_BINDING_KEY = secrets.token_bytes(32)
    _CONTROL_PLANE_REVIEW_AUTH_KEY = secrets.token_bytes(32)


class _GatewayIssuanceSentinel:
    """Module-private sentinel preventing external callers from forging ValidationBindingProof."""


_GATEWAY_ISSUANCE_SENTINEL = _GatewayIssuanceSentinel()

# Critical security / isolation / privacy violations that MUST NEVER be sent to AI Repair (0 attempts).
NON_REPAIRABLE_VIOLATION_CODES: frozenset[str] = frozenset(
    {
        "CROSS_TENANT_LEAK",
        "CROSS_SCAN_LEAK",
        "UNAUTHORIZED_SCOPE_ACCESS",
        "SECRET_OR_RAW_TARGET_LEAK",
        "SECRET_LEAK_DETECTED",
        "PSEUDONYMIZATION_MAP_LEAK",
        "PSEUDONYMIZATION_MAP_UNAVAILABLE",
        "PRIVACY_POLICY_VIOLATION",
        "UNAUTHORIZED_EXECUTION_ATTEMPT",
        "UNSAFE_EXECUTABLE_COMMAND",
        "UNSAFE_HTML_OUTPUT",
        "SNAPSHOT_INTEGRITY_FAILED",
        "FORGED_VALIDATION_REPORT",
        "HANDOFF_DRAFT_CLAIMS_TAMPERED",
        "HANDOFF_DRAFT_CLAIMS_COUNT_MISMATCH",
    }
)


class ValidationCapabilityClass(str, Enum):
    """Explicit 4-tier classification of validation capability (ISAE v2.2 Section 10.1)."""

    DETERMINISTIC = "DETERMINISTIC"
    SEMANTIC_HEURISTIC = "SEMANTIC_HEURISTIC"
    HUMAN_REVIEW_REQUIRED = "HUMAN_REVIEW_REQUIRED"
    CANNOT_BE_GUARANTEED_AUTOMATICALLY = "CANNOT_BE_GUARANTEED_AUTOMATICALLY"


class GateEvaluationStatus(str, Enum):
    """Explicit gate evaluation outcome — NOT_EVALUATED is NEVER treated as PASS."""

    PASS = "PASS"
    FAIL = "FAIL"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_EVALUATED = "NOT_EVALUATED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"


class EvidenceSupportLevel(str, Enum):
    """Explicit 5-level evidence support hierarchy (+ NOT_FOUND) required by VG-13 (Section 20)."""

    NOT_FOUND = "not_found"
    EXISTS_ONLY = "evidence_exists"
    BOUND_TO_SUBJECT = "evidence_is_correctly_bound"
    RELEVANT_TO_CLAIM = "evidence_is_relevant"
    SUPPORTS_CLAIM = "evidence_supports_claim"
    SUFFICIENT_FOR_CONFIRMATION = "evidence_is_sufficient_for_confirmation"


class GateExecutionRecord(StrictImmutableModel):
    """Auditable per-gate execution record for each of VG-01 through VG-15 (Section 23)."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    gate_id: str = Field(..., pattern=r"^VG-(0[1-9]|1[0-5])$")
    gate_name: str = Field(..., min_length=3, max_length=120)
    gate_version: str = Field(..., min_length=3, max_length=32)
    inputs_used: Tuple[str, ...] = Field(..., min_length=1)
    capability_classes: Tuple[ValidationCapabilityClass, ...] = Field(..., min_length=1)
    applicable_claim_types: Tuple[str, ...] = ()
    evaluation_status: GateEvaluationStatus
    issues: Tuple[ValidationIssue, ...] = ()
    affected_claim_ids: Tuple[str, ...] = ()
    reason_codes: Tuple[str, ...] = ()
    required_action: Literal[
        "none",
        "warn_only",
        "repair_or_reject",
        "human_review_required",
        "immediate_reject_no_repair",
        "block_due_to_unevaluated_gate",
    ]
    not_evaluated_reason: Optional[str] = Field(default=None, max_length=300)

    @field_validator("gate_name", "gate_version")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "gate field")


class ClaimValidationTrace(StrictImmutableModel):
    """Complete per-claim provenance & validation audit trail preserving original draft linkage (Section 29)."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    claim_id: str = Field(..., pattern=r"^CLM-[A-Z0-9]+-\d{4,}$", max_length=64)
    draft_claim_key: str = Field(..., min_length=1, max_length=64)
    batch_id: str = Field(..., min_length=3, max_length=64)
    batch_index: int = Field(..., ge=0)
    task_id: str = Field(..., min_length=3, max_length=64)
    task_type: AnalysisTaskType
    response_provenance: ResponseProvenance
    claim_type: ClaimType
    claim_content_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    evidence_support_level: EvidenceSupportLevel
    gate_statuses: Tuple[Tuple[str, GateEvaluationStatus], ...] = ()
    issues: Tuple[ValidationIssue, ...] = ()
    decision: ValidationDecision
    claim_publishable: bool
    repair_attempts_used: int = Field(default=0, ge=0, le=MAX_REPAIR_ATTEMPTS)
    human_review_state: Literal["not_required", "pending", "approved", "rejected"] = "not_required"
    knowledge_versions: Tuple[str, ...] = ()

    @field_validator("batch_index", "repair_attempts_used", mode="before")
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)

    @field_validator("claim_publishable", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)


ObligationState = Literal[
    "required",
    "satisfied",
    "insufficient_evidence",
    "not_applicable",
    "missing",
    "rejected",
    "review_required",
]


class AnalyticalObligation(StrictImmutableModel):
    """One required analytical obligation expected from a planned batch/subject (Sections 2.3, 8 & 30)."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    obligation_id: str = Field(..., min_length=3, max_length=128)
    subject_ref: str = Field(..., min_length=1, max_length=128)
    unit_key: str = Field(..., min_length=3, max_length=200)
    task_type: AnalysisTaskType
    required_function: str = Field(..., min_length=3, max_length=64)
    accepted_claim_types: Tuple[ClaimType, ...] = Field(..., min_length=1)
    obligation_state: ObligationState = "required"
    satisfied: bool = False
    satisfied_by_claim_ids: Tuple[str, ...] = ()
    unsatisfied_reason: Optional[str] = Field(default=None, max_length=256)

    @field_validator("satisfied", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)

    @model_validator(mode="after")
    def _check_state_consistency(self) -> "AnalyticalObligation":
        if self.obligation_state in ("satisfied", "insufficient_evidence", "not_applicable") and not self.satisfied:
            raise ValueError(f"obligation_state={self.obligation_state!r} requires satisfied=True.")
        if self.obligation_state in ("required", "missing", "rejected", "review_required") and self.satisfied:
            raise ValueError(f"obligation_state={self.obligation_state!r} cannot have satisfied=True.")
        return self


class ObligationCoverageResult(StrictImmutableModel):
    """System-computed analytical obligation coverage assessment (Sections 2.3, 8 & 30)."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    total_required_obligations: int = Field(..., ge=0)
    satisfied_obligations_count: int = Field(..., ge=0)
    insufficient_evidence_obligations_count: int = Field(default=0, ge=0)
    not_applicable_obligations_count: int = Field(default=0, ge=0)
    unsatisfied_obligations_count: int = Field(..., ge=0)
    missing_obligations_count: int = Field(default=0, ge=0)
    rejected_obligations_count: int = Field(default=0, ge=0)
    review_required_obligations_count: int = Field(default=0, ge=0)
    obligations: Tuple[AnalyticalObligation, ...] = ()
    missing_obligation_ids: Tuple[str, ...] = ()
    all_obligations_satisfied: bool

    @field_validator(
        "total_required_obligations",
        "satisfied_obligations_count",
        "insufficient_evidence_obligations_count",
        "not_applicable_obligations_count",
        "unsatisfied_obligations_count",
        "missing_obligations_count",
        "rejected_obligations_count",
        "review_required_obligations_count",
        mode="before",
    )
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)

    @field_validator("all_obligations_satisfied", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)


class ValidationBindingProof(StrictImmutableModel):
    """
    Gateway-issued, HMAC-authenticated binding proof tying a `ValidationReport` and `AnalysisOutput`
    to exact `(analysis_id, owner_id, scan_id, input_fingerprint, snapshot_digest, context_hashes,
    evaluated_batch_ids, draft_claims_digest, finalized_claims_digest, validated_output_content_hash,
    validation_report_digest, gate_versions, validation_policy_version, execution_environment,
    provider_provenance_summary)`.

    Can ONLY be issued inside `ValidationGateway` via `_mint_validation_binding_proof(...)`.
    Prevents forging `ValidationReport(overall_decision="accepted")` or replaying a report from
    another analysis, snapshot, environment, or modified output.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    validation_id: str = Field(..., min_length=4, max_length=128)
    analysis_id: str = Field(..., min_length=2, max_length=128)
    owner_id: int = Field(..., gt=0)
    scan_id: str = Field(..., min_length=2, max_length=128)
    input_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    snapshot_digest: str = Field(..., pattern=SHA256_HEX_PATTERN)
    context_hashes: Tuple[str, ...] = ()
    evaluated_batch_ids: Tuple[str, ...] = ()
    draft_claims_digest: str = Field(..., pattern=SHA256_HEX_PATTERN)
    finalized_claims_digest: str = Field(..., pattern=SHA256_HEX_PATTERN)
    validated_output_content_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    validation_report_digest: str = Field(..., pattern=SHA256_HEX_PATTERN)
    gate_versions: Tuple[Tuple[str, str], ...] = ()
    validation_policy_version: str = Field(..., min_length=3, max_length=64)
    overall_decision: ValidationDecision
    execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"]
    provider_provenance_summary: Tuple[ResponseProvenance, ...] = ()
    contains_fake_provider_output: bool
    issued_at: datetime
    binding_hmac: str = Field(..., pattern=SHA256_HEX_PATTERN)

    @field_validator("owner_id", mode="before")
    @classmethod
    def _strict_owner(cls, v):
        return reject_bool_as_int(v)

    @field_validator("contains_fake_provider_output", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)


def _compute_binding_hmac_payload(
    *,
    validation_id: str,
    analysis_id: str,
    owner_id: int,
    scan_id: str,
    input_fingerprint: str,
    snapshot_digest: str,
    context_hashes: Tuple[str, ...],
    evaluated_batch_ids: Tuple[str, ...],
    draft_claims_digest: str,
    finalized_claims_digest: str,
    validated_output_content_hash: str,
    validation_report_digest: str,
    gate_versions: Tuple[Tuple[str, str], ...],
    validation_policy_version: str,
    overall_decision: ValidationDecision,
    execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"],
    provider_provenance_summary: Tuple[ResponseProvenance, ...],
    contains_fake_provider_output: bool,
    issued_at: datetime,
) -> bytes:
    body = canonical_dumps(
        {
            "validation_id": validation_id,
            "analysis_id": analysis_id,
            "owner_id": owner_id,
            "scan_id": scan_id,
            "input_fingerprint": input_fingerprint,
            "snapshot_digest": snapshot_digest,
            "context_hashes": list(context_hashes),
            "evaluated_batch_ids": list(evaluated_batch_ids),
            "draft_claims_digest": draft_claims_digest,
            "finalized_claims_digest": finalized_claims_digest,
            "validated_output_content_hash": validated_output_content_hash,
            "validation_report_digest": validation_report_digest,
            "gate_versions": [list(gv) for gv in gate_versions],
            "validation_policy_version": validation_policy_version,
            "overall_decision": overall_decision.value,
            "execution_environment": execution_environment,
            "provider_provenance_summary": list(provider_provenance_summary),
            "contains_fake_provider_output": contains_fake_provider_output,
            "issued_at": issued_at.isoformat(),
        }
    )
    return body.encode("utf-8")


def _mint_validation_binding_proof(
    *,
    _issuer_sentinel: object,
    validation_id: str,
    analysis_id: str,
    owner_id: int,
    scan_id: str,
    input_fingerprint: str,
    snapshot_digest: str,
    context_hashes: Tuple[str, ...],
    evaluated_batch_ids: Tuple[str, ...],
    draft_claims_digest: str,
    finalized_claims_digest: str,
    validated_output_content_hash: str,
    validation_report: ValidationReport,
    gate_versions: Tuple[Tuple[str, str], ...],
    execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"],
    provider_provenance_summary: Tuple[ResponseProvenance, ...],
    validation_policy_version: str = VALIDATION_POLICY_VERSION,
    contains_fake_provider_output: bool = False,
    issued_at: datetime,
) -> ValidationBindingProof:
    """
    Gateway-private HMAC minter for `ValidationBindingProof` (Phase 10 Closure Section 6).
    Not publicly exported; requires `_GATEWAY_ISSUANCE_SENTINEL` held strictly inside `ValidationGateway`.
    """
    if _issuer_sentinel is not _GATEWAY_ISSUANCE_SENTINEL:
        raise PermissionError(
            "FORBIDDEN_BINDING_PROOF_ISSUANCE: ValidationBindingProof may only be issued by ValidationGateway."
        )
    report_digest = sha256_canonical(validation_report.model_dump(mode="json"))
    msg = _compute_binding_hmac_payload(
        validation_id=validation_id,
        analysis_id=analysis_id,
        owner_id=owner_id,
        scan_id=scan_id,
        input_fingerprint=input_fingerprint,
        snapshot_digest=snapshot_digest,
        context_hashes=context_hashes,
        evaluated_batch_ids=evaluated_batch_ids,
        draft_claims_digest=draft_claims_digest,
        finalized_claims_digest=finalized_claims_digest,
        validated_output_content_hash=validated_output_content_hash,
        validation_report_digest=report_digest,
        gate_versions=gate_versions,
        validation_policy_version=validation_policy_version,
        overall_decision=validation_report.overall_decision,
        execution_environment=execution_environment,
        provider_provenance_summary=provider_provenance_summary,
        contains_fake_provider_output=contains_fake_provider_output,
        issued_at=issued_at,
    )
    mac = hmac.new(_GATEWAY_BINDING_KEY, msg, hashlib.sha256).hexdigest()
    return ValidationBindingProof(
        validation_id=validation_id,
        analysis_id=analysis_id,
        owner_id=owner_id,
        scan_id=scan_id,
        input_fingerprint=input_fingerprint,
        snapshot_digest=snapshot_digest,
        context_hashes=context_hashes,
        evaluated_batch_ids=evaluated_batch_ids,
        draft_claims_digest=draft_claims_digest,
        finalized_claims_digest=finalized_claims_digest,
        validated_output_content_hash=validated_output_content_hash,
        validation_report_digest=report_digest,
        gate_versions=gate_versions,
        validation_policy_version=validation_policy_version,
        overall_decision=validation_report.overall_decision,
        execution_environment=execution_environment,
        provider_provenance_summary=provider_provenance_summary,
        contains_fake_provider_output=contains_fake_provider_output,
        issued_at=issued_at,
        binding_hmac=mac,
    )


def verify_validation_binding_proof(
    proof: ValidationBindingProof,
    *,
    validation_report: ValidationReport,
    expected_scan_id: str,
    expected_input_fingerprint: str,
    expected_batch_ids: Tuple[str, ...],
    expected_analysis_id: Optional[str] = None,
    expected_owner_id: Optional[int] = None,
    expected_snapshot_digest: Optional[str] = None,
    expected_output_content_hash: Optional[str] = None,
    expected_execution_environment: Optional[str] = None,
    expected_draft_claims_digest: Optional[str] = None,
    expected_finalized_claims_digest: Optional[str] = None,
    expected_validation_policy_version: Optional[str] = None,
) -> Tuple[bool, Tuple[str, ...]]:
    """
    Verifies a `ValidationBindingProof` in constant time against exact runtime scope,
    report digest, batch IDs, claims digests, execution environment, policy version, and HMAC.
    """
    reasons = []
    if proof.scan_id != expected_scan_id:
        reasons.append("BINDING_SCAN_ID_MISMATCH")
    if expected_analysis_id is not None and proof.analysis_id != expected_analysis_id:
        reasons.append("BINDING_ANALYSIS_ID_MISMATCH")
    if expected_owner_id is not None and proof.owner_id != expected_owner_id:
        reasons.append("BINDING_OWNER_ID_MISMATCH")
    if not hmac.compare_digest(proof.input_fingerprint, expected_input_fingerprint):
        reasons.append("BINDING_INPUT_FINGERPRINT_MISMATCH")
    if expected_snapshot_digest is not None and not hmac.compare_digest(proof.snapshot_digest, expected_snapshot_digest):
        reasons.append("BINDING_SNAPSHOT_DIGEST_MISMATCH")
    if expected_output_content_hash is not None and not hmac.compare_digest(
        proof.validated_output_content_hash, expected_output_content_hash
    ):
        reasons.append("BINDING_OUTPUT_CONTENT_HASH_MISMATCH")
    if expected_execution_environment is not None and proof.execution_environment != expected_execution_environment:
        reasons.append("BINDING_EXECUTION_ENVIRONMENT_MISMATCH")
    if expected_draft_claims_digest is not None and not hmac.compare_digest(
        proof.draft_claims_digest, expected_draft_claims_digest
    ):
        reasons.append("BINDING_DRAFT_CLAIMS_DIGEST_MISMATCH")
    if expected_finalized_claims_digest is not None and not hmac.compare_digest(
        proof.finalized_claims_digest, expected_finalized_claims_digest
    ):
        reasons.append("BINDING_FINALIZED_CLAIMS_DIGEST_MISMATCH")
    if (
        expected_validation_policy_version is not None
        and proof.validation_policy_version != expected_validation_policy_version
    ):
        reasons.append("BINDING_POLICY_VERSION_MISMATCH")
    if set(expected_batch_ids) - set(proof.evaluated_batch_ids):
        reasons.append("BINDING_MISSING_EVALUATED_BATCHES")

    actual_report_digest = sha256_canonical(validation_report.model_dump(mode="json"))
    if not hmac.compare_digest(proof.validation_report_digest, actual_report_digest):
        reasons.append("BINDING_REPORT_DIGEST_MISMATCH")
    if proof.overall_decision != validation_report.overall_decision:
        reasons.append("BINDING_OVERALL_DECISION_MISMATCH")

    msg = _compute_binding_hmac_payload(
        validation_id=proof.validation_id,
        analysis_id=proof.analysis_id,
        owner_id=proof.owner_id,
        scan_id=proof.scan_id,
        input_fingerprint=proof.input_fingerprint,
        snapshot_digest=proof.snapshot_digest,
        context_hashes=proof.context_hashes,
        evaluated_batch_ids=proof.evaluated_batch_ids,
        draft_claims_digest=proof.draft_claims_digest,
        finalized_claims_digest=proof.finalized_claims_digest,
        validated_output_content_hash=proof.validated_output_content_hash,
        validation_report_digest=proof.validation_report_digest,
        gate_versions=proof.gate_versions,
        validation_policy_version=proof.validation_policy_version,
        overall_decision=proof.overall_decision,
        execution_environment=proof.execution_environment,
        provider_provenance_summary=proof.provider_provenance_summary,
        contains_fake_provider_output=proof.contains_fake_provider_output,
        issued_at=proof.issued_at,
    )
    expected_mac = hmac.new(_GATEWAY_BINDING_KEY, msg, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(proof.binding_hmac, expected_mac):
        reasons.append("BINDING_HMAC_VERIFICATION_FAILED")

    return (len(reasons) == 0), tuple(reasons)


def compute_claim_content_hash(claim: SecurityClaim) -> str:
    """Computes canonical SHA-256 over the immutable semantic content of a `SecurityClaim`."""
    data = claim.model_dump(mode="json")
    data.pop("claim_validation_status", None)
    data.pop("claim_publishable", None)
    return sha256_canonical(data)


class RepairViolationItem(StrictImmutableModel):
    """Safe, secret-free specification of one repairable violation sent to Repair Controller."""

    gate_id: str = Field(..., pattern=r"^VG-(0[1-9]|1[0-5])$")
    violation_code: str = Field(..., min_length=2, max_length=120)
    claim_id: Optional[str] = Field(default=None, max_length=64)
    subject_refs: Tuple[str, ...] = ()
    correction_instruction: str = Field(..., min_length=5, max_length=500)


class RepairRequestContract(StrictImmutableModel):
    """
    Bounded, privacy-safe repair request contract (Section 26).
    NEVER contains secrets, cross-tenant data, raw target names, or requests to fabricate facts.
    """

    repair_request_id: str = Field(..., min_length=4, max_length=128)
    analysis_id: str = Field(..., min_length=2, max_length=128)
    batch_id: str = Field(..., min_length=3, max_length=64)
    attempt_number: int = Field(..., ge=1, le=MAX_REPAIR_ATTEMPTS)
    affected_claim_ids: Tuple[str, ...] = Field(..., min_length=1)
    violations: Tuple[RepairViolationItem, ...] = Field(..., min_length=1)
    authorized_subject_refs: Tuple[str, ...] = ()
    authorized_evidence_refs: Tuple[str, ...] = ()
    authorized_enrichment_refs: Tuple[str, ...] = ()
    authorized_knowledge_refs: Tuple[str, ...] = ()
    required_preserved_unit_keys: Tuple[str, ...] = ()
    active_limitations: Tuple[str, ...] = ()
    prohibitions: Tuple[str, ...] = (
        "Do NOT fabricate new evidence, CVE, CWE, CVSS, EPSS, KEV, OWASP, or patch versions.",
        "Do NOT drop required analysis units or required claims to increase pass rate.",
        "If evidence is insufficient, declare uncertainty_level='insufficient_evidence' with missing_evidence_to_confirm.",
    )
    requires_privacy_gate_and_attestation: Literal[True] = True
    provider_retry_amplification_forbidden: Literal[True] = True
    global_repair_budget_remaining: int = Field(default=DEFAULT_MAX_ANALYSIS_REPAIR_ATTEMPTS, ge=0)

    @field_validator("attempt_number", "global_repair_budget_remaining", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)


class RepairAttemptRecord(StrictImmutableModel):
    """Auditable record of a single bounded repair attempt and its revalidation outcome."""

    attempt_number: int = Field(..., ge=1, le=MAX_REPAIR_ATTEMPTS)
    repair_request_id: str = Field(..., min_length=4, max_length=128)
    revalidated_decision: ValidationDecision
    remaining_violation_codes: Tuple[str, ...] = ()
    new_violation_codes_introduced: Tuple[str, ...] = ()
    dropped_required_subjects: Tuple[str, ...] = ()
    succeeded: bool

    @field_validator("attempt_number", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)

    @field_validator("succeeded", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)


class RepairSessionRecord(StrictImmutableModel):
    """Tracks bounded repair execution (strict cap = 2 attempts, non-resettable)."""

    batch_id: str = Field(..., min_length=3, max_length=64)
    max_attempts_allowed: Literal[2] = MAX_REPAIR_ATTEMPTS
    attempts_used: int = Field(..., ge=0, le=MAX_REPAIR_ATTEMPTS)
    repair_blocked_reason: Optional[str] = Field(default=None, max_length=256)
    attempts: Tuple[RepairAttemptRecord, ...] = ()
    final_decision_after_repair: ValidationDecision

    @field_validator("attempts_used", mode="before")
    @classmethod
    def _strict_int(cls, v):
        return reject_bool_as_int(v)


class HumanReviewAuthorization(StrictImmutableModel):
    """
    Scoped reviewer authorization contract for AI Claim Human Review Foundations (Section 27 & Closure Sec 10).
    MUST carry an HMAC-authenticated `authorization_proof` issued by `HumanReviewAuthorizationAuthority`
    so callers cannot self-mint trusted review authorizations.
    Strictly separate from Security Knowledge Base (SKB) human sign-off!
    """

    reviewer_id: str = Field(..., min_length=2, max_length=128)
    reviewer_role: Literal["security_analyst", "senior_security_engineer", "security_lead"]
    authorized_owner_id: int = Field(..., gt=0)
    authorized_scan_id: str = Field(..., min_length=2, max_length=128)
    authorized_analysis_id: str = Field(..., min_length=2, max_length=128)
    authorization_token_id: str = Field(..., min_length=8, max_length=128)
    is_automated_agent: Literal[False] = False
    is_skb_signoff_authorization: Literal[False] = False
    issued_at: datetime
    authorization_proof: str = Field(..., pattern=SHA256_HEX_PATTERN)

    @field_validator("authorized_owner_id", mode="before")
    @classmethod
    def _strict_owner(cls, v):
        return reject_bool_as_int(v)

    @field_validator("is_automated_agent", "is_skb_signoff_authorization", mode="before")
    @classmethod
    def _strict_false_bools(cls, v):
        val = reject_non_bool(v)
        if val is not False:
            raise ValueError("Automated agents and SKB sign-off tokens cannot authorize AI claim human review.")
        return val


class HumanReviewAuthorizationAuthority:
    """
    Control-Plane authority issuing and verifying HMAC-authenticated `HumanReviewAuthorization` tokens
    (Phase 10 Closure Section 10). Prevents callers from self-minting trusted reviewer authorizations.
    """

    @staticmethod
    def _auth_hmac_payload(
        *,
        reviewer_id: str,
        reviewer_role: Literal["security_analyst", "senior_security_engineer", "security_lead"],
        authorized_owner_id: int,
        authorized_scan_id: str,
        authorized_analysis_id: str,
        authorization_token_id: str,
        issued_at: datetime,
    ) -> bytes:
        body = canonical_dumps(
            {
                "reviewer_id": reviewer_id,
                "reviewer_role": reviewer_role,
                "authorized_owner_id": authorized_owner_id,
                "authorized_scan_id": authorized_scan_id,
                "authorized_analysis_id": authorized_analysis_id,
                "authorization_token_id": authorization_token_id,
                "is_automated_agent": False,
                "is_skb_signoff_authorization": False,
                "issued_at": issued_at.isoformat(),
            }
        )
        return body.encode("utf-8")

    @classmethod
    def issue_authorization(
        cls,
        *,
        reviewer_id: str,
        reviewer_role: Literal["security_analyst", "senior_security_engineer", "security_lead"],
        authorized_owner_id: int,
        authorized_scan_id: str,
        authorized_analysis_id: str,
        authorization_token_id: str,
        issued_at: datetime,
    ) -> HumanReviewAuthorization:
        msg = cls._auth_hmac_payload(
            reviewer_id=reviewer_id,
            reviewer_role=reviewer_role,
            authorized_owner_id=authorized_owner_id,
            authorized_scan_id=authorized_scan_id,
            authorized_analysis_id=authorized_analysis_id,
            authorization_token_id=authorization_token_id,
            issued_at=issued_at,
        )
        proof = hmac.new(_CONTROL_PLANE_REVIEW_AUTH_KEY, msg, hashlib.sha256).hexdigest()
        return HumanReviewAuthorization(
            reviewer_id=reviewer_id,
            reviewer_role=reviewer_role,
            authorized_owner_id=authorized_owner_id,
            authorized_scan_id=authorized_scan_id,
            authorized_analysis_id=authorized_analysis_id,
            authorization_token_id=authorization_token_id,
            issued_at=issued_at,
            authorization_proof=proof,
        )

    @classmethod
    def verify_authorization(cls, auth: HumanReviewAuthorization) -> bool:
        msg = cls._auth_hmac_payload(
            reviewer_id=auth.reviewer_id,
            reviewer_role=auth.reviewer_role,
            authorized_owner_id=auth.authorized_owner_id,
            authorized_scan_id=auth.authorized_scan_id,
            authorized_analysis_id=auth.authorized_analysis_id,
            authorization_token_id=auth.authorization_token_id,
            issued_at=auth.issued_at,
        )
        expected = hmac.new(_CONTROL_PLANE_REVIEW_AUTH_KEY, msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(auth.authorization_proof, expected)


class HumanReviewDecisionRecord(StrictImmutableModel):
    """
    Immutable human review decision bound to exact `claim_content_hash`, `analysis_id`,
    `owner_id`, `scan_id`, `evidence_context_digest`, `knowledge_versions_digest`,
    `validation_policy_version`, and `versions` (Section 27 & Closure Sec 10).
    Cannot override cross-tenant, secret-leak, or authoritative-fact contradiction violations.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    review_id: str = Field(..., min_length=4, max_length=128)
    analysis_id: str = Field(..., min_length=2, max_length=128)
    claim_id: str = Field(..., pattern=r"^CLM-[A-Z0-9]+-\d{4,}$", max_length=64)
    owner_id: int = Field(..., gt=0)
    scan_id: str = Field(..., min_length=2, max_length=128)
    claim_content_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    evidence_context_digest: str = Field(..., pattern=SHA256_HEX_PATTERN)
    knowledge_versions_digest: Optional[str] = Field(default=None, pattern=SHA256_HEX_PATTERN)
    validation_policy_version: str = Field(default=VALIDATION_POLICY_VERSION, min_length=3, max_length=64)
    reviewed_violation_codes: Tuple[str, ...] = ()
    reviewer_authorization: HumanReviewAuthorization
    review_decision: Literal["approved_after_review", "rejected_after_review", "needs_more_evidence"]
    review_rationale: str = Field(..., min_length=10, max_length=1000)
    reviewed_at: datetime
    versions: VersionManifest
    review_scope_kind: Literal["ai_claim_human_review"] = "ai_claim_human_review"

    @field_validator("owner_id", mode="before")
    @classmethod
    def _strict_owner(cls, v):
        return reject_bool_as_int(v)


class PublicationEligibilityAssessment(StrictImmutableModel):
    """
    Explicitly separates Logical Validation Eligibility from Operational Production Publishability (Section 33).
    During Phase 10, `operational_production_publishable` is ALWAYS `False` because:
    - Production mode is blocked (`PHASE_10_PRODUCTION_MODE_BLOCKED = True`)
    - Live Gemini compatibility is PARTIAL
    - SKB Human Signoff is 0/55
    - Fake Provider outputs are non-production
    - Centralized Data Protection & DB3 persistence are not yet implemented.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    logical_validation_eligible: bool
    logical_blocking_reasons: Tuple[str, ...] = ()
    operational_production_publishable: bool = False
    operational_blocking_reasons: Tuple[str, ...] = ()
    effective_publishable_flag: bool
    contains_fake_provider_output: bool
    execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"]
    assessed_at: datetime

    @field_validator(
        "logical_validation_eligible",
        "operational_production_publishable",
        "effective_publishable_flag",
        "contains_fake_provider_output",
        mode="before",
    )
    @classmethod
    def _strict_bools(cls, v):
        return reject_non_bool(v)

    @model_validator(mode="after")
    def _enforce_strict_fail_closed(self) -> "PublicationEligibilityAssessment":
        if self.effective_publishable_flag and not self.logical_validation_eligible:
            raise ValueError("effective_publishable_flag cannot be True when logical_validation_eligible is False.")
        if self.operational_production_publishable and not self.effective_publishable_flag:
            raise ValueError("operational_production_publishable cannot be True when effective_publishable_flag is False.")
        if self.contains_fake_provider_output and (
            self.operational_production_publishable
            or (self.execution_environment == "production" and self.effective_publishable_flag)
        ):
            raise ValueError("Fake provider output can NEVER be publishable in production.")
        return self


class TrustedValidationOutcome(StrictImmutableModel):
    """
    Complete Phase 10 Validation Gateway outcome combining canonical `AnalysisOutput`,
    `ValidationReport`, per-gate records (`VG-01..VG-15`), per-claim traces, obligation
    coverage, bounded repair records, human review records, HMAC `ValidationBindingProof`,
    and `PublicationEligibilityAssessment`.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    validation_engine_version: str = Field(default=VALIDATION_ENGINE_VERSION, min_length=3, max_length=32)
    validation_policy_version: str = Field(default=VALIDATION_POLICY_VERSION, min_length=3, max_length=64)
    contract_version: Literal["1.1.0"] = CONTRACT_VERSION  # type: ignore[assignment]
    validation_id: str = Field(..., min_length=4, max_length=128)
    analysis_id: str = Field(..., min_length=2, max_length=128)
    owner_id: int = Field(..., gt=0)
    scan_id: str = Field(..., min_length=2, max_length=128)
    input_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    snapshot_digest: str = Field(..., pattern=SHA256_HEX_PATTERN)
    context_hashes: Tuple[str, ...] = ()
    analysis_output: AnalysisOutput
    validation_report: ValidationReport
    gate_records: Tuple[GateExecutionRecord, ...] = Field(..., min_length=1, max_length=15)
    claim_traces: Tuple[ClaimValidationTrace, ...] = ()
    obligation_coverage: ObligationCoverageResult
    repair_sessions: Tuple[RepairSessionRecord, ...] = ()
    human_review_records: Tuple[HumanReviewDecisionRecord, ...] = ()
    binding_proof: ValidationBindingProof
    publication_eligibility: PublicationEligibilityAssessment
    contains_fake_provider_output: bool
    validated_at: datetime

    @field_validator("owner_id", mode="before")
    @classmethod
    def _strict_owner(cls, v):
        return reject_bool_as_int(v)

    @field_validator("contains_fake_provider_output", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)
