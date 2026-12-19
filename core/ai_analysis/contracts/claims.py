"""
Atomic Claim Architecture Contracts for ISAE v2.1 (Section 7 & Section 8.3):
- RemediationCodeBlock
- DraftSecurityClaim (model-emitted; system replaces draft_claim_key with canonical claim_id)
- AIAnalysisPayload (Contract 4 — MODEL RESPONSE CONTRACT ONLY; zero system/execution fields)
- SecurityClaim (Contract 5 — SYSTEM-FINALIZED ATOMIC CLAIM)

All claim models carry `trust_category = InformationTrustCategory.AI_INFERENCE`.
Structural validation enforces per-ClaimType reference/field invariants without claiming
semantic truth (full semantic & relational validation belongs to Phase 10 VG-01..VG-15).
"""

from __future__ import annotations

import re
from typing import ClassVar, Literal, Optional, Tuple

from pydantic import Field, field_validator, model_validator

from core.ai_analysis.contracts.base import (
    StrictImmutableModel,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.enums import (
    ClaimType,
    InformationTrustCategory,
    UncertaintyLevel,
    ValidationDecision,
    VerificationRequirement,
)

_BANNED_PRIORITY_TOKEN_RE = re.compile(r"\b(?:P[1-5]|risk_priority)\b")


def _validate_bounded_disclosure_items(items: Tuple[str, ...], field_name: str) -> Tuple[str, ...]:
    """
    Bounds free-text disclosure entries (limitations, uncertainties_summary, missing_information,
    analysis_limitations, missing_evidence_to_confirm) so they remain short, non-blank disclosures
    rather than unvalidated multi-paragraph prose bypasses of Atomic Claim Architecture.
    """
    for item in items:
        cleaned = require_non_blank_str(item, field_name)
        if len(cleaned.strip()) < 3 or len(cleaned) > 400:
            raise ValueError(f"Each entry in {field_name} must be between 3 and 400 characters.")
    return items


class RemediationCodeBlock(StrictImmutableModel):
    """Advisory code/config remediation block — structurally non-executable data only."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.AI_INFERENCE

    language: str = Field(..., pattern=r"^[a-zA-Z0-9_+-]{1,32}$")
    snippet: str = Field(..., min_length=1, max_length=2000)
    verification_note: str = Field(..., min_length=5, max_length=500)
    executable: Literal[False] = False

    @field_validator("executable", mode="before")
    @classmethod
    def _strict_non_executable(cls, v):
        val = reject_non_bool(v)
        if val is not False:
            raise ValueError("RemediationCodeBlock.executable is hard-locked to False.")
        return val

    @field_validator("snippet", "verification_note")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "remediation code block field")


def _validate_atomic_claim_structural_rules(
    *,
    claim_type: ClaimType,
    subject_refs: Tuple[str, ...],
    evidence_refs: Tuple[str, ...],
    enrichment_refs: Tuple[str, ...],
    knowledge_refs: Tuple[str, ...],
    uncertainty_level: UncertaintyLevel,
    verification_requirement: VerificationRequirement,
    limitations: Tuple[str, ...],
    remediation_priority: Optional[str],
    priority_rationale: Optional[str],
    code_blocks: Tuple[RemediationCodeBlock, ...],
    is_confirmed_attack_path: bool,
    missing_evidence_to_confirm: Tuple[str, ...],
) -> None:
    """
    Enforces structural invariants for all 11 ClaimTypes defined in ISAE v2.1 Section 7.2.
    Supports transparent `INSUFFICIENT_EVIDENCE` without forcing fabricated conclusions.
    """
    if is_confirmed_attack_path is not False:
        raise ValueError("is_confirmed_attack_path MUST always be False (hypotheses cannot self-confirm).")

    if len(set(subject_refs)) != len(subject_refs):
        raise ValueError("subject_refs must not contain duplicate references.")

    # Code blocks always require manual human verification before production use
    if code_blocks and verification_requirement != VerificationRequirement.MANUAL_VERIFICATION_REQUIRED:
        raise ValueError(
            "Claims containing remediation code_blocks MUST set verification_requirement='manual_verification_required'."
        )

    # Disallow P1-P5 labels in priority_rationale
    if priority_rationale and _BANNED_PRIORITY_TOKEN_RE.search(priority_rationale):
        raise ValueError("priority_rationale must not contain banned priority labels (P1-P5 / risk_priority).")

    # Transparent INSUFFICIENT_EVIDENCE path: allowed for every ClaimType,
    # provided the missing evidence or limitations are explicitly disclosed and
    # verification_requirement is NOT 'none' (insufficient evidence never requires zero review).
    if uncertainty_level == UncertaintyLevel.INSUFFICIENT_EVIDENCE:
        if not missing_evidence_to_confirm and not limitations:
            raise ValueError(
                "Claims with uncertainty_level='insufficient_evidence' MUST specify "
                "missing_evidence_to_confirm or limitations."
            )
        if verification_requirement == VerificationRequirement.NONE:
            raise ValueError(
                "Claims with uncertainty_level='insufficient_evidence' cannot set verification_requirement='none'."
            )
        if claim_type == ClaimType.CORRELATION_HYPOTHESIS and len(subject_refs) < 2:
            raise ValueError("correlation_hypothesis requires at least 2 subject_refs.")
        return

    # Per-ClaimType structural requirements when NOT insufficient_evidence
    if claim_type == ClaimType.EVIDENCE_INTERPRETATION:
        if len(evidence_refs) < 1:
            raise ValueError("evidence_interpretation requires at least 1 evidence_ref.")

    elif claim_type == ClaimType.FINDING_ANALYSIS:
        if len(subject_refs) != 1:
            raise ValueError("finding_analysis must target exactly 1 subject_ref (finding).")
        if len(evidence_refs) < 1:
            raise ValueError("finding_analysis requires at least 1 evidence_ref.")

    elif claim_type == ClaimType.POTENTIAL_IMPACT:
        if len(evidence_refs) < 1 and len(enrichment_refs) < 1:
            raise ValueError("potential_impact requires at least 1 evidence_ref or enrichment_ref.")

    elif claim_type == ClaimType.RISK_INTERPRETATION:
        if len(evidence_refs) < 1 and len(enrichment_refs) < 1:
            raise ValueError("risk_interpretation requires at least 1 evidence_ref or enrichment_ref.")

    elif claim_type == ClaimType.ASSET_ANALYSIS:
        if len(subject_refs) != 1:
            raise ValueError("asset_analysis must target exactly 1 subject_ref (asset).")
        # Assets without linked HTTP/finding evidence (e.g. inside scan_coverage_assessment)
        # ground in authoritative asset metadata; VG-09 enforces evidence_refs >= 1 whenever
        # linked evidence is exposed for the asset in the batch.
        if len(evidence_refs) < 1 and len(knowledge_refs) < 1 and len(limitations) < 1:
            raise ValueError(
                "asset_analysis requires at least 1 evidence_ref (or knowledge_ref/limitations when grounded in asset metadata)."
            )

    elif claim_type == ClaimType.SECURITY_OBSERVATION:
        if len(evidence_refs) < 1:
            raise ValueError("security_observation requires at least 1 evidence_ref.")

    elif claim_type == ClaimType.CORRELATION_HYPOTHESIS:
        if len(subject_refs) < 2:
            raise ValueError("correlation_hypothesis requires at least 2 subject_refs.")
        if len(evidence_refs) < 1:
            raise ValueError("correlation_hypothesis requires at least 1 evidence_ref covering linked subjects.")
        if len(missing_evidence_to_confirm) < 1:
            raise ValueError("correlation_hypothesis requires non-empty missing_evidence_to_confirm.")

    elif claim_type == ClaimType.REMEDIATION_RECOMMENDATION:
        if len(knowledge_refs) < 1 and len(enrichment_refs) < 1:
            raise ValueError("remediation_recommendation requires at least 1 knowledge_ref or enrichment_ref.")
        if len(evidence_refs) < 1:
            raise ValueError("remediation_recommendation requires at least 1 evidence_ref.")

    elif claim_type == ClaimType.REMEDIATION_PRIORITY:
        if remediation_priority is None:
            raise ValueError("remediation_priority claim requires an explicit remediation_priority level.")
        if not priority_rationale or not priority_rationale.strip():
            raise ValueError("remediation_priority claim requires a non-empty priority_rationale.")
        if len(evidence_refs) < 1 and len(enrichment_refs) < 1:
            raise ValueError("remediation_priority requires at least 1 evidence_ref or enrichment_ref.")

    elif claim_type == ClaimType.COVERAGE_OBSERVATION:
        if len(knowledge_refs) < 1:
            raise ValueError("coverage_observation requires at least 1 PKB knowledge_ref.")
        # Coverage observations ground in deterministic scan metadata (computed_statistics,
        # tool_executions, assets, data_limitations) and do not require individual HTTP evidence_refs.

    elif claim_type == ClaimType.SECURITY_POSTURE_ASSESSMENT:
        if len(subject_refs) < 1:
            raise ValueError("security_posture_assessment requires at least 1 subject_ref (e.g. scan_scope).")


class DraftSecurityClaim(StrictImmutableModel):
    """
    Model-emitted atomic security claim (AI_INFERENCE).
    - Uses `draft_claim_key` ONLY (never authoritative system `claim_id`).
    - Rejects any system fields (`claim_validation_status`, `claim_publishable`, `confidence_score`,
      `confidence_percentage`, `execution_metadata`, etc.) via `extra="forbid"`.
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.AI_INFERENCE

    draft_claim_key: str = Field(..., min_length=1, max_length=64)
    claim_type: ClaimType
    subject_refs: Tuple[str, ...] = Field(..., min_length=1, max_length=50)
    statement: str = Field(..., min_length=10, max_length=2500)
    evidence_refs: Tuple[str, ...] = Field(default=(), max_length=50)
    enrichment_refs: Tuple[str, ...] = Field(default=(), max_length=50)
    knowledge_refs: Tuple[str, ...] = Field(default=(), max_length=50)
    uncertainty_level: UncertaintyLevel
    verification_requirement: VerificationRequirement
    limitations: Tuple[str, ...] = Field(default=(), max_length=30)
    remediation_priority: Optional[Literal["immediate", "high", "medium", "low", "informational_only"]] = None
    priority_rationale: Optional[str] = Field(default=None, max_length=1000)
    remediation_steps: Tuple[str, ...] = Field(default=(), max_length=30)
    code_blocks: Tuple[RemediationCodeBlock, ...] = Field(default=(), max_length=10)
    is_confirmed_attack_path: Literal[False] = False
    missing_evidence_to_confirm: Tuple[str, ...] = Field(default=(), max_length=30)

    @field_validator("draft_claim_key", "statement")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "draft claim field")

    @field_validator("limitations")
    @classmethod
    def _bounded_limitations(cls, v: Tuple[str, ...]) -> Tuple[str, ...]:
        return _validate_bounded_disclosure_items(v, "limitations")

    @field_validator("missing_evidence_to_confirm")
    @classmethod
    def _bounded_missing_evidence(cls, v: Tuple[str, ...]) -> Tuple[str, ...]:
        return _validate_bounded_disclosure_items(v, "missing_evidence_to_confirm")

    @field_validator("is_confirmed_attack_path", mode="before")
    @classmethod
    def _strict_false_path(cls, v):
        val = reject_non_bool(v)
        if val is not False:
            raise ValueError("is_confirmed_attack_path must strictly be False.")
        return val

    @model_validator(mode="after")
    def _validate_structure(self) -> "DraftSecurityClaim":
        _validate_atomic_claim_structural_rules(
            claim_type=self.claim_type,
            subject_refs=self.subject_refs,
            evidence_refs=self.evidence_refs,
            enrichment_refs=self.enrichment_refs,
            knowledge_refs=self.knowledge_refs,
            uncertainty_level=self.uncertainty_level,
            verification_requirement=self.verification_requirement,
            limitations=self.limitations,
            remediation_priority=self.remediation_priority,
            priority_rationale=self.priority_rationale,
            code_blocks=self.code_blocks,
            is_confirmed_attack_path=self.is_confirmed_attack_path,
            missing_evidence_to_confirm=self.missing_evidence_to_confirm,
        )
        return self


class AIAnalysisPayload(StrictImmutableModel):
    """
    Contract 4 (v2.1 Section 8.3): MODEL RESPONSE CONTRACT ONLY.
    Contains ZERO ExecutionMetadata, ZERO validation_status, ZERO coverage_status,
    and ZERO publishable fields (`extra="forbid"` rejects any model attempt to inject them).
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.AI_INFERENCE

    claims: Tuple[DraftSecurityClaim, ...] = Field(..., max_length=250)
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
    def _ensure_unique_draft_keys(self) -> "AIAnalysisPayload":
        keys = [c.draft_claim_key for c in self.claims]
        if len(set(keys)) != len(keys):
            raise ValueError("Duplicate draft_claim_key values found inside AIAnalysisPayload.claims.")
        if not self.claims and self.uncertainties_summary:
            raise ValueError(
                "uncertainties_summary cannot be populated when claims is empty "
                "(prevents bypassing Atomic Claim Architecture via summary prose)."
            )
        return self


class SecurityClaim(StrictImmutableModel):
    """
    Contract 5 (v2.1 Section 8.3): SYSTEM-FINALIZED ATOMIC CLAIM.
    Minted by the system with canonical `claim_id` (`CLM-<batch>-<seq4>`) and
    system-computed `claim_validation_status` and `claim_publishable`.
    Remains `AI_INFERENCE` even after acceptance (advisory, never promoted to verified ground truth).
    """

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.AI_INFERENCE

    claim_id: str = Field(..., pattern=r"^CLM-[A-Z0-9]+-\d{4,}$", max_length=64)
    claim_type: ClaimType
    subject_refs: Tuple[str, ...] = Field(..., min_length=1, max_length=50)
    statement: str = Field(..., min_length=10, max_length=2500)
    evidence_refs: Tuple[str, ...] = Field(default=(), max_length=50)
    enrichment_refs: Tuple[str, ...] = Field(default=(), max_length=50)
    knowledge_refs: Tuple[str, ...] = Field(default=(), max_length=50)
    uncertainty_level: UncertaintyLevel
    verification_requirement: VerificationRequirement
    limitations: Tuple[str, ...] = Field(default=(), max_length=30)
    remediation_priority: Optional[Literal["immediate", "high", "medium", "low", "informational_only"]] = None
    priority_rationale: Optional[str] = Field(default=None, max_length=1000)
    remediation_steps: Tuple[str, ...] = Field(default=(), max_length=30)
    code_blocks: Tuple[RemediationCodeBlock, ...] = Field(default=(), max_length=10)
    is_confirmed_attack_path: Literal[False] = False
    missing_evidence_to_confirm: Tuple[str, ...] = Field(default=(), max_length=30)
    claim_validation_status: ValidationDecision
    claim_publishable: bool

    @field_validator("claim_publishable", mode="before")
    @classmethod
    def _strict_publishable(cls, v):
        return reject_non_bool(v)

    @field_validator("limitations")
    @classmethod
    def _bounded_limitations(cls, v: Tuple[str, ...]) -> Tuple[str, ...]:
        return _validate_bounded_disclosure_items(v, "limitations")

    @field_validator("missing_evidence_to_confirm")
    @classmethod
    def _bounded_missing_evidence(cls, v: Tuple[str, ...]) -> Tuple[str, ...]:
        return _validate_bounded_disclosure_items(v, "missing_evidence_to_confirm")

    @field_validator("is_confirmed_attack_path", mode="before")
    @classmethod
    def _strict_false_path(cls, v):
        val = reject_non_bool(v)
        if val is not False:
            raise ValueError("is_confirmed_attack_path must strictly be False.")
        return val

    @model_validator(mode="after")
    def _validate_claim_and_publication_policy(self) -> "SecurityClaim":
        _validate_atomic_claim_structural_rules(
            claim_type=self.claim_type,
            subject_refs=self.subject_refs,
            evidence_refs=self.evidence_refs,
            enrichment_refs=self.enrichment_refs,
            knowledge_refs=self.knowledge_refs,
            uncertainty_level=self.uncertainty_level,
            verification_requirement=self.verification_requirement,
            limitations=self.limitations,
            remediation_priority=self.remediation_priority,
            priority_rationale=self.priority_rationale,
            code_blocks=self.code_blocks,
            is_confirmed_attack_path=self.is_confirmed_attack_path,
            missing_evidence_to_confirm=self.missing_evidence_to_confirm,
        )
        # Enforce Section 11.1 Claim Publication Policy structurally:
        # Only ACCEPTED or ACCEPTED_WITH_WARNINGS can ever have claim_publishable=True.
        allowed_publishable_decisions = {
            ValidationDecision.ACCEPTED,
            ValidationDecision.ACCEPTED_WITH_WARNINGS,
        }
        if self.claim_publishable and self.claim_validation_status not in allowed_publishable_decisions:
            raise ValueError(
                f"claim_publishable cannot be True when claim_validation_status is {self.claim_validation_status.value!r}."
            )
        return self
