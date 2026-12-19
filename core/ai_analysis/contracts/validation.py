"""
Validation Contracts for ISAE v2.1 (Section 8.3 & Section 10):
- ValidationIssue (Contract 10)
- ValidationReport (Contract 9)

Notice:
- Phase 3 defines the typed contracts and structural consistency checks ONLY.
- The full 15-gate semantic/relational Validation Gateway (VG-01..VG-15) is Phase 10.
"""

from __future__ import annotations

from typing import ClassVar, Literal, Optional, Tuple

from pydantic import Field, field_validator, model_validator

from core.ai_analysis.contracts.base import (
    StrictImmutableModel,
    reject_bool_as_int,
    reject_non_bool,
    require_non_blank_str,
)
from core.ai_analysis.enums import InformationTrustCategory, ValidationDecision


class ValidationIssue(StrictImmutableModel):
    """Contract 10 (v2.1 Section 8.3): Individual validation gate violation or warning."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    gate_id: str = Field(..., pattern=r"^VG-(0[1-9]|1[0-5])$")
    violation_code: str = Field(..., min_length=2, max_length=120)
    severity: Literal["blocking_reject", "blocking_review", "non_blocking_warning"]
    claim_id: Optional[str] = Field(default=None, max_length=64)
    field_path: Optional[str] = Field(default=None, max_length=256)
    detail: str = Field(..., min_length=3, max_length=2000)
    repairable: bool

    @field_validator("repairable", mode="before")
    @classmethod
    def _strict_bool(cls, v):
        return reject_non_bool(v)

    @field_validator("violation_code", "detail")
    @classmethod
    def _non_blank(cls, v: str) -> str:
        return require_non_blank_str(v, "validation issue field")


class ValidationReport(StrictImmutableModel):
    """Contract 9 (v2.1 Section 8.3): System-generated validation summary across executed gates."""

    trust_category: ClassVar[InformationTrustCategory] = InformationTrustCategory.COMPUTED_FACT

    overall_decision: ValidationDecision
    gates_executed: Tuple[str, ...] = Field(..., max_length=15)
    repair_attempts_used: int = Field(..., ge=0, le=2)
    blocking_issue_count: int = Field(..., ge=0)
    warning_issue_count: int = Field(..., ge=0)
    review_required_claim_ids: Tuple[str, ...] = ()
    rejected_claim_ids: Tuple[str, ...] = ()
    issues: Tuple[ValidationIssue, ...] = ()

    @field_validator("repair_attempts_used", "blocking_issue_count", "warning_issue_count", mode="before")
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)

    @model_validator(mode="after")
    def _validate_counts_and_decision_consistency(self) -> "ValidationReport":
        actual_blocking = sum(
            1 for i in self.issues if i.severity in ("blocking_reject", "blocking_review")
        )
        actual_warnings = sum(1 for i in self.issues if i.severity == "non_blocking_warning")
        if self.blocking_issue_count != actual_blocking:
            raise ValueError(
                f"blocking_issue_count ({self.blocking_issue_count}) does not match blocking issues ({actual_blocking})."
            )
        if self.warning_issue_count != actual_warnings:
            raise ValueError(
                f"warning_issue_count ({self.warning_issue_count}) does not match warning issues ({actual_warnings})."
            )

        has_reject_issue = any(i.severity == "blocking_reject" for i in self.issues)
        has_review_issue = any(i.severity == "blocking_review" for i in self.issues)

        if self.overall_decision in (ValidationDecision.ACCEPTED, ValidationDecision.ACCEPTED_WITH_WARNINGS):
            if has_reject_issue or has_review_issue or self.rejected_claim_ids or self.review_required_claim_ids:
                raise ValueError(
                    f"overall_decision={self.overall_decision.value!r} is inconsistent with blocking/rejected/review_required items."
                )
        if self.overall_decision == ValidationDecision.ACCEPTED and actual_warnings > 0:
            raise ValueError("overall_decision cannot be 'accepted' when warning issues exist; use 'accepted_with_warnings'.")
        if self.overall_decision == ValidationDecision.ACCEPTED_WITH_WARNINGS and actual_warnings == 0:
            raise ValueError("overall_decision='accepted_with_warnings' requires at least 1 non_blocking_warning issue.")
        if self.overall_decision == ValidationDecision.REVIEW_REQUIRED:
            if has_reject_issue or self.rejected_claim_ids:
                raise ValueError("overall_decision='review_required' cannot coexist with blocking_reject issues or rejected_claim_ids.")
            if not has_review_issue and not self.review_required_claim_ids:
                raise ValueError("overall_decision='review_required' requires at least 1 blocking_review issue or review_required_claim_id.")
        if self.overall_decision == ValidationDecision.REJECTED:
            if not has_reject_issue and not self.rejected_claim_ids:
                raise ValueError("overall_decision='rejected' requires at least 1 blocking_reject issue or rejected_claim_id.")
        return self
