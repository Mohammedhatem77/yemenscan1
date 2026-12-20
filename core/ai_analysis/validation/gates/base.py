"""
Validation Gate Base Interface & Authoritative Gate Catalog (`VG-01`..`VG-15`) (Phase 10 — Section 23).

Design invariants:
- Every gate (`VG-01` through `VG-15`) is an independent, explicitly versioned class with declared
  `ValidationCapabilityClass` tags and applicable `ClaimType` scope.
- `NOT_EVALUATED` is NEVER treated as `PASS`.
- No numeric scoring or weighted average may override a blocking security/relational violation.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, Optional, Sequence, Tuple

from core.ai_analysis.contracts.claims import AIAnalysisPayload
from core.ai_analysis.contracts.validation import ValidationIssue
from core.ai_analysis.engine.contracts import CollectedDraftClaimRecord
from core.ai_analysis.validation.contracts import (
    EvidenceSupportLevel,
    GateEvaluationStatus,
    GateExecutionRecord,
    NON_REPAIRABLE_VIOLATION_CODES,
    ValidationCapabilityClass,
)
from core.ai_analysis.validation.relational_index import RelationalAttributionIndex
from core.ai_analysis.validation.validation_context import ValidationContext

GATE_SUITE_VERSION: str = "1.0.0"


@dataclass(frozen=True)
class DraftClaimEvaluationItem:
    """One draft claim paired with its deterministic system-minted `claim_id` for gate evaluation."""

    claim_id: str
    record: CollectedDraftClaimRecord


@dataclass(frozen=True)
class ValidationGateInput:
    """Read-only input bundle passed to every independent Validation Gate."""

    context: ValidationContext
    index: RelationalAttributionIndex
    claim_items: Tuple[DraftClaimEvaluationItem, ...]
    raw_batch_payloads: Dict[str, AIAnalysisPayload] = field(default_factory=dict)
    raw_batch_json_texts: Dict[str, str] = field(default_factory=dict)
    is_synthesis_pass: bool = False


@dataclass(frozen=True)
class ValidationGateOutput:
    """Structured output returned by one independent gate execution."""

    record: GateExecutionRecord
    claim_support_levels: Dict[str, EvidenceSupportLevel] = field(default_factory=dict)
    halt_pipeline_immediately: bool = False


def derive_gate_status_and_action(
    issues: Sequence[ValidationIssue],
    *,
    was_applicable: bool = True,
) -> Tuple[GateEvaluationStatus, str, bool]:
    """
    Deterministically computes `(GateEvaluationStatus, required_action, halt_immediately)` from issues.
    """
    if not was_applicable:
        return GateEvaluationStatus.NOT_APPLICABLE, "none", False
    if not issues:
        return GateEvaluationStatus.PASS, "none", False

    has_immediate_non_repairable = any(
        (i.severity == "blocking_reject" and (not i.repairable or i.violation_code in NON_REPAIRABLE_VIOLATION_CODES))
        for i in issues
    )
    if has_immediate_non_repairable:
        return GateEvaluationStatus.FAIL, "immediate_reject_no_repair", True

    has_blocking_reject = any(i.severity == "blocking_reject" for i in issues)
    if has_blocking_reject:
        return GateEvaluationStatus.FAIL, "repair_or_reject", False

    has_blocking_review = any(i.severity == "blocking_review" for i in issues)
    if has_blocking_review:
        return GateEvaluationStatus.REVIEW_REQUIRED, "human_review_required", False

    return GateEvaluationStatus.PASS, "warn_only", False


class ValidationGate(ABC):
    """Abstract base class for every independent validation gate `VG-01`..`VG-15`."""

    gate_id: str
    gate_name: str
    gate_version: str = GATE_SUITE_VERSION
    inputs_used: Tuple[str, ...]
    capability_classes: Tuple[ValidationCapabilityClass, ...]
    applicable_claim_types: Tuple[str, ...]

    @abstractmethod
    def evaluate(self, gate_input: ValidationGateInput) -> ValidationGateOutput:
        """Executes this gate cleanly without mutating any input facts."""
        ...

    def build_record(
        self,
        *,
        issues: Sequence[ValidationIssue],
        was_applicable: bool = True,
        not_evaluated_reason: Optional[str] = None,
    ) -> Tuple[GateExecutionRecord, bool]:
        if not_evaluated_reason is not None:
            rec = GateExecutionRecord(
                gate_id=self.gate_id,
                gate_name=self.gate_name,
                gate_version=self.gate_version,
                inputs_used=self.inputs_used,
                capability_classes=self.capability_classes,
                applicable_claim_types=self.applicable_claim_types,
                evaluation_status=GateEvaluationStatus.NOT_EVALUATED,
                issues=tuple(issues),
                affected_claim_ids=tuple(sorted({i.claim_id for i in issues if i.claim_id})),
                reason_codes=tuple(sorted({i.violation_code for i in issues})),
                required_action="block_due_to_unevaluated_gate",
                not_evaluated_reason=not_evaluated_reason,
            )
            return rec, False

        status, action, halt = derive_gate_status_and_action(issues, was_applicable=was_applicable)
        rec = GateExecutionRecord(
            gate_id=self.gate_id,
            gate_name=self.gate_name,
            gate_version=self.gate_version,
            inputs_used=self.inputs_used,
            capability_classes=self.capability_classes,
            applicable_claim_types=self.applicable_claim_types,
            evaluation_status=status,
            issues=tuple(issues),
            affected_claim_ids=tuple(sorted({i.claim_id for i in issues if i.claim_id})),
            reason_codes=tuple(sorted({i.violation_code for i in issues})),
            required_action=action,  # type: ignore[arg-type]
            not_evaluated_reason=None,
        )
        return rec, halt
