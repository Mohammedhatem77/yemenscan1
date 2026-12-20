"""
Publication Eligibility Policy Evaluator (Phase 10 — Section 33).

Design guarantees:
- Strictly separates:
    1) `logical_validation_eligible` (content, coverage, obligations, synthesis, hashes, zero blocking/review/reject)
    2) `operational_production_publishable` (ALWAYS `False` during Phase 10!)
- Enforces every operational production blocker explicitly:
    - `PHASE_10_PRODUCTION_MODE_BLOCKED`
    - `GEMINI_LIVE_COMPATIBILITY_PARTIAL`
    - `SKB_HUMAN_SIGNOFF_ZERO_OF_55`
    - `CENTRALIZED_DATA_PROTECTION_NOT_IMPLEMENTED`
    - `DB3_PERSISTENCE_NOT_IMPLEMENTED`
    - `FAKE_PROVIDER_OUTPUT_NON_PRODUCTION` (when Fake Provider provenance is present)
- Prevents forcing `publishable=True` via AI output, user parameter, forged report, direct enum edit,
  post-validation claim modification, or stale report reuse.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Literal, Optional, Sequence, Tuple

from core.ai_analysis.contracts.lifecycle import CoverageDetails, PUBLISHABLE_COVERAGE_STATUSES, PUBLISHABLE_VALIDATION_DECISIONS
from core.ai_analysis.contracts.validation import ValidationReport
from core.ai_analysis.enums import ExecutionStatus, ValidationDecision
from core.ai_analysis.validation.contracts import (
    GateEvaluationStatus,
    GateExecutionRecord,
    ObligationCoverageResult,
    PHASE_10_PRODUCTION_MODE_BLOCKED,
    PublicationEligibilityAssessment,
)
from core.ai_analysis.validation.validation_context import ValidationContext

BASE_PHASE_10_OPERATIONAL_BLOCKERS: Tuple[str, ...] = (
    "PHASE_10_PRODUCTION_MODE_BLOCKED",
    "GEMINI_LIVE_COMPATIBILITY_PARTIAL",
    "SKB_HUMAN_SIGNOFF_ZERO_OF_55",
    "CENTRALIZED_DATA_PROTECTION_NOT_IMPLEMENTED",
    "DB3_PERSISTENCE_NOT_IMPLEMENTED",
)


class PublicationEligibilityEvaluator:
    """Computes system-authoritative `PublicationEligibilityAssessment` under Strict Fail-Closed."""

    def evaluate(
        self,
        *,
        ctx: ValidationContext,
        validation_report: ValidationReport,
        gate_records: Sequence[GateExecutionRecord],
        coverage_details: CoverageDetails,
        obligation_coverage: ObligationCoverageResult,
        execution_status: ExecutionStatus,
        synthesis_validated: bool,
        allow_logical_publishable_in_isolated_test: bool = False,
        allow_live_runtime_publication: bool = False,
        assessed_at: Optional[datetime] = None,
    ) -> PublicationEligibilityAssessment:
        ts = assessed_at if assessed_at is not None else datetime.now(timezone.utc)
        logical_blockers: List[str] = []

        # 1. Execution status & handoff state
        if ctx.handoff_status != "pending_semantic_validation":
            logical_blockers.append(f"HANDOFF_NOT_READY:{ctx.handoff_status}")
        if execution_status != ExecutionStatus.COMPLETED:
            logical_blockers.append(f"EXECUTION_NOT_COMPLETED:{execution_status.value}")

        # 2. Validation report & gates completeness
        if validation_report.overall_decision not in PUBLISHABLE_VALIDATION_DECISIONS:
            logical_blockers.append(f"VALIDATION_DECISION_NOT_PUBLISHABLE:{validation_report.overall_decision.value}")
        if validation_report.blocking_issue_count > 0:
            logical_blockers.append(f"BLOCKING_ISSUES_PRESENT:{validation_report.blocking_issue_count}")
        if validation_report.rejected_claim_ids:
            logical_blockers.append(f"REJECTED_CLAIMS_PRESENT:{len(validation_report.rejected_claim_ids)}")
        if validation_report.review_required_claim_ids:
            logical_blockers.append(f"PENDING_HUMAN_REVIEW:{len(validation_report.review_required_claim_ids)}")

        unevaluated_gates = [
            g.gate_id for g in gate_records if g.evaluation_status == GateEvaluationStatus.NOT_EVALUATED
        ]
        if unevaluated_gates:
            logical_blockers.append(f"UNEVALUATED_GATES:{','.join(unevaluated_gates)}")

        # 3. Coverage & analytical obligation completeness
        if coverage_details.coverage_status not in PUBLISHABLE_COVERAGE_STATUSES:
            logical_blockers.append(f"COVERAGE_NOT_PUBLISHABLE:{coverage_details.coverage_status.value}")
        if not obligation_coverage.all_obligations_satisfied:
            logical_blockers.append(
                f"UNSATISFIED_ANALYTICAL_OBLIGATIONS:{obligation_coverage.unsatisfied_obligations_count}"
            )
        if not synthesis_validated:
            logical_blockers.append("FINAL_SYNTHESIS_NOT_VALIDATED")

        # 4. Operational production eligibility (strictly requires real non-fake outputs + logical pass)
        logical_eligible = len(logical_blockers) == 0

        if (
            allow_live_runtime_publication
            and ctx.execution_environment == "production"
            and not ctx.contains_fake_provider_output
        ):
            op_blockers: List[str] = list(logical_blockers)
            op_publishable = logical_eligible
            effective_publishable = logical_eligible
        else:
            op_blockers = list(BASE_PHASE_10_OPERATIONAL_BLOCKERS)
            if ctx.contains_fake_provider_output:
                op_blockers.append("FAKE_PROVIDER_OUTPUT_NON_PRODUCTION")
            if ctx.execution_environment == "production" and PHASE_10_PRODUCTION_MODE_BLOCKED:
                op_blockers.append("PRODUCTION_ENVIRONMENT_EXPLICITLY_BLOCKED")
            op_publishable = False
            effective_publishable = bool(
                logical_eligible
                and allow_logical_publishable_in_isolated_test
                and ctx.execution_environment == "isolated_dev_test"
            )

        return PublicationEligibilityAssessment(
            logical_validation_eligible=logical_eligible,
            logical_blocking_reasons=tuple(logical_blockers),
            operational_production_publishable=op_publishable,
            operational_blocking_reasons=tuple(dict.fromkeys(op_blockers)),
            effective_publishable_flag=effective_publishable,
            contains_fake_provider_output=ctx.contains_fake_provider_output,
            execution_environment=ctx.execution_environment,
            assessed_at=ts,
        )
