"""
Analysis Lifecycle State Machine & Four-Axis Publishability Policy for ISAE (Phase 3 — Section 13).

Implements exact state transitions from Phase 2 v2.1 Section 13.1:
- PENDING    -> PREPARING, CANCELLED, FAILED
- PREPARING  -> ANALYZING, FAILED, CANCELLED
- ANALYZING  -> VALIDATING, FAILED, CANCELLED
- VALIDATING -> ANALYZING (bounded retry), COMPLETED, REJECTED, FAILED, CANCELLED
- Terminal states (COMPLETED, REJECTED, FAILED, CANCELLED) -> NONE

Also enforces system-computed `publishable` matching the DB3 Revision 2 CHECK constraint
(ISAE v2.1 Section 15.1):
    publishable == True ONLY IF:
        1. status == COMPLETED
        2. validation_status in {ACCEPTED, ACCEPTED_WITH_WARNINGS}
        3. coverage_status in {COMPLETE, ZERO_FINDINGS_COMPLETED_SCAN}
        4. content_hash is a valid 64-character lowercase SHA-256 hex digest
        5. completed_at is a non-null timezone-aware datetime
"""

from __future__ import annotations

import re
from datetime import datetime
from types import MappingProxyType
from typing import FrozenSet, Mapping, Optional

from core.ai_analysis.contracts.base import SHA256_HEX_PATTERN
from core.ai_analysis.contracts.lifecycle import (
    PUBLISHABLE_COVERAGE_STATUSES,
    PUBLISHABLE_VALIDATION_DECISIONS,
    AnalysisOutput,
)
from core.ai_analysis.enums import CoverageStatus, ExecutionStatus, ValidationDecision
from core.ai_analysis.exceptions import LifecycleTransitionError

_SHA256_RE = re.compile(SHA256_HEX_PATTERN)

TERMINAL_STATUSES: FrozenSet[ExecutionStatus] = frozenset(
    {
        ExecutionStatus.COMPLETED,
        ExecutionStatus.REJECTED,
        ExecutionStatus.FAILED,
        ExecutionStatus.CANCELLED,
    }
)

ALLOWED_TRANSITIONS: Mapping[ExecutionStatus, FrozenSet[ExecutionStatus]] = MappingProxyType(
    {
        ExecutionStatus.PENDING: frozenset(
            {
                ExecutionStatus.PREPARING,
                ExecutionStatus.CANCELLED,
                ExecutionStatus.FAILED,
            }
        ),
        ExecutionStatus.PREPARING: frozenset(
            {
                ExecutionStatus.ANALYZING,
                ExecutionStatus.FAILED,
                ExecutionStatus.CANCELLED,
            }
        ),
        ExecutionStatus.ANALYZING: frozenset(
            {
                ExecutionStatus.VALIDATING,
                ExecutionStatus.FAILED,
                ExecutionStatus.CANCELLED,
            }
        ),
        ExecutionStatus.VALIDATING: frozenset(
            {
                ExecutionStatus.ANALYZING,
                ExecutionStatus.COMPLETED,
                ExecutionStatus.REJECTED,
                ExecutionStatus.FAILED,
                ExecutionStatus.CANCELLED,
            }
        ),
        ExecutionStatus.COMPLETED: frozenset(),
        ExecutionStatus.REJECTED: frozenset(),
        ExecutionStatus.FAILED: frozenset(),
        ExecutionStatus.CANCELLED: frozenset(),
    }
)


def is_terminal_status(status: ExecutionStatus) -> bool:
    """Returns True if `status` is a terminal execution status."""
    if not isinstance(status, ExecutionStatus):
        raise LifecycleTransitionError(f"Expected ExecutionStatus, got {type(status).__name__}.")
    return status in TERMINAL_STATUSES


def is_transition_allowed(current: ExecutionStatus, target: ExecutionStatus) -> bool:
    """Returns True iff transitioning from `current` to `target` is permitted by ISAE v2.1 Section 13.1."""
    if not isinstance(current, ExecutionStatus) or not isinstance(target, ExecutionStatus):
        raise LifecycleTransitionError("current and target must be ExecutionStatus enum instances.")
    return target in ALLOWED_TRANSITIONS[current]


def assert_valid_transition(current: ExecutionStatus, target: ExecutionStatus) -> None:
    """Raises `LifecycleTransitionError` if transitioning from `current` to `target` is forbidden."""
    if not is_transition_allowed(current, target):
        reason = (
            f"Cannot transition out of terminal status {current.value!r}."
            if current in TERMINAL_STATUSES
            else f"Disallowed transition from {current.value!r} to {target.value!r}."
        )
        raise LifecycleTransitionError(
            reason,
            from_status=current.value,
            to_status=target.value,
        )


def compute_publishable(
    *,
    status: ExecutionStatus,
    validation_status: ValidationDecision,
    coverage_status: CoverageStatus,
    content_hash: Optional[str],
    completed_at: Optional[datetime],
    expected_content_hash: Optional[str] = None,
) -> bool:
    """
    System-computed publishability predicate (never delegated to the AI model or caller input).
    Returns True strictly when all 5 publishability conditions are satisfied.
    When `expected_content_hash` is provided, ALSO verifies exact SHA-256 content match
    (a 64-hex string alone is NEVER proof of content integrity).
    """
    if not isinstance(status, ExecutionStatus):
        raise LifecycleTransitionError("status must be an ExecutionStatus.")
    if not isinstance(validation_status, ValidationDecision):
        raise LifecycleTransitionError("validation_status must be a ValidationDecision.")
    if not isinstance(coverage_status, CoverageStatus):
        raise LifecycleTransitionError("coverage_status must be a CoverageStatus.")

    if status != ExecutionStatus.COMPLETED:
        return False
    if validation_status not in PUBLISHABLE_VALIDATION_DECISIONS:
        return False
    if coverage_status not in PUBLISHABLE_COVERAGE_STATUSES:
        return False
    if not isinstance(content_hash, str) or not _SHA256_RE.match(content_hash):
        return False
    if expected_content_hash is not None and content_hash != expected_content_hash:
        return False
    if not isinstance(completed_at, datetime) or completed_at.tzinfo is None or completed_at.utcoffset() is None:
        return False
    return True


def verify_analysis_output_publishable(output: AnalysisOutput) -> bool:
    """
    Full fail-closed publishability verifier over a complete `AnalysisOutput`:
    recomputes actual SHA-256 `compute_content_hash(output)`, validates all 4 execution axes,
    confirms zero blocking/rejected/review_required items in ValidationReport, and confirms
    every SecurityClaim is individually publishable.
    """
    from core.ai_analysis.serialization import compute_content_hash

    if not isinstance(output, AnalysisOutput):
        raise LifecycleTransitionError(f"Expected AnalysisOutput, got {type(output).__name__}.")

    meta = output.execution_metadata
    actual_hash = compute_content_hash(output)
    axes_ok = compute_publishable(
        status=meta.status,
        validation_status=meta.validation_status,
        coverage_status=meta.coverage_status,
        content_hash=meta.content_hash,
        completed_at=meta.completed_at,
        expected_content_hash=actual_hash,
    )
    if not axes_ok:
        return False
    if meta.coverage_status != output.coverage_details.coverage_status:
        return False
    if meta.validation_status != output.validation_report.overall_decision:
        return False
    if (
        output.validation_report.blocking_issue_count > 0
        or output.validation_report.rejected_claim_ids
        or output.validation_report.review_required_claim_ids
    ):
        return False
    if any(
        not c.claim_publishable or c.claim_validation_status not in PUBLISHABLE_VALIDATION_DECISIONS
        for c in output.claims
    ):
        return False
    return True


def validate_four_axis_state(
    *,
    status: ExecutionStatus,
    validation_status: ValidationDecision,
    coverage_status: CoverageStatus,
    publishable: bool,
    content_hash: Optional[str],
    completed_at: Optional[datetime],
) -> None:
    """
    Validates strict consistency across the 4 lifecycle axes (`status`, `validation_status`,
    `coverage_status`, `publishable`) and execution timestamps/content_hash.
    Raises `LifecycleTransitionError` on any contradictory combination.
    """
    if not isinstance(publishable, bool):
        raise LifecycleTransitionError("publishable must be a strict boolean.")

    expected_publishable = compute_publishable(
        status=status,
        validation_status=validation_status,
        coverage_status=coverage_status,
        content_hash=content_hash,
        completed_at=completed_at,
    )
    if publishable and not expected_publishable:
        raise LifecycleTransitionError(
            f"Contradictory four-axis state: publishable=True is forbidden for "
            f"(status={status.value!r}, validation_status={validation_status.value!r}, "
            f"coverage_status={coverage_status.value!r}, content_hash_present={bool(content_hash)}, "
            f"completed_at_present={completed_at is not None})."
        )

    if status == ExecutionStatus.COMPLETED:
        if validation_status in (ValidationDecision.NOT_VALIDATED, ValidationDecision.REJECTED):
            raise LifecycleTransitionError(
                f"status='completed' cannot coexist with validation_status={validation_status.value!r}."
            )
        if coverage_status in (CoverageStatus.NOT_STARTED, CoverageStatus.INCOMPLETE):
            raise LifecycleTransitionError(
                f"status='completed' cannot coexist with coverage_status={coverage_status.value!r}."
            )
        if completed_at is None or completed_at.tzinfo is None or completed_at.utcoffset() is None:
            raise LifecycleTransitionError("status='completed' requires a timezone-aware completed_at timestamp.")

    if status in (ExecutionStatus.PENDING, ExecutionStatus.PREPARING):
        if completed_at is not None:
            raise LifecycleTransitionError(
                f"Pre-execution status {status.value!r} cannot have completed_at set."
            )
        if validation_status != ValidationDecision.NOT_VALIDATED:
            raise LifecycleTransitionError(
                f"Pre-execution status {status.value!r} must have validation_status='not_validated'."
            )
