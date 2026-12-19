"""
Analysis Lifecycle Manager & Engine Coverage Tracker (Phase 9 — Sections 14 & 18).

Design guarantees:
- Reuses Phase 3 `assert_valid_transition`, `validate_four_axis_state`, `compute_publishable`,
  and `CoverageManifest` directly (zero duplicated state-machine rules).
- Strictly maintains the 4 independent axes:
  1. Execution Status (`ExecutionStatus`)
  2. Validation Status (`ValidationDecision` — stays `NOT_VALIDATED` throughout Phase 9)
  3. Coverage Status (`CoverageStatus`)
  4. Publishability (`publishable = False` ALWAYS in Phase 9!)
- Explicitly distinguishes Phase 9 `STRUCTURALLY_VALID` / `PENDING_SEMANTIC_VALIDATION` from
  Phase 10 `ACCEPTED`: NEVER marks unvalidated units as `accepted` inside `CoverageManifest`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Set, Tuple

from core.ai_analysis.context.contracts import BatchPlan, PlannedBatch
from core.ai_analysis.contracts.inputs import AnalysisInput, VersionManifest
from core.ai_analysis.contracts.lifecycle import CoverageDetails, ExecutionMetadata
from core.ai_analysis.coverage import CoverageManifest, make_unit_key
from core.ai_analysis.engine.contracts import (
    BatchExecutionState,
    EngineCoverageTrackerState,
    PHASE_9_FORBIDS_PUBLISHABLE,
    UnitExecutionProgress,
)
from core.ai_analysis.enums import (
    AnalysisUnitType,
    CoverageStatus,
    ExecutionStatus,
    ValidationDecision,
)
from core.ai_analysis.exceptions import CoverageViolationError, LifecycleTransitionError
from core.ai_analysis.lifecycle import (
    assert_valid_transition,
    compute_publishable,
    validate_four_axis_state,
)


class AnalysisLifecycleManager:
    """
    Phase 9 Four-Axis Lifecycle Manager enforcing ISAE v2.2 state transitions
    and guaranteeing `publishable = False` prior to Phase 10 Validation Gateway.
    """

    def __init__(
        self,
        *,
        analysis_id: str,
        scan_id: str,
        provider_name: str,
        model_name: str,
        versions: VersionManifest,
        input_fingerprint: str,
        created_at: Optional[datetime] = None,
    ) -> None:
        now = created_at if created_at is not None else datetime.now(timezone.utc)
        self._metadata = ExecutionMetadata(
            analysis_id=analysis_id,
            scan_id=scan_id,
            provider_name=provider_name,
            model_name=model_name,
            versions=versions,
            input_fingerprint=input_fingerprint,
            content_hash=None,
            status=ExecutionStatus.PENDING,
            validation_status=ValidationDecision.NOT_VALIDATED,
            coverage_status=CoverageStatus.NOT_STARTED,
            publishable=False,
            created_at=now,
            started_at=None,
            completed_at=None,
        )
        self._transition_history: List[Tuple[ExecutionStatus, ExecutionStatus, datetime]] = []

    @property
    def current_metadata(self) -> ExecutionMetadata:
        return self._metadata

    @property
    def status(self) -> ExecutionStatus:
        return self._metadata.status

    @property
    def transition_history(self) -> Tuple[Tuple[ExecutionStatus, ExecutionStatus, datetime], ...]:
        return tuple(self._transition_history)

    def transition(
        self,
        target_status: ExecutionStatus,
        *,
        coverage_status: Optional[CoverageStatus] = None,
        now: Optional[datetime] = None,
    ) -> ExecutionMetadata:
        """
        Transitions execution status using Phase 3 `assert_valid_transition` & `validate_four_axis_state`.
        Strictly blocks `ExecutionStatus.COMPLETED` and `publishable=True` during Phase 9.
        """
        if PHASE_9_FORBIDS_PUBLISHABLE and target_status == ExecutionStatus.COMPLETED:
            raise LifecycleTransitionError(
                "Phase 9 Security Analysis Engine cannot transition to ExecutionStatus.COMPLETED; "
                "Phase 10 Validation Gateway acceptance is mandatory first.",
                from_status=self._metadata.status.value,
                to_status=target_status.value,
            )

        assert_valid_transition(self._metadata.status, target_status)
        ts = now if now is not None else datetime.now(timezone.utc)
        next_cov = coverage_status if coverage_status is not None else self._metadata.coverage_status
        started = self._metadata.started_at
        if target_status == ExecutionStatus.PREPARING and started is None:
            started = ts
        completed = self._metadata.completed_at
        if target_status in (ExecutionStatus.FAILED, ExecutionStatus.CANCELLED, ExecutionStatus.REJECTED):
            completed = ts

        pub = compute_publishable(
            status=target_status,
            validation_status=ValidationDecision.NOT_VALIDATED,
            coverage_status=next_cov,
            content_hash=None,
            completed_at=completed,
        )
        validate_four_axis_state(
            status=target_status,
            validation_status=ValidationDecision.NOT_VALIDATED,
            coverage_status=next_cov,
            publishable=pub,
            content_hash=None,
            completed_at=completed,
        )

        prev = self._metadata.status
        self._metadata = ExecutionMetadata(
            analysis_id=self._metadata.analysis_id,
            scan_id=self._metadata.scan_id,
            provider_name=self._metadata.provider_name,
            model_name=self._metadata.model_name,
            versions=self._metadata.versions,
            input_fingerprint=self._metadata.input_fingerprint,
            content_hash=None,
            status=target_status,
            validation_status=ValidationDecision.NOT_VALIDATED,
            coverage_status=next_cov,
            publishable=False,
            created_at=self._metadata.created_at,
            started_at=started,
            completed_at=completed,
        )
        self._transition_history.append((prev, target_status, ts))
        return self._metadata


class EngineCoverageTracker:
    """
    Phase 9 Coverage Tracker wrapping Phase 3 `CoverageManifest` while maintaining explicit
    execution-progress states (`PLANNED` .. `PENDING_SEMANTIC_VALIDATION` | `BLOCKED` | `FAILED` | `CANCELLED`).

    Core invariant:
    - Structurally valid AI outputs move units to `PENDING_SEMANTIC_VALIDATION`, NEVER to
      `CoverageManifest`'s `accepted` set (that belongs strictly to Phase 10!).
    - Duplicate units NEVER inflate coverage and are explicitly recorded.
    - Failed / blocked / cancelled batches are recorded fail-closed on `CoverageManifest`.
    """

    def __init__(self, *, analysis_input: AnalysisInput, batch_plan: BatchPlan) -> None:
        self._analysis_input = analysis_input
        self._batch_plan = batch_plan
        self._manifest = CoverageManifest.from_analysis_input(
            analysis_input,
            expected_evidence_ids=(e.evidence_id for e in analysis_input.evidence_records),
            require_synthesis=True,
            batches_total=len(batch_plan.batches),
        )
        self._expected_keys: Set[str] = {
            make_unit_key(r.unit_type, r.unit_id) for r in self._manifest.unit_records()
        }
        self._unit_states: Dict[str, BatchExecutionState] = {
            k: BatchExecutionState.PLANNED for k in self._expected_keys
        }
        self._unit_batch: Dict[str, Optional[str]] = {k: None for k in self._expected_keys}
        self._unit_attempts: Dict[str, int] = {k: 0 for k in self._expected_keys}
        self._completed_unit_keys: Set[str] = set()
        self._duplicate_unit_keys: List[str] = []
        self._unexpected_unit_keys: List[str] = []
        self._batches_structurally_ok: int = 0
        self._batches_failed_or_blocked: int = 0

        for b in batch_plan.batches:
            for uk in b.owned_unit_keys:
                if uk not in self._expected_keys:
                    if uk not in self._unexpected_unit_keys:
                        self._unexpected_unit_keys.append(uk)
                elif self._unit_batch[uk] is not None and self._unit_batch[uk] != b.batch_id:
                    if uk not in self._duplicate_unit_keys:
                        self._duplicate_unit_keys.append(uk)
                else:
                    self._unit_batch[uk] = b.batch_id

    @property
    def coverage_manifest(self) -> CoverageManifest:
        return self._manifest

    def register_batch_split(
        self,
        *,
        original_batch_id: str,
        replacement_batches: Tuple[PlannedBatch, ...],
        updated_batch_plan: BatchPlan,
    ) -> None:
        """
        Atomically updates the coverage tracker when a single batch that hit `MAX_TOKENS` is
        split into disjoint coverage-preserving sub-batches.
        - Does NOT record a failed or duplicate unit outcome for the replaced parent batch.
        - Synchronizes `CoverageManifest.batches_total` and unit-to-batch ownership with `updated_batch_plan`.
        """
        self._batch_plan = updated_batch_plan
        self._manifest.set_batches_total(len(updated_batch_plan.batches))
        for child in replacement_batches:
            for uk in child.owned_unit_keys:
                if uk not in self._expected_keys:
                    if uk not in self._unexpected_unit_keys:
                        self._unexpected_unit_keys.append(uk)
                    continue
                if uk in self._completed_unit_keys:
                    if uk not in self._duplicate_unit_keys:
                        self._duplicate_unit_keys.append(uk)
                    continue
                self._unit_batch[uk] = child.batch_id
                self._unit_states[uk] = BatchExecutionState.PLANNED

    def mark_batch_prepared(self, batch_id: str, unit_keys: Iterable[str]) -> None:
        for uk in unit_keys:
            self._set_unit_state(uk, batch_id, BatchExecutionState.PREPARED, increment_attempt=False)

    def mark_batch_attempted(self, batch_id: str, unit_keys: Iterable[str]) -> None:
        for uk in unit_keys:
            self._set_unit_state(uk, batch_id, BatchExecutionState.ATTEMPTED, increment_attempt=True)

    def mark_batch_structurally_valid_pending_validation(
        self,
        batch_id: str,
        unit_keys: Iterable[str],
    ) -> None:
        """
        Records that a batch's provider response passed Phase 8 structural parsing and is now
        awaiting Phase 10 semantic validation. Does NOT mark units as `accepted`!
        """
        self._manifest.record_batch_outcome(succeeded=True)
        self._batches_structurally_ok += 1
        for uk in unit_keys:
            if uk not in self._expected_keys:
                if uk not in self._unexpected_unit_keys:
                    self._unexpected_unit_keys.append(uk)
                utype_str, uid = uk.split(":", 1)
                self._manifest.record_unit_outcome(AnalysisUnitType(utype_str), uid, "failed")
                continue
            if uk in self._completed_unit_keys:
                if uk not in self._duplicate_unit_keys:
                    self._duplicate_unit_keys.append(uk)
                continue
            self._completed_unit_keys.add(uk)
            self._unit_states[uk] = BatchExecutionState.PENDING_SEMANTIC_VALIDATION
            self._unit_batch[uk] = batch_id

    def mark_batch_failed(
        self,
        batch_id: str,
        unit_keys: Iterable[str],
        *,
        terminal_state: BatchExecutionState = BatchExecutionState.FAILED,
    ) -> None:
        if terminal_state not in (
            BatchExecutionState.FAILED,
            BatchExecutionState.BLOCKED,
            BatchExecutionState.CANCELLED,
        ):
            raise CoverageViolationError(f"Invalid failure terminal_state: {terminal_state.value!r}.")
        self._manifest.record_batch_outcome(succeeded=False)
        self._batches_failed_or_blocked += 1
        for uk in unit_keys:
            if uk not in self._expected_keys:
                if uk not in self._unexpected_unit_keys:
                    self._unexpected_unit_keys.append(uk)
                continue
            self._unit_states[uk] = terminal_state
            self._unit_batch[uk] = batch_id
            utype_str, uid = uk.split(":", 1)
            self._manifest.record_unit_outcome(AnalysisUnitType(utype_str), uid, "failed")

    def _set_unit_state(
        self,
        unit_key: str,
        batch_id: str,
        state: BatchExecutionState,
        *,
        increment_attempt: bool,
    ) -> None:
        if unit_key not in self._expected_keys:
            if unit_key not in self._unexpected_unit_keys:
                self._unexpected_unit_keys.append(unit_key)
            return
        self._unit_states[unit_key] = state
        self._unit_batch[unit_key] = batch_id
        if increment_attempt:
            self._unit_attempts[unit_key] = self._unit_attempts.get(unit_key, 0) + 1

    def evaluate_validation_coverage(self) -> CoverageDetails:
        """Evaluates authoritative Phase 3 CoverageDetails (unvalidated in Phase 9 -> NEVER publishable)."""
        return self._manifest.evaluate()

    def build_tracker_state(self) -> EngineCoverageTrackerState:
        cov_details = self.evaluate_validation_coverage()
        progress = tuple(
            UnitExecutionProgress(
                unit_key=uk,
                batch_id=self._unit_batch.get(uk),
                execution_state=self._unit_states[uk],
                attempts=self._unit_attempts.get(uk, 0),
            )
            for uk in sorted(self._expected_keys)
        )
        pending_val_count = sum(
            1 for p in progress if p.execution_state == BatchExecutionState.PENDING_SEMANTIC_VALIDATION
        )
        blocked_count = sum(1 for p in progress if p.execution_state == BatchExecutionState.BLOCKED)
        failed_count = sum(1 for p in progress if p.execution_state == BatchExecutionState.FAILED)
        cancelled_count = sum(1 for p in progress if p.execution_state == BatchExecutionState.CANCELLED)

        all_structurally_ok = (
            self._batches_failed_or_blocked == 0
            and self._batches_structurally_ok == len(self._batch_plan.batches)
            and len(self._duplicate_unit_keys) == 0
            and len(self._unexpected_unit_keys) == 0
            and len(self._batch_plan.unplanned_unit_keys) == 0
        )

        return EngineCoverageTrackerState(
            scan_status=self._analysis_input.scan_status,
            scan_coverage_preview=self._batch_plan.coverage_status_preview,
            total_expected_units=len(self._expected_keys),
            planned_units_count=len(self._batch_plan.planned_unit_keys),
            pending_semantic_validation_units_count=pending_val_count,
            blocked_units_count=blocked_count,
            failed_units_count=failed_count,
            cancelled_units_count=cancelled_count,
            duplicate_unit_keys=tuple(sorted(self._duplicate_unit_keys)),
            unexpected_unit_keys=tuple(sorted(self._unexpected_unit_keys)),
            unplanned_unit_keys=self._batch_plan.unplanned_unit_keys,
            unit_progress=progress,
            validation_coverage_details=cov_details,
            all_batches_structurally_received=all_structurally_ok,
            validation_completed=False,
            publishable=False,
        )
