"""
CoverageManifest & 4-State Zero Findings Classifier for YemScan ISAE (Phase 3 — Section 12).

Implements Strict Fail-Closed coverage verification across all 5 AnalysisUnitType categories:
- FINDING_ANALYSIS
- ASSET_ANALYSIS
- EVIDENCE_INTERPRETATION
- SCAN_COVERAGE_ANALYSIS
- SCAN_LEVEL_SYNTHESIS

Core invariants:
- Duplicate processing of an already-recorded unit NEVER inflates coverage and blocks COMPLETE.
- Unexpected units (not in the manifest) are explicitly recorded and block COMPLETE.
- Rejected or failed units, missing units, failed batches, or incomplete synthesis block COMPLETE.
- Accepted units marked `insufficient_evidence=True` are validly covered without hiding limitations.
- Zero Findings is classified into 4 explicit states (`ZERO_FINDINGS_COMPLETED_SCAN`,
  `ZERO_FINDINGS_INCOMPLETE_SCAN`, `ZERO_FINDINGS_FAILED_SCAN`, `ZERO_FINDINGS_NO_VULN_SCANNER`),
  with ONLY `ZERO_FINDINGS_COMPLETED_SCAN` publishable (and only when non-finding expected units pass).
"""

from __future__ import annotations

from typing import Dict, Iterable, List, Literal, Optional, Set, Tuple

from core.ai_analysis.contracts.inputs import AnalysisInput
from core.ai_analysis.contracts.lifecycle import CoverageDetails, CoverageUnitRecord
from core.ai_analysis.enums import AnalysisUnitType, CoverageStatus
from core.ai_analysis.exceptions import CoverageViolationError

SYNTHESIS_UNIT_ID: str = "scan_synthesis"
VULN_SCANNER_TOOLS: frozenset[str] = frozenset({"nuclei", "wapiti"})
FAILED_SCAN_STATUSES: frozenset[str] = frozenset({"failed", "error", "aborted", "crashed"})
COMPLETED_SCAN_STATUSES: frozenset[str] = frozenset({"completed", "finished", "success", "done"})


def make_unit_key(unit_type: AnalysisUnitType, unit_id: str) -> str:
    """Returns deterministic canonical unit key `<unit_type>:<unit_id>`."""
    if not isinstance(unit_type, AnalysisUnitType):
        raise CoverageViolationError(f"Expected AnalysisUnitType, got {type(unit_type).__name__}.")
    if not isinstance(unit_id, str) or not unit_id.strip():
        raise CoverageViolationError("unit_id must be a non-empty string.")
    return f"{unit_type.value}:{unit_id}"


def resolve_zero_findings_status(
    scan_status: str,
    *,
    vuln_scanner_ran: bool,
    vuln_scanner_failed: bool = False,
) -> CoverageStatus:
    """
    4-state Zero Findings classifier (ISAE v2.1 Section 13.2).
    Never conflates a failed, incomplete, or scanner-less scan with a clean completed scan.
    """
    if not isinstance(scan_status, str) or not scan_status.strip():
        raise CoverageViolationError("scan_status must be a non-empty string.")
    if not isinstance(vuln_scanner_ran, bool) or not isinstance(vuln_scanner_failed, bool):
        raise CoverageViolationError("vuln_scanner_ran and vuln_scanner_failed must be strict booleans.")

    normalized = scan_status.strip().lower()
    if normalized in FAILED_SCAN_STATUSES or vuln_scanner_failed:
        return CoverageStatus.ZERO_FINDINGS_FAILED_SCAN
    if not vuln_scanner_ran:
        return CoverageStatus.ZERO_FINDINGS_NO_VULN_SCANNER
    if normalized in COMPLETED_SCAN_STATUSES:
        return CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN
    return CoverageStatus.ZERO_FINDINGS_INCOMPLETE_SCAN


class CoverageManifest:
    """
    System-owned, Strict Fail-Closed coverage tracker across findings, assets,
    scan stages, evidence items, scan-level synthesis, and execution batches.
    """

    def __init__(
        self,
        *,
        expected_finding_ids: Iterable[str] = (),
        expected_asset_ids: Iterable[str] = (),
        expected_stage_names: Iterable[str] = (),
        expected_evidence_ids: Iterable[str] = (),
        require_synthesis: bool = True,
        scan_status: str = "completed",
        vuln_scanner_ran: bool = True,
        vuln_scanner_failed: bool = False,
        batches_total: int = 0,
    ) -> None:
        if not isinstance(require_synthesis, bool):
            raise CoverageViolationError("require_synthesis must be a strict boolean.")
        if not isinstance(vuln_scanner_ran, bool) or not isinstance(vuln_scanner_failed, bool):
            raise CoverageViolationError("vuln_scanner_ran and vuln_scanner_failed must be strict booleans.")
        if isinstance(batches_total, bool) or not isinstance(batches_total, int) or batches_total < 0:
            raise CoverageViolationError("batches_total must be a non-negative integer.")
        if not isinstance(scan_status, str) or not scan_status.strip():
            raise CoverageViolationError("scan_status must be a non-empty string.")

        self._expected_finding_ids: Tuple[str, ...] = self._validate_unique_ids(
            expected_finding_ids, "expected_finding_ids"
        )
        self._expected_asset_ids: Tuple[str, ...] = self._validate_unique_ids(
            expected_asset_ids, "expected_asset_ids"
        )
        self._expected_stage_names: Tuple[str, ...] = self._validate_unique_ids(
            expected_stage_names, "expected_stage_names"
        )
        self._expected_evidence_ids: Tuple[str, ...] = self._validate_unique_ids(
            expected_evidence_ids, "expected_evidence_ids"
        )
        self._require_synthesis: bool = require_synthesis
        self._scan_status: str = scan_status
        self._vuln_scanner_ran: bool = vuln_scanner_ran
        self._vuln_scanner_failed: bool = vuln_scanner_failed

        self._batches_total: int = batches_total
        self._batches_succeeded: int = 0
        self._batches_failed: int = 0

        self._expected_units: Dict[str, Tuple[AnalysisUnitType, str]] = {}
        for fid in self._expected_finding_ids:
            self._expected_units[make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, fid)] = (
                AnalysisUnitType.FINDING_ANALYSIS,
                fid,
            )
        for aid in self._expected_asset_ids:
            self._expected_units[make_unit_key(AnalysisUnitType.ASSET_ANALYSIS, aid)] = (
                AnalysisUnitType.ASSET_ANALYSIS,
                aid,
            )
        for stage in self._expected_stage_names:
            self._expected_units[make_unit_key(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, stage)] = (
                AnalysisUnitType.SCAN_COVERAGE_ANALYSIS,
                stage,
            )
        for eid in self._expected_evidence_ids:
            self._expected_units[make_unit_key(AnalysisUnitType.EVIDENCE_INTERPRETATION, eid)] = (
                AnalysisUnitType.EVIDENCE_INTERPRETATION,
                eid,
            )
        if self._require_synthesis:
            self._expected_units[make_unit_key(AnalysisUnitType.SCAN_LEVEL_SYNTHESIS, SYNTHESIS_UNIT_ID)] = (
                AnalysisUnitType.SCAN_LEVEL_SYNTHESIS,
                SYNTHESIS_UNIT_ID,
            )

        self._accepted_keys: List[str] = []
        self._accepted_set: Set[str] = set()
        self._rejected_keys: List[str] = []
        self._rejected_set: Set[str] = set()
        self._failed_keys: List[str] = []
        self._failed_set: Set[str] = set()
        self._duplicate_keys: List[str] = []
        self._duplicate_set: Set[str] = set()
        self._unexpected_keys: List[str] = []
        self._unexpected_set: Set[str] = set()
        self._attempts: Dict[str, int] = {k: 0 for k in self._expected_units}
        self._insufficient_evidence_keys: Set[str] = set()
        self._any_activity: bool = False

    @staticmethod
    def _validate_unique_ids(items: Iterable[str], label: str) -> Tuple[str, ...]:
        result: List[str] = []
        seen: Set[str] = set()
        for item in items:
            if not isinstance(item, str) or not item.strip():
                raise CoverageViolationError(f"{label} entries must be non-empty strings.")
            if item in seen:
                raise CoverageViolationError(f"Duplicate entry {item!r} in {label}.")
            seen.add(item)
            result.append(item)
        return tuple(result)

    @classmethod
    def from_analysis_input(
        cls,
        analysis_input: AnalysisInput,
        *,
        expected_stage_names: Optional[Iterable[str]] = None,
        expected_evidence_ids: Iterable[str] = (),
        require_synthesis: bool = True,
        batches_total: int = 0,
    ) -> "CoverageManifest":
        """Builds a CoverageManifest directly from an internal `AnalysisInput` snapshot."""
        if not isinstance(analysis_input, AnalysisInput):
            raise CoverageViolationError(
                f"from_analysis_input requires AnalysisInput, got {type(analysis_input).__name__}."
            )
        stages = (
            tuple(expected_stage_names)
            if expected_stage_names is not None
            else tuple(t.tool_name for t in analysis_input.tool_executions)
        )
        vuln_tools = [t for t in analysis_input.tool_executions if t.tool_name in VULN_SCANNER_TOOLS]
        vuln_ran = any(t.status in {"success", "empty", "failed", "timeout"} for t in vuln_tools)
        vuln_failed = any(t.status in {"failed", "timeout"} for t in vuln_tools)

        return cls(
            expected_finding_ids=(f.finding_id for f in analysis_input.findings),
            expected_asset_ids=(a.asset_id for a in analysis_input.assets),
            expected_stage_names=stages,
            expected_evidence_ids=expected_evidence_ids,
            require_synthesis=require_synthesis,
            scan_status=analysis_input.scan_status,
            vuln_scanner_ran=vuln_ran,
            vuln_scanner_failed=vuln_failed,
            batches_total=batches_total,
        )

    def set_batches_total(self, batches_total: int) -> None:
        if isinstance(batches_total, bool) or not isinstance(batches_total, int) or batches_total < 0:
            raise CoverageViolationError("batches_total must be a non-negative integer.")
        if batches_total < self._batches_succeeded + self._batches_failed:
            raise CoverageViolationError("batches_total cannot be less than already-recorded batch outcomes.")
        self._batches_total = batches_total

    def record_batch_outcome(self, *, succeeded: bool) -> None:
        if not isinstance(succeeded, bool):
            raise CoverageViolationError("succeeded must be a strict boolean.")
        if self._batches_succeeded + self._batches_failed + 1 > self._batches_total:
            raise CoverageViolationError(
                f"Cannot record more batch outcomes than batches_total ({self._batches_total})."
            )
        self._any_activity = True
        if succeeded:
            self._batches_succeeded += 1
        else:
            self._batches_failed += 1

    def record_unit_outcome(
        self,
        unit_type: AnalysisUnitType,
        unit_id: str,
        outcome: Literal["accepted", "rejected", "failed"],
        *,
        insufficient_evidence: bool = False,
    ) -> CoverageUnitRecord:
        """
        Records the validation/execution outcome for a single analysis unit.
        - Unexpected units are recorded in `unexpected_unit_keys` and never accepted.
        - Duplicate recordings of an expected unit are recorded in `duplicate_unit_keys` and
          never inflate coverage.
        - `insufficient_evidence=True` on an `accepted` unit counts as validly covered while
          retaining full transparency in `insufficient_evidence_unit_keys`.
        """
        if outcome not in ("accepted", "rejected", "failed"):
            raise CoverageViolationError(f"Invalid unit outcome {outcome!r}; expected accepted/rejected/failed.")
        if not isinstance(insufficient_evidence, bool):
            raise CoverageViolationError("insufficient_evidence must be a strict boolean.")

        key = make_unit_key(unit_type, unit_id)
        self._any_activity = True
        self._attempts[key] = self._attempts.get(key, 0) + 1

        if key not in self._expected_units:
            if key not in self._unexpected_set:
                self._unexpected_set.add(key)
                self._unexpected_keys.append(key)
            return CoverageUnitRecord(
                unit_type=unit_type,
                unit_id=unit_id,
                state="unexpected",
                attempts=self._attempts[key],
                insufficient_evidence=insufficient_evidence,
            )

        already_recorded = (
            key in self._accepted_set or key in self._rejected_set or key in self._failed_set
        )
        if already_recorded:
            if key not in self._duplicate_set:
                self._duplicate_set.add(key)
                self._duplicate_keys.append(key)
            return CoverageUnitRecord(
                unit_type=unit_type,
                unit_id=unit_id,
                state="duplicate",
                attempts=self._attempts[key],
                insufficient_evidence=insufficient_evidence,
            )

        if outcome == "accepted":
            self._accepted_set.add(key)
            self._accepted_keys.append(key)
            if insufficient_evidence:
                self._insufficient_evidence_keys.add(key)
        elif outcome == "rejected":
            self._rejected_set.add(key)
            self._rejected_keys.append(key)
        else:
            self._failed_set.add(key)
            self._failed_keys.append(key)

        return CoverageUnitRecord(
            unit_type=unit_type,
            unit_id=unit_id,
            state=outcome,
            attempts=self._attempts[key],
            insufficient_evidence=insufficient_evidence,
        )

    @property
    def insufficient_evidence_unit_keys(self) -> Tuple[str, ...]:
        return tuple(sorted(self._insufficient_evidence_keys))

    def unit_records(self) -> Tuple[CoverageUnitRecord, ...]:
        """Returns immutable typed CoverageUnitRecord snapshot for every expected and unexpected unit."""
        records: List[CoverageUnitRecord] = []
        for key, (utype, uid) in self._expected_units.items():
            if key in self._duplicate_set:
                state: Literal[
                    "expected", "processed", "accepted", "rejected", "failed", "missing", "duplicate", "unexpected"
                ] = "duplicate"
            elif key in self._accepted_set:
                state = "accepted"
            elif key in self._rejected_set:
                state = "rejected"
            elif key in self._failed_set:
                state = "failed"
            else:
                state = "missing" if self._any_activity else "expected"
            records.append(
                CoverageUnitRecord(
                    unit_type=utype,
                    unit_id=uid,
                    state=state,
                    attempts=self._attempts.get(key, 0),
                    insufficient_evidence=(key in self._insufficient_evidence_keys),
                )
            )
        for key in self._unexpected_keys:
            prefix, uid = key.split(":", 1)
            records.append(
                CoverageUnitRecord(
                    unit_type=AnalysisUnitType(prefix),
                    unit_id=uid,
                    state="unexpected",
                    attempts=self._attempts.get(key, 1),
                    insufficient_evidence=False,
                )
            )
        return tuple(records)

    def evaluate(self) -> CoverageDetails:
        """Evaluates current coverage strictly Fail-Closed and produces an immutable CoverageDetails."""
        processed_findings = tuple(
            fid
            for fid in self._expected_finding_ids
            if make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, fid) in self._accepted_set
        )
        missing_findings = tuple(
            fid
            for fid in self._expected_finding_ids
            if make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, fid) not in self._accepted_set
        )
        duplicate_findings = tuple(
            fid
            for fid in self._expected_finding_ids
            if make_unit_key(AnalysisUnitType.FINDING_ANALYSIS, fid) in self._duplicate_set
        )
        processed_assets = tuple(
            aid
            for aid in self._expected_asset_ids
            if make_unit_key(AnalysisUnitType.ASSET_ANALYSIS, aid) in self._accepted_set
        )
        processed_stages = tuple(
            stg
            for stg in self._expected_stage_names
            if make_unit_key(AnalysisUnitType.SCAN_COVERAGE_ANALYSIS, stg) in self._accepted_set
        )
        processed_evidence = tuple(
            eid
            for eid in self._expected_evidence_ids
            if make_unit_key(AnalysisUnitType.EVIDENCE_INTERPRETATION, eid) in self._accepted_set
        )

        synthesis_key = make_unit_key(AnalysisUnitType.SCAN_LEVEL_SYNTHESIS, SYNTHESIS_UNIT_ID)
        synthesis_completed = (
            True
            if not self._require_synthesis
            else (synthesis_key in self._accepted_set and synthesis_key not in self._duplicate_set)
        )

        missing_unit_keys = tuple(k for k in self._expected_units if k not in self._accepted_set)

        all_batches_clean = (
            self._batches_failed == 0
            and (self._batches_total == 0 or self._batches_succeeded == self._batches_total)
        )
        all_expected_units_clean = (
            len(self._expected_stage_names) > 0
            and len(missing_unit_keys) == 0
            and len(self._rejected_keys) == 0
            and len(self._failed_keys) == 0
            and len(self._duplicate_keys) == 0
            and len(self._unexpected_keys) == 0
            and synthesis_completed
            and all_batches_clean
        )

        if len(self._expected_finding_ids) == 0:
            if len(self._expected_stage_names) == 0:
                status = CoverageStatus.ZERO_FINDINGS_INCOMPLETE_SCAN
            else:
                zero_status = resolve_zero_findings_status(
                    self._scan_status,
                    vuln_scanner_ran=self._vuln_scanner_ran,
                    vuln_scanner_failed=self._vuln_scanner_failed,
                )
                if zero_status != CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN:
                    status = zero_status
                elif all_expected_units_clean:
                    status = CoverageStatus.ZERO_FINDINGS_COMPLETED_SCAN
                elif not self._any_activity and len(self._expected_units) > 0:
                    status = CoverageStatus.NOT_STARTED
                else:
                    status = CoverageStatus.INCOMPLETE
        else:
            if not self._any_activity:
                status = CoverageStatus.NOT_STARTED
            elif all_expected_units_clean:
                status = CoverageStatus.COMPLETE
            else:
                status = CoverageStatus.INCOMPLETE

        return CoverageDetails(
            coverage_status=status,
            expected_finding_ids=self._expected_finding_ids,
            processed_finding_ids=processed_findings,
            missing_finding_ids=missing_findings,
            duplicate_finding_ids=duplicate_findings,
            expected_asset_ids=self._expected_asset_ids,
            processed_asset_ids=processed_assets,
            expected_stage_names=self._expected_stage_names,
            processed_stage_names=processed_stages,
            synthesis_completed=synthesis_completed,
            batches_total=self._batches_total,
            batches_succeeded=self._batches_succeeded,
            batches_failed=self._batches_failed,
            expected_evidence_ids=self._expected_evidence_ids,
            processed_evidence_ids=processed_evidence,
            accepted_unit_keys=tuple(self._accepted_keys),
            rejected_unit_keys=tuple(self._rejected_keys),
            failed_unit_keys=tuple(self._failed_keys),
            missing_unit_keys=missing_unit_keys,
            duplicate_unit_keys=tuple(self._duplicate_keys),
            unexpected_unit_keys=tuple(self._unexpected_keys),
        )
