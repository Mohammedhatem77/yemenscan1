"""
TEST-ONLY In-Memory Fake Repositories implementing ISAE Repository Protocols (ADR-002).

Strictly for Phase 3 offline unit testing without PostgreSQL, SQLAlchemy, or DB3 migrations.
Enforces strict AccessContext (owner_id + scan_id) tenant isolation on every operation.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import AnalysisInput
from core.ai_analysis.contracts.lifecycle import AnalysisOutput, ExecutionMetadata
from core.ai_analysis.exceptions import CrossTenantViolationError, RepositoryAccessError
from core.ai_analysis.lifecycle import assert_valid_transition
from core.ai_analysis.repositories import (
    AccessContext,
    BatchCheckpointRecord,
)
from core.ai_analysis.snapshot import DeepImmutableSnapshot


class InMemoryScanDataRepository:
    """Test-only fake implementing `AuthorizedScanDataRepository`."""

    def __init__(self) -> None:
        self._inputs: Dict[Tuple[int, str, str], AnalysisInput] = {}
        self._scan_owners: Dict[str, int] = {}

    def seed(self, analysis_input: AnalysisInput) -> None:
        existing_owner = self._scan_owners.get(analysis_input.scan_id)
        if existing_owner is not None and existing_owner != analysis_input.owner_id:
            raise CrossTenantViolationError("Cannot bind same scan_id to two different owners.")
        self._scan_owners[analysis_input.scan_id] = analysis_input.owner_id
        self._inputs[(analysis_input.owner_id, analysis_input.scan_id, analysis_input.analysis_id)] = analysis_input

    def _assert_scan_owner(self, access: AccessContext) -> None:
        owner = self._scan_owners.get(access.scan_id)
        if owner is not None and owner != access.owner_id:
            raise CrossTenantViolationError(
                f"Access denied: owner_id={access.owner_id} does not own scan_id={access.scan_id!r}."
            )

    def get_analysis_input(self, access: AccessContext, *, analysis_id: str) -> AnalysisInput:
        self._assert_scan_owner(access)
        key = (access.owner_id, access.scan_id, analysis_id)
        if key not in self._inputs:
            raise RepositoryAccessError(
                f"AnalysisInput not found for owner={access.owner_id}, scan={access.scan_id!r}, analysis={analysis_id!r}."
            )
        return self._inputs[key]

    def get_immutable_snapshot(self, access: AccessContext, *, analysis_id: str) -> DeepImmutableSnapshot:
        return DeepImmutableSnapshot.create(self.get_analysis_input(access, analysis_id=analysis_id))


class InMemoryEvidenceSnapshotRepository:
    """Test-only fake implementing `EvidenceSnapshotRepository`."""

    def __init__(self) -> None:
        self._records: Dict[Tuple[int, str], Dict[str, EvidenceRecord]] = {}
        self._scan_owners: Dict[str, int] = {}

    def _assert_scope(self, access: AccessContext) -> None:
        owner = self._scan_owners.get(access.scan_id)
        if owner is not None and owner != access.owner_id:
            raise CrossTenantViolationError(
                f"Evidence access denied: owner_id={access.owner_id} cannot access scan_id={access.scan_id!r}."
            )

    def save_evidence_records(self, access: AccessContext, records: Tuple[EvidenceRecord, ...]) -> None:
        self._assert_scope(access)
        for rec in records:
            if rec.scan_id != access.scan_id:
                raise CrossTenantViolationError(
                    f"EvidenceRecord {rec.evidence_id!r} scan_id={rec.scan_id!r} != access.scan_id={access.scan_id!r}."
                )
        self._scan_owners[access.scan_id] = access.owner_id
        bucket = self._records.setdefault((access.owner_id, access.scan_id), {})
        for rec in records:
            if rec.evidence_id in bucket:
                raise RepositoryAccessError(f"Duplicate evidence_id {rec.evidence_id!r} in repository.")
            bucket[rec.evidence_id] = rec

    def list_evidence_records(self, access: AccessContext) -> Tuple[EvidenceRecord, ...]:
        self._assert_scope(access)
        bucket = self._records.get((access.owner_id, access.scan_id), {})
        return tuple(bucket.values())

    def get_evidence_by_id(self, access: AccessContext, evidence_id: str) -> Optional[EvidenceRecord]:
        self._assert_scope(access)
        return self._records.get((access.owner_id, access.scan_id), {}).get(evidence_id)


class InMemoryAnalysisRecordRepository:
    """Test-only fake implementing `AnalysisRecordRepository` with owner+scan isolation."""

    def __init__(self) -> None:
        self._executions: Dict[Tuple[int, str, str], ExecutionMetadata] = {}
        self._outputs: Dict[Tuple[int, str, str], AnalysisOutput] = {}
        self._analysis_scope: Dict[str, Tuple[int, str]] = {}

    def _assert_analysis_scope(self, access: AccessContext, analysis_id: str) -> None:
        scope = self._analysis_scope.get(analysis_id)
        if scope is not None and scope != (access.owner_id, access.scan_id):
            raise CrossTenantViolationError(
                f"Cross-tenant/cross-scan access denied for analysis_id={analysis_id!r}."
            )

    def create_execution(self, access: AccessContext, metadata: ExecutionMetadata) -> None:
        if metadata.scan_id != access.scan_id:
            raise CrossTenantViolationError("ExecutionMetadata.scan_id does not match AccessContext.scan_id.")
        if metadata.analysis_id in self._analysis_scope:
            raise RepositoryAccessError(f"Duplicate analysis_id {metadata.analysis_id!r}.")
        self._analysis_scope[metadata.analysis_id] = (access.owner_id, access.scan_id)
        self._executions[(access.owner_id, access.scan_id, metadata.analysis_id)] = metadata

    def get_execution(self, access: AccessContext, analysis_id: str) -> Optional[ExecutionMetadata]:
        self._assert_analysis_scope(access, analysis_id)
        return self._executions.get((access.owner_id, access.scan_id, analysis_id))

    def transition_execution(
        self,
        access: AccessContext,
        analysis_id: str,
        next_metadata: ExecutionMetadata,
    ) -> None:
        self._assert_analysis_scope(access, analysis_id)
        key = (access.owner_id, access.scan_id, analysis_id)
        current = self._executions.get(key)
        if current is None:
            raise RepositoryAccessError(f"Execution {analysis_id!r} does not exist.")
        if next_metadata.analysis_id != analysis_id or next_metadata.scan_id != access.scan_id:
            raise RepositoryAccessError("next_metadata identity does not match target execution.")
        assert_valid_transition(current.status, next_metadata.status)
        self._executions[key] = next_metadata

    def save_analysis_output(self, access: AccessContext, output: AnalysisOutput) -> None:
        meta = output.execution_metadata
        if meta.scan_id != access.scan_id:
            raise CrossTenantViolationError("AnalysisOutput.execution_metadata.scan_id does not match AccessContext.")
        self._assert_analysis_scope(access, meta.analysis_id)
        self._analysis_scope[meta.analysis_id] = (access.owner_id, access.scan_id)
        self._executions[(access.owner_id, access.scan_id, meta.analysis_id)] = meta
        self._outputs[(access.owner_id, access.scan_id, meta.analysis_id)] = output

    def get_analysis_output(self, access: AccessContext, analysis_id: str) -> Optional[AnalysisOutput]:
        self._assert_analysis_scope(access, analysis_id)
        return self._outputs.get((access.owner_id, access.scan_id, analysis_id))

    def list_executions_for_scan(self, access: AccessContext) -> Tuple[ExecutionMetadata, ...]:
        results: List[ExecutionMetadata] = []
        for (oid, sid, _), meta in self._executions.items():
            if oid == access.owner_id and sid == access.scan_id:
                results.append(meta)
        return tuple(results)


class InMemoryBatchCheckpointRepository:
    """Test-only fake implementing `BatchCheckpointRepository`."""

    def __init__(self) -> None:
        self._checkpoints: Dict[Tuple[int, str, str], List[BatchCheckpointRecord]] = {}
        self._analysis_scope: Dict[str, Tuple[int, str]] = {}

    def _assert_scope(self, access: AccessContext, analysis_id: str) -> None:
        scope = self._analysis_scope.get(analysis_id)
        if scope is not None and scope != (access.owner_id, access.scan_id):
            raise CrossTenantViolationError(
                f"Checkpoint access denied for analysis_id={analysis_id!r} under owner={access.owner_id}."
            )

    def save_checkpoint(self, access: AccessContext, checkpoint: BatchCheckpointRecord) -> None:
        if checkpoint.owner_id != access.owner_id or checkpoint.scan_id != access.scan_id:
            raise CrossTenantViolationError("Checkpoint owner_id/scan_id mismatch with AccessContext.")
        self._assert_scope(access, checkpoint.analysis_id)
        self._analysis_scope[checkpoint.analysis_id] = (access.owner_id, access.scan_id)
        self._checkpoints.setdefault((access.owner_id, access.scan_id, checkpoint.analysis_id), []).append(checkpoint)

    def list_checkpoints(self, access: AccessContext, analysis_id: str) -> Tuple[BatchCheckpointRecord, ...]:
        self._assert_scope(access, analysis_id)
        return tuple(self._checkpoints.get((access.owner_id, access.scan_id, analysis_id), ()))

    def invalidate_checkpoints(self, access: AccessContext, analysis_id: str, *, reason: str) -> int:
        self._assert_scope(access, analysis_id)
        if not reason or not reason.strip():
            raise RepositoryAccessError("Invalidation reason must be non-empty.")
        key = (access.owner_id, access.scan_id, analysis_id)
        items = self._checkpoints.get(key, [])
        updated: List[BatchCheckpointRecord] = []
        count = 0
        for cp in items:
            if cp.status == "saved":
                updated.append(cp.model_copy(update={"status": "invalidated"}))
                count += 1
            else:
                updated.append(cp)
        self._checkpoints[key] = updated
        return count
