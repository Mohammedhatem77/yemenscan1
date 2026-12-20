"""
In-Memory Scoped Checkpoint & Execution Record Stores (Phase 9 — Section 19).

Design guarantees:
- Implements Phase 3 `BatchCheckpointRepository` and `AnalysisRecordRepository` Protocols purely
  in memory (ZERO PostgreSQL, ZERO Redis, ZERO Celery, ZERO disk files).
- Enforces strict `AccessContext(owner_id, scan_id)` tenant & scan isolation on every operation
  (`CrossTenantViolationError` on any scope mismatch).
- Binds checkpoints cryptographically to `(owner_id, scan_id, analysis_id, batch_index,
  unit_keys, input_fingerprint, context_version_fingerprint)` and rejects stale or cross-scope reuse.
- Explicitly documents at-least-once external provider semantics (NEVER claims Exactly-Once on
  external AI API calls).
"""

from __future__ import annotations

import hmac
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from core.ai_analysis.contracts.inputs import VersionManifest
from core.ai_analysis.contracts.lifecycle import AnalysisOutput, ExecutionMetadata
from core.ai_analysis.exceptions import CrossTenantViolationError, LifecycleTransitionError, RepositoryAccessError
from core.ai_analysis.lifecycle import assert_valid_transition
from core.ai_analysis.repositories import (
    AccessContext,
    AnalysisRecordRepository,
    BatchCheckpointRecord,
    BatchCheckpointRepository,
)
from core.ai_analysis.serialization import sha256_canonical

EXTERNAL_PROVIDER_DELIVERY_SEMANTICS: str = (
    "at_least_once_not_exactly_once: Local checkpoints guard local batch orchestration only and "
    "cannot guarantee Exactly-Once execution across external HTTP AI providers."
)


def compute_batch_checkpoint_hash(
    *,
    owner_id: int,
    scan_id: str,
    analysis_id: str,
    batch_index: int,
    unit_keys: Tuple[str, ...],
    input_fingerprint: str,
    context_version_fingerprint: str,
) -> str:
    """Computes deterministic SHA-256 checkpoint integrity hash scoped to owner/scan/analysis/versions."""
    return sha256_canonical(
        {
            "owner_id": owner_id,
            "scan_id": scan_id,
            "analysis_id": analysis_id,
            "batch_index": batch_index,
            "unit_keys": list(unit_keys),
            "input_fingerprint": input_fingerprint,
            "context_version_fingerprint": context_version_fingerprint,
        }
    )


def compute_context_version_fingerprint(versions: VersionManifest) -> str:
    """Computes canonical SHA-256 fingerprint over all active contract/KB/prompt/privacy versions."""
    return sha256_canonical(versions.model_dump(mode="json"))


class InMemoryBatchCheckpointStore(BatchCheckpointRepository):
    """
    Pure in-memory, tenant/scan/version-isolated implementation of `BatchCheckpointRepository`.
    Suitable ONLY for Phase 9 engine foundations and isolated tests (NOT production persistence).
    """

    def __init__(self) -> None:
        self._records: Dict[Tuple[int, str, str], List[BatchCheckpointRecord]] = {}
        self._context_versions: Dict[str, str] = {}

    def save_checkpoint(
        self,
        access: AccessContext,
        checkpoint: BatchCheckpointRecord,
        *,
        context_version_fingerprint: Optional[str] = None,
    ) -> None:
        if checkpoint.owner_id != access.owner_id or checkpoint.scan_id != access.scan_id:
            raise CrossTenantViolationError(
                "Cannot save BatchCheckpointRecord outside the authorized AccessContext(owner_id, scan_id)."
            )
        scope = (access.owner_id, access.scan_id, checkpoint.analysis_id)
        existing = self._records.setdefault(scope, [])
        existing.append(checkpoint)
        if context_version_fingerprint is not None:
            self._context_versions[checkpoint.checkpoint_id] = context_version_fingerprint

    def list_checkpoints(self, access: AccessContext, analysis_id: str) -> Tuple[BatchCheckpointRecord, ...]:
        scope = (access.owner_id, access.scan_id, analysis_id)
        return tuple(self._records.get(scope, ()))

    def invalidate_checkpoints(self, access: AccessContext, analysis_id: str, *, reason: str) -> int:
        if not reason or not reason.strip():
            raise RepositoryAccessError("Invalidation reason must be non-empty.")
        scope = (access.owner_id, access.scan_id, analysis_id)
        recs = self._records.get(scope)
        if not recs:
            return 0
        count = 0
        updated: List[BatchCheckpointRecord] = []
        for rec in recs:
            if rec.status == "saved":
                updated.append(rec.model_copy(update={"status": "invalidated"}))
                count += 1
            else:
                updated.append(rec)
        self._records[scope] = updated
        return count

    def verify_reusable_checkpoint(
        self,
        *,
        access: AccessContext,
        checkpoint: BatchCheckpointRecord,
        expected_analysis_id: str,
        expected_input_fingerprint: str,
        expected_context_version_fingerprint: str,
    ) -> bool:
        """
        Verifies strictly that a checkpoint belongs to `access`, matches `expected_analysis_id`,
        matches current `input_fingerprint` and `context_version_fingerprint`, is still `"saved"`,
        and passes constant-time SHA-256 integrity verification.
        """
        if checkpoint.owner_id != access.owner_id or checkpoint.scan_id != access.scan_id:
            raise CrossTenantViolationError(
                "Attempted to reuse BatchCheckpointRecord from a different owner_id or scan_id."
            )
        if checkpoint.status != "saved":
            return False
        if checkpoint.analysis_id != expected_analysis_id:
            return False
        if not hmac.compare_digest(checkpoint.input_fingerprint, expected_input_fingerprint):
            return False
        stored_cv = self._context_versions.get(checkpoint.checkpoint_id)
        if stored_cv is not None and not hmac.compare_digest(stored_cv, expected_context_version_fingerprint):
            return False
        expected_hash = compute_batch_checkpoint_hash(
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=expected_analysis_id,
            batch_index=checkpoint.batch_index,
            unit_keys=checkpoint.unit_keys,
            input_fingerprint=expected_input_fingerprint,
            context_version_fingerprint=expected_context_version_fingerprint,
        )
        return hmac.compare_digest(checkpoint.checkpoint_hash, expected_hash)


class InMemoryAnalysisRecordStore(AnalysisRecordRepository):
    """
    Pure in-memory, strictly owner/scan-scoped implementation of `AnalysisRecordRepository`.
    Never allows lookup by `analysis_id` alone without matching `AccessContext(owner_id, scan_id)`.
    """

    def __init__(self) -> None:
        self._executions: Dict[Tuple[int, str, str], ExecutionMetadata] = {}
        self._outputs: Dict[Tuple[int, str, str], AnalysisOutput] = {}

    def create_execution(self, access: AccessContext, metadata: ExecutionMetadata) -> None:
        if metadata.scan_id != access.scan_id:
            raise CrossTenantViolationError("ExecutionMetadata.scan_id does not match AccessContext.scan_id.")
        key = (access.owner_id, access.scan_id, metadata.analysis_id)
        if key in self._executions:
            raise RepositoryAccessError(f"Execution {metadata.analysis_id!r} already exists in scope.")
        self._executions[key] = metadata

    def get_execution(self, access: AccessContext, analysis_id: str) -> Optional[ExecutionMetadata]:
        return self._executions.get((access.owner_id, access.scan_id, analysis_id))

    def transition_execution(
        self,
        access: AccessContext,
        analysis_id: str,
        next_metadata: ExecutionMetadata,
    ) -> None:
        if next_metadata.scan_id != access.scan_id or next_metadata.analysis_id != analysis_id:
            raise CrossTenantViolationError("ExecutionMetadata scope mismatch during transition.")
        key = (access.owner_id, access.scan_id, analysis_id)
        current = self._executions.get(key)
        if current is None:
            raise RepositoryAccessError(f"Execution {analysis_id!r} not found in AccessContext scope.")
        assert_valid_transition(current.status, next_metadata.status)
        self._executions[key] = next_metadata

    def save_analysis_output(self, access: AccessContext, output: AnalysisOutput) -> None:
        if output.execution_metadata.scan_id != access.scan_id:
            raise CrossTenantViolationError("AnalysisOutput.scan_id does not match AccessContext.scan_id.")
        key = (access.owner_id, access.scan_id, output.execution_metadata.analysis_id)
        self._outputs[key] = output

    def get_analysis_output(self, access: AccessContext, analysis_id: str) -> Optional[AnalysisOutput]:
        return self._outputs.get((access.owner_id, access.scan_id, analysis_id))

    def list_executions_for_scan(self, access: AccessContext) -> Tuple[ExecutionMetadata, ...]:
        return tuple(
            meta
            for (oid, sid, _), meta in self._executions.items()
            if oid == access.owner_id and sid == access.scan_id
        )
