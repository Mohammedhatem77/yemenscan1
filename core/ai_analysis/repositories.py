"""
Abstract Repository Protocols for YemScan ISAE (Phase 3 — Section 14, ADR-002).

Design guarantees:
- Pure Python `typing.Protocol` interfaces with ZERO SQLAlchemy, psycopg2, DB3 ORM,
  or PostgreSQL dependencies.
- Every repository method requires an explicit `AccessContext(owner_id, scan_id)` so
  authorization NEVER relies on `analysis_id` alone (enforces Owner -> Scan isolation).
- Concrete PostgreSQL / DB3 implementations belong strictly to Phase 11.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional, Protocol, Tuple, runtime_checkable

from pydantic import Field, field_validator

from core.ai_analysis.contracts.base import (
    SHA256_HEX_PATTERN,
    StrictImmutableModel,
    reject_bool_as_int,
    require_non_blank_str,
)
from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import AnalysisInput
from core.ai_analysis.contracts.lifecycle import AnalysisOutput, ExecutionMetadata
from core.ai_analysis.snapshot import DeepImmutableSnapshot


class AccessContext(StrictImmutableModel):
    """
    Mandatory tenant/scan authorization scope passed into every Repository Protocol method.
    Prevents cross-owner or cross-scan lookup by `analysis_id` alone.
    """

    owner_id: int = Field(..., gt=0)
    scan_id: str = Field(..., min_length=2, max_length=128)

    @field_validator("owner_id", mode="before")
    @classmethod
    def _strict_owner(cls, v):
        return reject_bool_as_int(v)

    @field_validator("scan_id")
    @classmethod
    def _non_blank_scan_id(cls, v: str) -> str:
        return require_non_blank_str(v, "scan_id")


class BatchCheckpointRecord(StrictImmutableModel):
    """Typed immutable checkpoint contract for resumable batch execution (Phase 9/11 consumer)."""

    checkpoint_id: str = Field(..., min_length=2, max_length=128)
    analysis_id: str = Field(..., min_length=2, max_length=128)
    scan_id: str = Field(..., min_length=2, max_length=128)
    owner_id: int = Field(..., gt=0)
    batch_index: int = Field(..., ge=0)
    unit_keys: Tuple[str, ...] = Field(..., min_length=1)
    input_fingerprint: str = Field(..., pattern=SHA256_HEX_PATTERN)
    checkpoint_hash: str = Field(..., pattern=SHA256_HEX_PATTERN)
    status: Literal["saved", "invalidated", "superseded"] = "saved"
    created_at: datetime

    @field_validator("owner_id", "batch_index", mode="before")
    @classmethod
    def _strict_ints(cls, v):
        return reject_bool_as_int(v)

    @field_validator("checkpoint_id", "analysis_id", "scan_id")
    @classmethod
    def _non_blank_ids(cls, v: str) -> str:
        return require_non_blank_str(v, "checkpoint identifier")


@runtime_checkable
class AuthorizedScanDataRepository(Protocol):
    """Read-only repository returning owner- and scan-scoped AnalysisInput / DeepImmutableSnapshot."""

    def get_analysis_input(self, access: AccessContext, *, analysis_id: str) -> AnalysisInput:
        """Loads authorized internal AnalysisInput for the given owner + scan scope."""
        ...

    def get_immutable_snapshot(self, access: AccessContext, *, analysis_id: str) -> DeepImmutableSnapshot:
        """Loads a verified DeepImmutableSnapshot for the given owner + scan scope."""
        ...


@runtime_checkable
class EvidenceSnapshotRepository(Protocol):
    """Scoped persistence protocol for internal EvidenceRecord snapshots."""

    def save_evidence_records(self, access: AccessContext, records: Tuple[EvidenceRecord, ...]) -> None:
        """Persists EvidenceRecord items strictly within `access` owner + scan scope."""
        ...

    def list_evidence_records(self, access: AccessContext) -> Tuple[EvidenceRecord, ...]:
        """Lists all EvidenceRecord items belonging to `access` owner + scan scope."""
        ...

    def get_evidence_by_id(self, access: AccessContext, evidence_id: str) -> Optional[EvidenceRecord]:
        """Retrieves one EvidenceRecord by ID strictly within `access` owner + scan scope."""
        ...


@runtime_checkable
class AnalysisRecordRepository(Protocol):
    """Scoped persistence protocol for ExecutionMetadata and finalized AnalysisOutput."""

    def create_execution(self, access: AccessContext, metadata: ExecutionMetadata) -> None:
        """Creates a new execution record bound to `access` (owner_id + scan_id)."""
        ...

    def get_execution(self, access: AccessContext, analysis_id: str) -> Optional[ExecutionMetadata]:
        """Fetches ExecutionMetadata scoped by `access` — NEVER by analysis_id alone."""
        ...

    def transition_execution(
        self,
        access: AccessContext,
        analysis_id: str,
        next_metadata: ExecutionMetadata,
    ) -> None:
        """Transitions an existing execution record after lifecycle state validation."""
        ...

    def save_analysis_output(self, access: AccessContext, output: AnalysisOutput) -> None:
        """Persists finalized AnalysisOutput strictly within `access` scope."""
        ...

    def get_analysis_output(self, access: AccessContext, analysis_id: str) -> Optional[AnalysisOutput]:
        """Retrieves finalized AnalysisOutput scoped by `access` — NEVER by analysis_id alone."""
        ...

    def list_executions_for_scan(self, access: AccessContext) -> Tuple[ExecutionMetadata, ...]:
        """Lists all executions for a scan within `access` owner scope."""
        ...


@runtime_checkable
class BatchCheckpointRepository(Protocol):
    """Scoped persistence protocol for resumable batch execution checkpoints."""

    def save_checkpoint(self, access: AccessContext, checkpoint: BatchCheckpointRecord) -> None:
        """Saves a batch checkpoint strictly bound to `access` (owner_id + scan_id)."""
        ...

    def list_checkpoints(self, access: AccessContext, analysis_id: str) -> Tuple[BatchCheckpointRecord, ...]:
        """Lists checkpoints for `analysis_id` strictly within `access` scope."""
        ...

    def invalidate_checkpoints(self, access: AccessContext, analysis_id: str, *, reason: str) -> int:
        """Invalidates all active checkpoints for `analysis_id` within `access` scope and returns count."""
        ...
