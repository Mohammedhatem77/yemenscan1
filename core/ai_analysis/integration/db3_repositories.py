"""
Atomic PostgreSQL DB3 Revision 2 Repositories (Phase 11 — Sections 4, 6, 9, 10).

Design Guarantees:
- Implements ALL Phase 3 Repository Protocols (`AuthorizedScanDataRepository`,
  `EvidenceSnapshotRepository`, `AnalysisRecordRepository`, `BatchCheckpointRepository`)
  plus durable `DB3RepairBudgetRepository`, `DB3HumanReviewRepository`, and atomic
  `DB3AttestationNonceStore`.
- Enforces `AccessContext(owner_id, scan_id)` ownership isolation in EVERY SQL query via
  `JOIN scan_jobs ON scan_jobs.id = ... AND scan_jobs.user_id == access.owner_id`.
  Admins receive ZERO cross-user data access exemptions.
- Enforces atomic duplicate active-run prevention using PostgreSQL partial unique index
  `uq_ai_analyses_active_run` -> raises `ActiveAnalysisConflictError(active_analysis_id=...)`
  for HTTP 409 Conflict handling while preserving full historical analyses.
- Enforces atomic worker claim (`claim_execution_for_worker`) to handle Celery `at-least-once`
  redelivery cleanly without duplicate concurrent execution.
- Enforces `ADR-007` storage guard (`DataProtectionStorageGuard`) before persisting any payload.
- NEVER modifies scan findings, assets, or authoritative enrichment facts.
"""

from __future__ import annotations

import hmac
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional, Sequence, Tuple

from sqlalchemy import create_engine, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from core.ai_analysis.contracts.evidence import EvidenceRecord
from core.ai_analysis.contracts.inputs import AnalysisInput, VersionManifest
from core.ai_analysis.contracts.lifecycle import AnalysisOutput, ExecutionMetadata
from core.ai_analysis.contracts.provider import ModelConfig
from core.ai_analysis.enums import CoverageStatus, ExecutionStatus, ValidationDecision
from core.ai_analysis.exceptions import (
    ContractViolationError,
    CrossTenantViolationError,
    ISAEError,
    LifecycleTransitionError,
    PrivacyAttestationError,
    RepositoryAccessError,
)
from core.ai_analysis.integration.data_protection import DataProtectionStorageGuard
from core.ai_analysis.integration.input_builder import DB3AnalysisInputBuilder, parse_scan_uuid
from core.ai_analysis.lifecycle import TERMINAL_STATUSES, assert_valid_transition
from core.ai_analysis.privacy.attestation import AttestationNonceStore
from core.ai_analysis.repositories import (
    AccessContext,
    AnalysisRecordRepository,
    AuthorizedScanDataRepository,
    BatchCheckpointRecord,
    BatchCheckpointRepository,
    EvidenceSnapshotRepository,
)
from core.ai_analysis.serialization import sha256_canonical
from core.ai_analysis.snapshot import DeepImmutableSnapshot
from core.ai_analysis.validation.contracts import (
    DEFAULT_MAX_ANALYSIS_REPAIR_ATTEMPTS,
    HumanReviewDecisionRecord,
    MAX_REPAIR_ATTEMPTS,
    VALIDATION_POLICY_VERSION,
)
from models.target_schema import (
    TargetAIAnalysis,
    TargetAIAnalysisCheckpoint,
    TargetAIAnalysisRepairBudget,
    TargetAIHumanReview,
    TargetPrivacyAttestationUse,
    TargetScanJob,
)

ACTIVE_DB_STATUSES = ("pending", "preparing", "analyzing", "validating")
DEFAULT_WORKER_LEASE_TTL_SECONDS: int = 1200
DEFAULT_PENDING_DISPATCH_TIMEOUT_SECONDS: int = 60


class WorkerLeaseLostError(RepositoryAccessError):
    """Raised when a stale worker's lease was reclaimed by another worker (fencing protection)."""


class ActiveAnalysisConflictError(ISAEError):
    """Raised when `uq_ai_analyses_active_run` blocks a duplicate/concurrent active run (maps to HTTP 409)."""

    def __init__(self, message: str, *, active_analysis_id: Optional[str] = None) -> None:
        super().__init__(message)
        self.active_analysis_id = active_analysis_id


def compute_effective_config_hash(
    *,
    versions: VersionManifest,
    model_config: ModelConfig,
    validation_policy_version: str = VALIDATION_POLICY_VERSION,
    execution_environment: str = "isolated_dev_test",
) -> str:
    """
    Canonical SHA-256 over ALL effective versions, policies, model parameters, and environment
    governing an analysis run (Phase 11 — Section 6).
    """
    return sha256_canonical(
        {
            "versions": versions.model_dump(mode="json"),
            "model_config": model_config.model_dump(mode="json"),
            "validation_policy_version": validation_policy_version,
            "execution_environment": execution_environment,
        }
    )


def _parse_analysis_uuid(analysis_id: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(analysis_id))
    except (ValueError, TypeError) as exc:
        raise RepositoryAccessError(f"Invalid DB3 analysis UUID: {analysis_id!r}") from exc


def _verify_owned_scan(db: Session, access: AccessContext) -> TargetScanJob:
    scan_uuid = parse_scan_uuid(access.scan_id)
    scan_row = db.query(TargetScanJob).filter(TargetScanJob.id == scan_uuid).first()
    if scan_row is None:
        raise RepositoryAccessError(f"SCAN_NOT_FOUND: scan_job {access.scan_id!r} does not exist.")
    if scan_row.user_id != access.owner_id:
        raise CrossTenantViolationError(
            "CROSS_TENANT_ACCESS_DENIED: User is not the owner of this scan_job (admins are not exempt)."
        )
    return scan_row


def _row_to_execution_metadata(row: TargetAIAnalysis) -> ExecutionMetadata:
    ver_dict = row.versions_manifest if isinstance(row.versions_manifest, dict) else {}
    versions = VersionManifest(**ver_dict)
    return ExecutionMetadata(
        analysis_id=str(row.id),
        scan_id=str(row.scan_id),
        provider_name=row.provider_name,
        model_name=row.model_name,
        versions=versions,
        input_fingerprint=row.input_fingerprint,
        content_hash=row.content_hash,
        status=ExecutionStatus(row.status),
        validation_status=ValidationDecision(row.validation_status),
        coverage_status=CoverageStatus(row.coverage_status),
        publishable=bool(row.publishable),
        created_at=row.created_at,
        started_at=row.started_at,
        completed_at=row.completed_at,
    )


class DB3AuthorizedScanDataRepository(AuthorizedScanDataRepository):
    """Owner- and scan-scoped read-only DB3 repository implementing `AuthorizedScanDataRepository`."""

    def __init__(self, session: Session) -> None:
        self._db = session
        self._builder = DB3AnalysisInputBuilder(session)

    def get_analysis_input(self, access: AccessContext, *, analysis_id: str) -> AnalysisInput:
        inp, _ = self._builder.build_input_and_pseudonymizer(access=access, analysis_id=analysis_id)
        return inp

    def get_immutable_snapshot(self, access: AccessContext, *, analysis_id: str) -> DeepImmutableSnapshot:
        snap, _ = self._builder.build_snapshot(access=access, analysis_id=analysis_id)
        return snap


class DB3EvidenceSnapshotRepository(EvidenceSnapshotRepository):
    """Owner- and scan-scoped DB3 read-only evidence view implementing `EvidenceSnapshotRepository`."""

    def __init__(self, session: Session) -> None:
        self._db = session
        self._builder = DB3AnalysisInputBuilder(session)

    def save_evidence_records(self, access: AccessContext, records: Tuple[EvidenceRecord, ...]) -> None:
        # DB3 scan evidence is authoritative from the scanning pipeline and NEVER mutated by ISAE!
        _verify_owned_scan(self._db, access)
        for rec in records:
            if rec.scan_id != access.scan_id:
                raise CrossTenantViolationError("EvidenceRecord scan_id does not match AccessContext.")

    def list_evidence_records(self, access: AccessContext) -> Tuple[EvidenceRecord, ...]:
        inp, _ = self._builder.build_input_and_pseudonymizer(
            access=access,
            analysis_id=f"ev-read-{access.scan_id}",
        )
        return inp.evidence_records

    def get_evidence_by_id(self, access: AccessContext, evidence_id: str) -> Optional[EvidenceRecord]:
        for rec in self.list_evidence_records(access):
            if rec.evidence_id == evidence_id:
                return rec
        return None


class DB3AnalysisRecordRepository(AnalysisRecordRepository):
    """
    Transactional, owner-isolated DB3 Revision 2 repository for `ai_analyses`.
    Handles atomic active-run deduplication (`uq_ai_analyses_active_run` -> HTTP 409),
    worker claim idempotency (`at-least-once`), cancellation flags, and `ADR-007` storage guards.
    """

    def __init__(
        self,
        session: Session,
        *,
        protection_guard: DataProtectionStorageGuard,
        data_origin: str = "synthetic_test",
        execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"] = "isolated_dev_test",
    ) -> None:
        self._db = session
        self._guard = protection_guard
        self._data_origin = data_origin
        self._env = execution_environment

    def _get_owned_row(
        self,
        access: AccessContext,
        analysis_id: str,
        *,
        for_update: bool = False,
    ) -> Optional[TargetAIAnalysis]:
        scan_uuid = parse_scan_uuid(access.scan_id)
        an_uuid = _parse_analysis_uuid(analysis_id)
        q = (
            self._db.query(TargetAIAnalysis)
            .join(TargetScanJob, TargetAIAnalysis.scan_id == TargetScanJob.id)
            .filter(
                TargetAIAnalysis.id == an_uuid,
                TargetAIAnalysis.scan_id == scan_uuid,
                TargetScanJob.user_id == access.owner_id,
            )
        )
        if for_update:
            q = q.with_for_update()
        return q.first()

    def create_execution(
        self,
        access: AccessContext,
        metadata: ExecutionMetadata,
        *,
        effective_config_hash: Optional[str] = None,
        celery_task_id: Optional[str] = None,
    ) -> None:
        """
        Atomically inserts a new `ai_analyses` row.
        Raises `ActiveAnalysisConflictError` (HTTP 409) if an active run for the exact same
        `(scan_id, input_fingerprint, provider_name, model_name, effective_config_hash)` already exists!
        """
        _verify_owned_scan(self._db, access)
        if metadata.scan_id != access.scan_id:
            raise CrossTenantViolationError("ExecutionMetadata.scan_id does not match AccessContext.")
        if metadata.publishable:
            raise ContractViolationError("New analysis execution MUST start with publishable=False.")

        an_uuid = _parse_analysis_uuid(metadata.analysis_id)
        scan_uuid = parse_scan_uuid(access.scan_id)
        cfg_hash = effective_config_hash or sha256_canonical(metadata.versions.model_dump(mode="json"))

        row = TargetAIAnalysis(
            id=an_uuid,
            scan_id=scan_uuid,
            provider_name=metadata.provider_name,
            model_name=metadata.model_name,
            input_fingerprint=metadata.input_fingerprint,
            effective_config_hash=cfg_hash,
            content_hash=metadata.content_hash,
            status=metadata.status.value,
            validation_status=metadata.validation_status.value,
            coverage_status=metadata.coverage_status.value,
            publishable=False,
            repair_attempts_used=0,
            versions_manifest=metadata.versions.model_dump(mode="json"),
            celery_task_id=celery_task_id,
            cancel_requested=False,
            created_at=metadata.created_at,
            started_at=metadata.started_at,
            completed_at=metadata.completed_at,
        )
        try:
            with self._db.begin_nested():
                self._db.add(row)
                self._db.flush()
        except IntegrityError as exc:
            err_text = str(exc).lower()
            if "uq_ai_analyses_active_run" in err_text or "unique" in err_text:
                existing = (
                    self._db.query(TargetAIAnalysis.id)
                    .filter(
                        TargetAIAnalysis.scan_id == scan_uuid,
                        TargetAIAnalysis.input_fingerprint == metadata.input_fingerprint,
                        TargetAIAnalysis.provider_name == metadata.provider_name,
                        TargetAIAnalysis.model_name == metadata.model_name,
                        TargetAIAnalysis.effective_config_hash == cfg_hash,
                        TargetAIAnalysis.status.in_(ACTIVE_DB_STATUSES),
                    )
                    .first()
                )
                active_id = str(existing[0]) if existing else None
                raise ActiveAnalysisConflictError(
                    "ACTIVE_ANALYSIS_CONFLICT: An active analysis run for this scan and configuration already exists.",
                    active_analysis_id=active_id,
                ) from exc
            raise

    def get_execution(self, access: AccessContext, analysis_id: str) -> Optional[ExecutionMetadata]:
        row = self._get_owned_row(access, analysis_id)
        return _row_to_execution_metadata(row) if row is not None else None

    def get_row_details(self, access: AccessContext, analysis_id: str) -> Optional[Dict[str, Any]]:
        """Returns safe, owner-scoped execution metadata summary (NEVER raw AI responses or unapproved drafts)."""
        row = self._get_owned_row(access, analysis_id)
        if row is None:
            return None
        return {
            "analysis_id": str(row.id),
            "scan_id": str(row.scan_id),
            "provider_name": row.provider_name,
            "model_name": row.model_name,
            "input_fingerprint": row.input_fingerprint,
            "effective_config_hash": row.effective_config_hash,
            "content_hash": row.content_hash,
            "status": row.status,
            "validation_status": row.validation_status,
            "coverage_status": row.coverage_status,
            "publishable": bool(row.publishable),
            "repair_attempts_used": int(row.repair_attempts_used),
            "versions_manifest": row.versions_manifest,
            "celery_task_id": row.celery_task_id,
            "worker_claim_id": row.worker_claim_id,
            "lease_expires_at": row.lease_expires_at.isoformat() if row.lease_expires_at else None,
            "cancel_requested": bool(row.cancel_requested),
            "error_message": row.error_message,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "started_at": row.started_at.isoformat() if row.started_at else None,
            "completed_at": row.completed_at.isoformat() if row.completed_at else None,
            "cancelled_at": row.cancelled_at.isoformat() if row.cancelled_at else None,
        }

    def set_celery_task_id(self, access: AccessContext, analysis_id: str, celery_task_id: str) -> None:
        row = self._get_owned_row(access, analysis_id, for_update=True)
        if row is None:
            raise RepositoryAccessError("Cannot attach celery_task_id: analysis not found in authorized scope.")
        row.celery_task_id = celery_task_id
        self._db.flush()

    def claim_execution_for_worker(
        self,
        access: AccessContext,
        analysis_id: str,
        *,
        worker_task_id: Optional[str] = None,
        worker_claim_id: Optional[str] = None,
        lease_ttl_seconds: int = DEFAULT_WORKER_LEASE_TTL_SECONDS,
        allow_expired_lease_reclaim: bool = True,
        now: Optional[datetime] = None,
    ) -> Tuple[Literal["claimed", "reclaimed", "already_terminal", "already_running", "cancelled", "not_found"], Optional[ExecutionMetadata]]:
        """
        Atomic `SELECT ... FOR UPDATE` claim with worker lease & fencing token:
        - `pending` (and not `cancel_requested`) -> transitions `pending -> preparing`, binds
          `worker_claim_id` & `lease_expires_at`, returns `"claimed"`.
        - `pending`/active with `cancel_requested=True` -> transitions to `cancelled`, clears lease, returns `"cancelled"`.
        - `preparing`/`analyzing`/`validating` with UNEXPIRED lease -> returns `"already_running"` (prevents dual execution!).
        - `preparing`/`analyzing`/`validating` with EXPIRED lease (`lease_expires_at <= now`) and
          `allow_expired_lease_reclaim=True` -> atomically reclaims the crashed worker's orphaned run
          with a fresh fencing token `worker_claim_id`, resets status to `preparing`, and returns `"reclaimed"`.
        - Terminal (`completed`/`failed`/`rejected`/`cancelled`) -> returns `"already_terminal"` (idempotent no-op).
        """
        row = self._get_owned_row(access, analysis_id, for_update=True)
        if row is None:
            return "not_found", None

        cur_status = ExecutionStatus(row.status)
        if cur_status in TERMINAL_STATUSES:
            return "already_terminal", _row_to_execution_metadata(row)

        ts = now if now is not None else datetime.now(timezone.utc)
        if row.cancel_requested:
            assert_valid_transition(cur_status, ExecutionStatus.CANCELLED)
            row.status = ExecutionStatus.CANCELLED.value
            row.publishable = False
            row.cancelled_at = ts
            row.lease_expires_at = None
            self._db.flush()
            return "cancelled", _row_to_execution_metadata(row)

        claim_tok = worker_claim_id or f"claim-{uuid.uuid4().hex}"
        lease_exp = ts + timedelta(seconds=max(1, int(lease_ttl_seconds)))

        if cur_status != ExecutionStatus.PENDING:
            if (
                allow_expired_lease_reclaim
                and row.lease_expires_at is not None
                and row.lease_expires_at <= ts
            ):
                # Crashed worker lease expired -> atomic reclaim with new fencing token!
                row.status = ExecutionStatus.PREPARING.value
                row.publishable = False
                row.worker_claim_id = claim_tok
                row.lease_expires_at = lease_exp
                if worker_task_id:
                    row.celery_task_id = worker_task_id
                self._db.flush()
                return "reclaimed", _row_to_execution_metadata(row)
            return "already_running", _row_to_execution_metadata(row)

        assert_valid_transition(ExecutionStatus.PENDING, ExecutionStatus.PREPARING)
        row.status = ExecutionStatus.PREPARING.value
        row.started_at = row.started_at or ts
        row.worker_claim_id = claim_tok
        row.lease_expires_at = lease_exp
        if worker_task_id:
            row.celery_task_id = worker_task_id
        self._db.flush()
        return "claimed", _row_to_execution_metadata(row)

    def transition_execution(
        self,
        access: AccessContext,
        analysis_id: str,
        next_metadata: ExecutionMetadata,
        *,
        error_message: Optional[str] = None,
        repair_attempts_used: Optional[int] = None,
        expected_worker_claim_id: Optional[str] = None,
        renew_lease_ttl_seconds: Optional[int] = None,
        now: Optional[datetime] = None,
    ) -> None:
        row = self._get_owned_row(access, analysis_id, for_update=True)
        if row is None:
            raise RepositoryAccessError("Cannot transition execution: analysis not found in authorized scope.")
        if expected_worker_claim_id is not None and row.worker_claim_id != expected_worker_claim_id:
            raise WorkerLeaseLostError(
                "WORKER_LEASE_LOST: Execution ownership changed after lease expiry; aborting stale worker transition."
            )
        cur_status = ExecutionStatus(row.status)
        if next_metadata.status != cur_status:
            assert_valid_transition(cur_status, next_metadata.status)

        ts = now if now is not None else datetime.now(timezone.utc)
        row.status = next_metadata.status.value
        row.validation_status = next_metadata.validation_status.value
        row.coverage_status = next_metadata.coverage_status.value
        row.publishable = bool(next_metadata.publishable)
        row.content_hash = next_metadata.content_hash
        row.started_at = next_metadata.started_at or row.started_at
        row.completed_at = next_metadata.completed_at or row.completed_at
        if next_metadata.status == ExecutionStatus.CANCELLED and row.cancelled_at is None:
            row.cancelled_at = ts
        if next_metadata.status in TERMINAL_STATUSES:
            row.lease_expires_at = None
        elif renew_lease_ttl_seconds is not None:
            row.lease_expires_at = ts + timedelta(seconds=max(1, int(renew_lease_ttl_seconds)))
        if error_message is not None:
            row.error_message = error_message[:1000]
        if repair_attempts_used is not None:
            row.repair_attempts_used = min(MAX_REPAIR_ATTEMPTS, max(0, int(repair_attempts_used)))
        self._db.flush()

    def recover_stale_active_runs(
        self,
        *,
        pending_dispatch_timeout_seconds: int = DEFAULT_PENDING_DISPATCH_TIMEOUT_SECONDS,
        now: Optional[datetime] = None,
    ) -> Dict[str, Tuple[str, ...]]:
        """
        Deterministically recovers stranded active runs without external orchestration:
        1. `pending` rows with `celery_task_id IS NULL` older than `pending_dispatch_timeout_seconds`
           (web process crashed after commit and before broker dispatch) -> transitioned to `failed`.
        2. `preparing`/`analyzing`/`validating` rows with expired worker lease (`lease_expires_at <= now`)
           (worker crashed without redelivery) -> transitioned to `failed`.
        Uses `FOR UPDATE SKIP LOCKED` so live workers are never blocked.
        """
        ts = now if now is not None else datetime.now(timezone.utc)
        pending_cutoff = ts - timedelta(seconds=max(1, int(pending_dispatch_timeout_seconds)))

        stale_pending_rows = (
            self._db.query(TargetAIAnalysis)
            .filter(
                TargetAIAnalysis.status == ExecutionStatus.PENDING.value,
                TargetAIAnalysis.celery_task_id.is_(None),
                TargetAIAnalysis.created_at <= pending_cutoff,
            )
            .with_for_update(skip_locked=True)
            .all()
        )
        recovered_pending: List[str] = []
        for row in stale_pending_rows:
            assert_valid_transition(ExecutionStatus.PENDING, ExecutionStatus.FAILED)
            row.status = ExecutionStatus.FAILED.value
            row.publishable = False
            row.lease_expires_at = None
            row.error_message = "DISPATCH_TIMEOUT_OR_APP_CRASH"
            recovered_pending.append(str(row.id))

        expired_lease_rows = (
            self._db.query(TargetAIAnalysis)
            .filter(
                TargetAIAnalysis.status.in_(
                    (
                        ExecutionStatus.PREPARING.value,
                        ExecutionStatus.ANALYZING.value,
                        ExecutionStatus.VALIDATING.value,
                    )
                ),
                TargetAIAnalysis.lease_expires_at.isnot(None),
                TargetAIAnalysis.lease_expires_at <= ts,
            )
            .with_for_update(skip_locked=True)
            .all()
        )
        recovered_expired: List[str] = []
        for row in expired_lease_rows:
            cur = ExecutionStatus(row.status)
            assert_valid_transition(cur, ExecutionStatus.FAILED)
            row.status = ExecutionStatus.FAILED.value
            row.publishable = False
            row.lease_expires_at = None
            row.error_message = "WORKER_LEASE_EXPIRED"
            recovered_expired.append(str(row.id))

        self._db.flush()
        return {
            "recovered_stale_pending": tuple(recovered_pending),
            "recovered_expired_lease": tuple(recovered_expired),
        }

    def request_cancellation(self, access: AccessContext, analysis_id: str) -> Tuple[str, ExecutionMetadata]:
        """Requests cancellation atomically; terminates `pending` immediately or flags active runs."""
        row = self._get_owned_row(access, analysis_id, for_update=True)
        if row is None:
            raise RepositoryAccessError("ANALYSIS_NOT_FOUND: Analysis does not exist in authorized owner/scan scope.")
        cur_status = ExecutionStatus(row.status)
        if cur_status in TERMINAL_STATUSES:
            return "already_terminal", _row_to_execution_metadata(row)

        row.cancel_requested = True
        if cur_status == ExecutionStatus.PENDING:
            assert_valid_transition(cur_status, ExecutionStatus.CANCELLED)
            row.status = ExecutionStatus.CANCELLED.value
            row.publishable = False
            row.cancelled_at = datetime.now(timezone.utc)
            self._db.flush()
            return "cancelled", _row_to_execution_metadata(row)

        self._db.flush()
        return "cancel_requested", _row_to_execution_metadata(row)

    def is_cancel_requested(self, access: AccessContext, analysis_id: str) -> bool:
        row = self._get_owned_row(access, analysis_id)
        if row is None:
            return True
        return bool(row.cancel_requested) or row.status == ExecutionStatus.CANCELLED.value

    def save_analysis_output(
        self,
        access: AccessContext,
        output: AnalysisOutput,
        *,
        reference_snapshot: Optional[Dict[str, Any]] = None,
        binding_proof_dict: Optional[Dict[str, Any]] = None,
        expected_worker_claim_id: Optional[str] = None,
    ) -> Literal["saved", "cancelled"]:
        """
        Persists finalized `AnalysisOutput`, `ValidationReport`, and optional `reference_snapshot`
        strictly through `DataProtectionStorageGuard` (ADR-007 fail-closed for real data!).
        Enforces BOTH worker lease fencing (`expected_worker_claim_id`) AND atomic mid-execution
        cancellation (`row.cancel_requested` -> refuses `completed`/`publishable=True`).
        """
        meta = output.execution_metadata
        if meta.scan_id != access.scan_id:
            raise CrossTenantViolationError("AnalysisOutput scan_id does not match AccessContext.")
        row = self._get_owned_row(access, meta.analysis_id, for_update=True)
        if row is None:
            raise RepositoryAccessError("Cannot save AnalysisOutput: analysis not found in authorized scope.")
        if expected_worker_claim_id is not None and row.worker_claim_id != expected_worker_claim_id:
            raise WorkerLeaseLostError(
                "WORKER_LEASE_LOST: Refusing to save output from stale worker after lease reclaim."
            )

        # Atomic mid-execution cancellation check: NEVER promote a cancelled run to completed/publishable!
        cur_status = ExecutionStatus(row.status)
        if row.cancel_requested or cur_status == ExecutionStatus.CANCELLED:
            if cur_status != ExecutionStatus.CANCELLED:
                assert_valid_transition(cur_status, ExecutionStatus.CANCELLED)
                row.status = ExecutionStatus.CANCELLED.value
            row.publishable = False
            row.lease_expires_at = None
            row.cancelled_at = row.cancelled_at or datetime.now(timezone.utc)
            self._db.flush()
            return "cancelled"

        # Enforce ADR-007 centralized data protection guard BEFORE writing sensitive artifacts!
        result_env = self._guard.prepare_for_storage(
            artifact_kind="analysis_result",
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=meta.analysis_id,
            payload=output.model_dump(mode="json"),
            data_origin=self._data_origin,
            execution_environment=self._env,
        )
        ref_payload_for_db = None
        ref_env_meta = None
        if reference_snapshot is not None:
            ref_env = self._guard.prepare_for_storage(
                artifact_kind="reference_snapshot",
                owner_id=access.owner_id,
                scan_id=access.scan_id,
                analysis_id=meta.analysis_id,
                payload=reference_snapshot,
                data_origin=self._data_origin,
                execution_environment=self._env,
            )
            ref_payload_for_db = ref_env.payload_for_db
            ref_env_meta = ref_env.envelope_metadata

        val_artifact_raw = {
            "validation_report": output.validation_report.model_dump(mode="json"),
            "coverage_details": output.coverage_details.model_dump(mode="json"),
            "binding_proof": binding_proof_dict,
        }
        val_env = self._guard.prepare_for_storage(
            artifact_kind="validation_artifact",
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=meta.analysis_id,
            payload=val_artifact_raw,
            data_origin=self._data_origin,
            execution_environment=self._env,
        )

        if meta.status != cur_status:
            assert_valid_transition(cur_status, meta.status)

        row.status = meta.status.value
        row.validation_status = meta.validation_status.value
        row.coverage_status = meta.coverage_status.value
        row.publishable = bool(meta.publishable)
        row.content_hash = meta.content_hash
        row.repair_attempts_used = min(MAX_REPAIR_ATTEMPTS, output.validation_report.repair_attempts_used)
        row.analysis_result = result_env.payload_for_db
        row.validation_report = val_env.payload_for_db
        if ref_payload_for_db is not None:
            row.reference_snapshot = ref_payload_for_db
        row.data_protection_envelope = {
            "analysis_result": result_env.envelope_metadata,
            "validation_artifact": val_env.envelope_metadata,
            "reference_snapshot": ref_env_meta,
            "production_protected": result_env.production_protected,
        }
        row.completed_at = meta.completed_at or row.completed_at
        row.lease_expires_at = None
        self._db.flush()
        return "saved"

    def get_analysis_output(self, access: AccessContext, analysis_id: str) -> Optional[AnalysisOutput]:
        row = self._get_owned_row(access, analysis_id)
        if row is None or row.analysis_result is None:
            return None
        env_meta = (
            row.data_protection_envelope.get("analysis_result")
            if isinstance(row.data_protection_envelope, dict)
            else None
        )
        restored = self._guard.restore_from_storage(
            artifact_kind="analysis_result",
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=analysis_id,
            stored_payload=row.analysis_result,
            envelope_metadata=env_meta,
        )
        if restored is None:
            return None
        return AnalysisOutput.model_validate(restored)

    def get_binding_proof_dict(self, access: AccessContext, analysis_id: str) -> Optional[Dict[str, Any]]:
        row = self._get_owned_row(access, analysis_id)
        if row is None or not isinstance(row.validation_report, dict):
            return None
        env_meta = (
            row.data_protection_envelope.get("validation_artifact")
            if isinstance(row.data_protection_envelope, dict)
            else None
        )
        restored = self._guard.restore_from_storage(
            artifact_kind="validation_artifact",
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=analysis_id,
            stored_payload=row.validation_report,
            envelope_metadata=env_meta,
        )
        if isinstance(restored, dict) and isinstance(restored.get("binding_proof"), dict):
            return restored["binding_proof"]
        return None

    def list_executions_for_scan(self, access: AccessContext) -> Tuple[ExecutionMetadata, ...]:
        _verify_owned_scan(self._db, access)
        scan_uuid = parse_scan_uuid(access.scan_id)
        rows = (
            self._db.query(TargetAIAnalysis)
            .join(TargetScanJob, TargetAIAnalysis.scan_id == TargetScanJob.id)
            .filter(
                TargetAIAnalysis.scan_id == scan_uuid,
                TargetScanJob.user_id == access.owner_id,
            )
            .order_by(TargetAIAnalysis.created_at.desc())
            .all()
        )
        return tuple(_row_to_execution_metadata(r) for r in rows)


class DB3BatchCheckpointRepository(BatchCheckpointRepository):
    """
    Owner-isolated, version-bound DB3 checkpoint repository (Phase 11 — Section 9).
    Binds EVERY checkpoint to all 9 required invariants (`owner`, `scan`, `analysis`, `batch`,
    `input_fingerprint`, `snapshot_digest`, `context_versions_hash`, `provider_config_hash`,
    `validation_policy_version`) + `pseudonymizer_context_digest`.
    NEVER persists `PseudonymizationMap` or HMAC keys!
    """

    def __init__(
        self,
        session: Session,
        *,
        protection_guard: DataProtectionStorageGuard,
        data_origin: str = "synthetic_test",
        execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"] = "isolated_dev_test",
    ) -> None:
        self._db = session
        self._guard = protection_guard
        self._data_origin = data_origin
        self._env = execution_environment

    def save_checkpoint(
        self,
        access: AccessContext,
        checkpoint: BatchCheckpointRecord,
        *,
        batch_id: str = "batch_0001",
        snapshot_digest: Optional[str] = None,
        context_versions_hash: Optional[str] = None,
        provider_config_hash: Optional[str] = None,
        validation_policy_version: str = VALIDATION_POLICY_VERSION,
        pseudonymizer_context_digest: Optional[str] = None,
        batch_payload: Optional[Dict[str, Any]] = None,
    ) -> None:
        if checkpoint.owner_id != access.owner_id or checkpoint.scan_id != access.scan_id:
            raise CrossTenantViolationError("Checkpoint scope does not match AccessContext(owner_id, scan_id).")
        _verify_owned_scan(self._db, access)

        an_uuid = _parse_analysis_uuid(checkpoint.analysis_id)
        scan_uuid = parse_scan_uuid(access.scan_id)

        stored_payload = None
        env_meta = None
        if batch_payload is not None:
            env = self._guard.prepare_for_storage(
                artifact_kind="batch_checkpoint",
                owner_id=access.owner_id,
                scan_id=access.scan_id,
                analysis_id=checkpoint.analysis_id,
                payload=batch_payload,
                data_origin=self._data_origin,
                execution_environment=self._env,
            )
            stored_payload = env.payload_for_db
            env_meta = env.envelope_metadata

        row = TargetAIAnalysisCheckpoint(
            checkpoint_key=checkpoint.checkpoint_id,
            analysis_id=an_uuid,
            scan_id=scan_uuid,
            owner_id=access.owner_id,
            batch_index=checkpoint.batch_index,
            batch_id=batch_id,
            unit_keys=list(checkpoint.unit_keys),
            input_fingerprint=checkpoint.input_fingerprint,
            snapshot_digest=snapshot_digest or checkpoint.checkpoint_hash,
            context_versions_hash=context_versions_hash or checkpoint.checkpoint_hash,
            provider_config_hash=provider_config_hash or checkpoint.checkpoint_hash,
            validation_policy_version=validation_policy_version,
            pseudonymizer_context_digest=pseudonymizer_context_digest or checkpoint.checkpoint_hash,
            checkpoint_hash=checkpoint.checkpoint_hash,
            status=checkpoint.status,
            batch_payload=stored_payload,
            data_protection_envelope=env_meta,
            created_at=checkpoint.created_at,
        )
        self._db.add(row)
        self._db.flush()

    def list_checkpoints(self, access: AccessContext, analysis_id: str) -> Tuple[BatchCheckpointRecord, ...]:
        _verify_owned_scan(self._db, access)
        an_uuid = _parse_analysis_uuid(analysis_id)
        scan_uuid = parse_scan_uuid(access.scan_id)
        rows = (
            self._db.query(TargetAIAnalysisCheckpoint)
            .filter(
                TargetAIAnalysisCheckpoint.analysis_id == an_uuid,
                TargetAIAnalysisCheckpoint.scan_id == scan_uuid,
                TargetAIAnalysisCheckpoint.owner_id == access.owner_id,
            )
            .order_by(TargetAIAnalysisCheckpoint.batch_index.asc(), TargetAIAnalysisCheckpoint.created_at.asc())
            .all()
        )
        return tuple(
            BatchCheckpointRecord(
                checkpoint_id=r.checkpoint_key,
                analysis_id=str(r.analysis_id),
                scan_id=str(r.scan_id),
                owner_id=r.owner_id,
                batch_index=r.batch_index,
                unit_keys=tuple(r.unit_keys),
                input_fingerprint=r.input_fingerprint,
                checkpoint_hash=r.checkpoint_hash,
                status=r.status,  # type: ignore[arg-type]
                created_at=r.created_at,
            )
            for r in rows
        )

    def load_reusable_checkpoint_payload(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        batch_index: int,
        batch_id: str,
        expected_input_fingerprint: str,
        expected_snapshot_digest: str,
        expected_context_versions_hash: str,
        expected_provider_config_hash: str,
        expected_validation_policy_version: str,
        expected_pseudonymizer_context_digest: Optional[str],
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """
        Verifies ALL 9 checkpoint invariants + pseudonymizer context integrity.
        If ANY invariant mismatches OR pseudonymizer context is lost/unavailable (`None`),
        atomically invalidates the affected checkpoint and returns `(None, invalidation_reason)`.
        """
        _verify_owned_scan(self._db, access)
        an_uuid = _parse_analysis_uuid(analysis_id)
        scan_uuid = parse_scan_uuid(access.scan_id)
        row: Optional[TargetAIAnalysisCheckpoint] = (
            self._db.query(TargetAIAnalysisCheckpoint)
            .filter(
                TargetAIAnalysisCheckpoint.analysis_id == an_uuid,
                TargetAIAnalysisCheckpoint.scan_id == scan_uuid,
                TargetAIAnalysisCheckpoint.owner_id == access.owner_id,
                TargetAIAnalysisCheckpoint.batch_index == batch_index,
                TargetAIAnalysisCheckpoint.status == "saved",
            )
            .order_by(TargetAIAnalysisCheckpoint.created_at.desc())
            .with_for_update()
            .first()
        )
        if row is None:
            return None, "NO_SAVED_CHECKPOINT"

        mismatch_reason: Optional[str] = None
        if expected_pseudonymizer_context_digest is None:
            mismatch_reason = "PSEUDONYMIZATION_CONTEXT_LOST_OR_UNVERIFIABLE"
        elif row.batch_id != batch_id:
            mismatch_reason = "CHECKPOINT_BATCH_ID_MISMATCH"
        elif not hmac.compare_digest(row.input_fingerprint, expected_input_fingerprint):
            mismatch_reason = "CHECKPOINT_INPUT_FINGERPRINT_MISMATCH"
        elif not hmac.compare_digest(row.snapshot_digest, expected_snapshot_digest):
            mismatch_reason = "CHECKPOINT_SNAPSHOT_DIGEST_MISMATCH"
        elif not hmac.compare_digest(row.context_versions_hash, expected_context_versions_hash):
            mismatch_reason = "CHECKPOINT_CONTEXT_VERSIONS_MISMATCH"
        elif not hmac.compare_digest(row.provider_config_hash, expected_provider_config_hash):
            mismatch_reason = "CHECKPOINT_PROVIDER_CONFIG_MISMATCH"
        elif row.validation_policy_version != expected_validation_policy_version:
            mismatch_reason = "CHECKPOINT_VALIDATION_POLICY_MISMATCH"
        elif not hmac.compare_digest(row.pseudonymizer_context_digest, expected_pseudonymizer_context_digest):
            mismatch_reason = "CHECKPOINT_PSEUDONYMIZER_CONTEXT_MISMATCH"

        if mismatch_reason is not None:
            row.status = "invalidated"
            row.invalidation_reason = mismatch_reason
            self._db.flush()
            return None, mismatch_reason

        restored = self._guard.restore_from_storage(
            artifact_kind="batch_checkpoint",
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=analysis_id,
            stored_payload=row.batch_payload,
            envelope_metadata=row.data_protection_envelope,
        )
        return restored, None

    def invalidate_checkpoints(self, access: AccessContext, analysis_id: str, *, reason: str) -> int:
        if not reason or not reason.strip():
            raise RepositoryAccessError("Checkpoint invalidation reason must be non-empty.")
        _verify_owned_scan(self._db, access)
        an_uuid = _parse_analysis_uuid(analysis_id)
        scan_uuid = parse_scan_uuid(access.scan_id)
        rows = (
            self._db.query(TargetAIAnalysisCheckpoint)
            .filter(
                TargetAIAnalysisCheckpoint.analysis_id == an_uuid,
                TargetAIAnalysisCheckpoint.scan_id == scan_uuid,
                TargetAIAnalysisCheckpoint.owner_id == access.owner_id,
                TargetAIAnalysisCheckpoint.status == "saved",
            )
            .with_for_update()
            .all()
        )
        for r in rows:
            r.status = "invalidated"
            r.invalidation_reason = reason[:256]
        self._db.flush()
        return len(rows)


class DB3RepairBudgetRepository:
    """
    Durable, atomic PostgreSQL `RepairBudgetLedger` (Phase 11 — Section 9).
    Guarantees worker restarts, task redeliveries, and `batch_id`/`claim_id` renaming can NEVER
    reset the per-subject (`<= 2`) or analysis-wide global repair budget!
    """

    def __init__(self, session: Session, *, max_analysis_attempts: int = DEFAULT_MAX_ANALYSIS_REPAIR_ATTEMPTS) -> None:
        if isinstance(max_analysis_attempts, bool) or not (1 <= max_analysis_attempts <= 50):
            raise ValueError("max_analysis_attempts must be between 1 and 50.")
        self._db = session
        self._max_analysis_attempts = max_analysis_attempts

    def _get_or_create_for_update(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        input_fingerprint: str,
        scope_kind: Literal["analysis_global", "subject_signature", "batch"],
        scope_key: str,
        max_attempts: int,
    ) -> TargetAIAnalysisRepairBudget:
        an_uuid = _parse_analysis_uuid(analysis_id)
        scan_uuid = parse_scan_uuid(access.scan_id)
        stmt = (
            pg_insert(TargetAIAnalysisRepairBudget)
            .values(
                analysis_id=an_uuid,
                scan_id=scan_uuid,
                owner_id=access.owner_id,
                input_fingerprint=input_fingerprint,
                scope_kind=scope_kind,
                scope_key=scope_key,
                attempts_used=0,
                max_attempts=max_attempts,
            )
            .on_conflict_do_nothing(constraint="uq_ai_repair_budgets_scope")
        )
        self._db.execute(stmt)
        row = (
            self._db.query(TargetAIAnalysisRepairBudget)
            .filter(
                TargetAIAnalysisRepairBudget.analysis_id == an_uuid,
                TargetAIAnalysisRepairBudget.scan_id == scan_uuid,
                TargetAIAnalysisRepairBudget.owner_id == access.owner_id,
                TargetAIAnalysisRepairBudget.input_fingerprint == input_fingerprint,
                TargetAIAnalysisRepairBudget.scope_kind == scope_kind,
                TargetAIAnalysisRepairBudget.scope_key == scope_key,
            )
            .with_for_update()
            .one()
        )
        return row

    def try_consume_attempt(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        input_fingerprint: str,
        batch_id: str,
        subject_signature: Tuple[str, ...],
    ) -> Tuple[Optional[int], Optional[str]]:
        """
        Atomically checks and increments per-batch, per-subject-signature, and analysis-global
        repair counters inside the current PostgreSQL transaction.
        """
        _verify_owned_scan(self._db, access)
        sig_key = "|".join(sorted(subject_signature)) if subject_signature else "__empty__"

        global_row = self._get_or_create_for_update(
            access=access,
            analysis_id=analysis_id,
            input_fingerprint=input_fingerprint,
            scope_kind="analysis_global",
            scope_key="__global__",
            max_attempts=self._max_analysis_attempts,
        )
        batch_row = self._get_or_create_for_update(
            access=access,
            analysis_id=analysis_id,
            input_fingerprint=input_fingerprint,
            scope_kind="batch",
            scope_key=batch_id,
            max_attempts=MAX_REPAIR_ATTEMPTS,
        )
        subj_row = self._get_or_create_for_update(
            access=access,
            analysis_id=analysis_id,
            input_fingerprint=input_fingerprint,
            scope_kind="subject_signature",
            scope_key=sig_key,
            max_attempts=MAX_REPAIR_ATTEMPTS,
        )

        eff_used = max(batch_row.attempts_used, subj_row.attempts_used)
        if eff_used >= MAX_REPAIR_ATTEMPTS:
            return None, "REPAIR_ATTEMPT_LIMIT_EXCEEDED"
        if global_row.attempts_used >= global_row.max_attempts:
            return None, "ANALYSIS_GLOBAL_REPAIR_BUDGET_EXCEEDED"

        next_attempt = eff_used + 1
        batch_row.attempts_used = next_attempt
        subj_row.attempts_used = next_attempt
        global_row.attempts_used = global_row.attempts_used + 1
        self._db.flush()
        return next_attempt, None

    def get_usage_summary(
        self,
        *,
        access: AccessContext,
        analysis_id: str,
        input_fingerprint: str,
    ) -> Dict[str, Any]:
        _verify_owned_scan(self._db, access)
        an_uuid = _parse_analysis_uuid(analysis_id)
        rows = (
            self._db.query(TargetAIAnalysisRepairBudget)
            .filter(
                TargetAIAnalysisRepairBudget.analysis_id == an_uuid,
                TargetAIAnalysisRepairBudget.owner_id == access.owner_id,
                TargetAIAnalysisRepairBudget.input_fingerprint == input_fingerprint,
            )
            .all()
        )
        global_used = 0
        by_batch: Dict[str, int] = {}
        by_subject: Dict[str, int] = {}
        for r in rows:
            if r.scope_kind == "analysis_global":
                global_used = r.attempts_used
            elif r.scope_kind == "batch":
                by_batch[r.scope_key] = r.attempts_used
            elif r.scope_kind == "subject_signature":
                by_subject[r.scope_key] = r.attempts_used
        return {
            "global_attempts_used": global_used,
            "global_remaining": max(0, self._max_analysis_attempts - global_used),
            "by_batch": by_batch,
            "by_subject": by_subject,
        }


class DB3HumanReviewRepository:
    """Owner-isolated DB3 persistence for verified `HumanReviewDecisionRecord`s (strictly AI claims, NOT SKB)."""

    def __init__(
        self,
        session: Session,
        *,
        protection_guard: DataProtectionStorageGuard,
        data_origin: str = "synthetic_test",
        execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"] = "isolated_dev_test",
    ) -> None:
        self._db = session
        self._guard = protection_guard
        self._data_origin = data_origin
        self._env = execution_environment

    def save_review_decision(
        self,
        *,
        access: AccessContext,
        reviewer_user_id: int,
        record: HumanReviewDecisionRecord,
    ) -> None:
        _verify_owned_scan(self._db, access)
        if record.owner_id != access.owner_id or record.scan_id != access.scan_id:
            raise CrossTenantViolationError("HumanReviewDecisionRecord scope does not match AccessContext.")
        if reviewer_user_id != access.owner_id:
            raise CrossTenantViolationError(
                "CROSS_USER_REVIEW_DENIED: Reviewer cannot access or review another user's private scan analysis."
            )

        env = self._guard.prepare_for_storage(
            artifact_kind="human_review_content",
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=record.analysis_id,
            payload={"review_rationale": record.review_rationale, "claim_id": record.claim_id},
            data_origin=self._data_origin,
            execution_environment=self._env,
        )
        row = TargetAIHumanReview(
            review_id=record.review_id,
            analysis_id=_parse_analysis_uuid(record.analysis_id),
            scan_id=parse_scan_uuid(access.scan_id),
            owner_id=access.owner_id,
            reviewer_user_id=reviewer_user_id,
            reviewer_role=record.reviewer_authorization.reviewer_role,
            authorization_token_id=record.reviewer_authorization.authorization_token_id,
            claim_id=record.claim_id,
            claim_content_hash=record.claim_content_hash,
            evidence_context_digest=record.evidence_context_digest,
            knowledge_versions_digest=record.knowledge_versions_digest,
            validation_policy_version=record.validation_policy_version,
            reviewed_violation_codes=list(record.reviewed_violation_codes),
            review_decision=record.review_decision,
            review_rationale=str(env.payload_for_db.get("review_rationale", "")),
            versions_manifest=record.versions.model_dump(mode="json"),
            review_scope_kind="ai_claim_human_review",
            data_protection_envelope=env.envelope_metadata,
            reviewed_at=record.reviewed_at,
        )
        self._db.add(row)
        self._db.flush()

    def list_reviews(self, access: AccessContext, analysis_id: str) -> Tuple[Dict[str, Any], ...]:
        _verify_owned_scan(self._db, access)
        an_uuid = _parse_analysis_uuid(analysis_id)
        scan_uuid = parse_scan_uuid(access.scan_id)
        rows = (
            self._db.query(TargetAIHumanReview)
            .filter(
                TargetAIHumanReview.analysis_id == an_uuid,
                TargetAIHumanReview.scan_id == scan_uuid,
                TargetAIHumanReview.owner_id == access.owner_id,
            )
            .order_by(TargetAIHumanReview.reviewed_at.asc())
            .all()
        )
        return tuple(
            {
                "review_id": r.review_id,
                "claim_id": r.claim_id,
                "reviewer_user_id": r.reviewer_user_id,
                "reviewer_role": r.reviewer_role,
                "review_decision": r.review_decision,
                "claim_content_hash": r.claim_content_hash,
                "validation_policy_version": r.validation_policy_version,
                "reviewed_at": r.reviewed_at.isoformat() if r.reviewed_at else None,
            }
            for r in rows
        )


class DB3AttestationNonceStore(AttestationNonceStore):
    """
    Atomic PostgreSQL cross-worker replay prevention store for `PrivacyAttestationService`
    (Phase 11 — Section 10). Guarantees a single-use attestation token cannot be replayed
    concurrently across multiple Celery workers.
    """

    def __init__(self, session_factory) -> None:
        self._session_factory = session_factory

    def consume_nonce(self, *, nonce: str, max_uses: int, expires_at: datetime) -> int:
        with self._session_factory() as db:
            with db.begin():
                result = db.execute(
                    text(
                        """
                        INSERT INTO ai_privacy_attestation_uses (nonce, uses_count, max_uses, expires_at)
                        VALUES (:nonce, 1, :max_uses, :expires_at)
                        ON CONFLICT (nonce) DO UPDATE
                            SET uses_count = ai_privacy_attestation_uses.uses_count + 1
                            WHERE ai_privacy_attestation_uses.uses_count < ai_privacy_attestation_uses.max_uses
                        RETURNING uses_count;
                        """
                    ),
                    {"nonce": nonce, "max_uses": max_uses, "expires_at": expires_at},
                ).fetchone()
                if result is None:
                    raise PrivacyAttestationError(
                        f"CROSS_WORKER_ATTESTATION_REPLAY_REJECTED: Attestation nonce exceeded max_uses ({max_uses})."
                    )
                return int(result[0])


def build_isolated_db3_session_factory(database_url: str):
    """Creates a SQLAlchemy sessionmaker strictly for isolated DB3 integration tests."""
    engine = create_engine(database_url, future=True, pool_pre_ping=True)
    return sessionmaker(bind=engine, autocommit=False, autoflush=False)
