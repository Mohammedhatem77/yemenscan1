"""
Owner-Isolated, Integrity-Verified DB3 Report Repository (Phase 12 — Sections 10 & 11).

Design Guarantees:
- Reuses existing DB3 Revision 2 `TargetReport` table verbatim (ZERO schema changes!).
- Enforces strict `AccessContext(owner_id, scan_id)` ownership on EVERY read/write/download
  (System Administrators have ZERO access to other users' reports; cross-scan `report_id` is blocked).
- Preserves historical immutability: NEVER overwrites or silently mutates prior report rows or files.
- Confines synthetic test report artifacts strictly inside an authorized isolated storage root
  with full path-traversal and symlink blocking (`Path.relative_to` + `os.path.islink`).
- Enforces `ADR-007` fail-closed `DataProtectionStorageGuard` BEFORE persisting ANY real/sensitive
  report artifact or DB3 row (blocks real data storage until Centralized Data Protection exists).
- Re-verifies SHA-256 `content_hash` on EVERY retrieval/download (`ReportIntegrityError` on tamper!).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Literal, Optional, Tuple

from sqlalchemy.orm import Session

from core.ai_analysis.exceptions import (
    ContractViolationError,
    CrossTenantViolationError,
    ISAEError,
    RepositoryAccessError,
)
from core.ai_analysis.integration.data_protection import DataProtectionStorageGuard
from core.ai_analysis.integration.input_builder import parse_scan_uuid
from core.ai_analysis.reporting.contracts import (
    RenderedReportArtifact,
    ReportDocument,
)
from core.ai_analysis.repositories import AccessContext
from models.target_schema import TargetReport, TargetScanJob


class ReportIntegrityError(ISAEError):
    """Raised fail-closed when a persisted report artifact fails SHA-256 integrity or path confinement."""


def _parse_report_uuid(report_id: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(report_id))
    except (ValueError, TypeError) as exc:
        raise ContractViolationError(f"Invalid DB3 report UUID: {report_id!r}") from exc


def _resolve_confined_artifact_path(storage_root: Path, rel_posix: str) -> Path:
    """Strictly confines `rel_posix` inside `storage_root`, blocking `..`, symlinks, null bytes, and escapes."""
    if not isinstance(rel_posix, str) or not rel_posix.strip() or "\x00" in rel_posix:
        raise ReportIntegrityError("INVALID_REPORT_PATH: Empty or null-byte report path rejected.")
    if "\\" in rel_posix or rel_posix.startswith("/") or ":" in rel_posix:
        raise ReportIntegrityError(f"PATH_TRAVERSAL_BLOCKED: Non-relative report path rejected: {rel_posix!r}")
    parts = rel_posix.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ReportIntegrityError(f"PATH_TRAVERSAL_BLOCKED: Traversal segment rejected: {rel_posix!r}")

    root_resolved = storage_root.resolve()
    if os.path.islink(storage_root):
        raise ReportIntegrityError("SYMLINK_STORAGE_ROOT_FORBIDDEN")

    current = root_resolved
    for part in parts:
        current = current / part
        if os.path.islink(current):
            raise ReportIntegrityError(f"SYMLINK_PATH_BLOCKED: Symbolic link in report path: {rel_posix!r}")

    resolved = current.resolve()
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ReportIntegrityError(f"PATH_TRAVERSAL_BLOCKED: Path escaped isolated storage root: {rel_posix!r}") from exc
    return resolved


def _verify_owned_scan(session: Session, access: AccessContext) -> TargetScanJob:
    scan_uuid = parse_scan_uuid(access.scan_id)
    row = session.query(TargetScanJob).filter(TargetScanJob.id == scan_uuid).first()
    if row is None:
        raise RepositoryAccessError("DB3 scan not found in authorized scope.")
    if int(row.user_id) != access.owner_id:
        raise CrossTenantViolationError(
            "CROSS_TENANT_BLOCKED: AccessContext.owner_id does not own the requested DB3 scan."
        )
    return row


class DB3ReportRepository:
    """Owner-isolated DB3 Revision 2 `TargetReport` repository with ADR-007 fail-closed storage guard."""

    def __init__(
        self,
        session: Session,
        *,
        storage_root: Path,
        protection_guard: DataProtectionStorageGuard,
        data_origin: str = "synthetic_test",
        execution_environment: Literal["isolated_dev_test", "external_synthetic_test", "production"] = "isolated_dev_test",
    ) -> None:
        self._db = session
        self._storage_root = Path(storage_root)
        self._guard = protection_guard
        self._data_origin = data_origin
        self._env = execution_environment

    def _get_owned_row(self, access: AccessContext, report_id: str) -> Optional[TargetReport]:
        scan_uuid = parse_scan_uuid(access.scan_id)
        rep_uuid = _parse_report_uuid(report_id)
        row = (
            self._db.query(TargetReport)
            .join(TargetScanJob, TargetReport.scan_id == TargetScanJob.id)
            .filter(
                TargetReport.id == rep_uuid,
                TargetReport.scan_id == scan_uuid,
                TargetScanJob.user_id == access.owner_id,
            )
            .first()
        )
        return row

    @staticmethod
    def _row_to_metadata(row: TargetReport, owner_id: int) -> Dict[str, Any]:
        env = row.data_protection_envelope if isinstance(row.data_protection_envelope, dict) else {}
        return {
            "report_id": str(row.id),
            "owner_id": owner_id,
            "scan_id": str(row.scan_id),
            "analysis_id": str(row.analysis_id) if row.analysis_id is not None else None,
            "report_origin": row.report_origin,
            "report_type": row.report_type,
            "report_format": env.get("report_format"),
            "audience": env.get("audience"),
            "language": env.get("language"),
            "filename": env.get("filename"),
            "media_type": env.get("media_type"),
            "size_bytes": env.get("size_bytes"),
            "status": row.status,
            "content_hash": row.content_hash,
            "reference_snapshot_digest": env.get("reference_snapshot_digest"),
            "input_fingerprint": env.get("input_fingerprint"),
            "analysis_content_hash": env.get("analysis_content_hash"),
            "template_version": env.get("template_version"),
            "reporting_engine_version": env.get("reporting_engine_version"),
            "versions_manifest": env.get("versions_manifest"),
            "provider_provenance": env.get("provider_provenance"),
            "operational_production_eligible": bool(env.get("operational_production_eligible", False)),
            "production_protected": bool(env.get("production_protected", False)),
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "completed_at": row.completed_at.isoformat() if row.completed_at else None,
        }

    def save_rendered_report(
        self,
        *,
        access: AccessContext,
        document: ReportDocument,
        artifact: RenderedReportArtifact,
    ) -> Dict[str, Any]:
        """
        Persists a newly rendered report artifact and its immutable DB3 `TargetReport` record.
        Enforces ADR-007 `DataProtectionStorageGuard` BEFORE writing ANY bytes to disk or DB!
        NEVER overwrites historical reports (always creates a new UUID record & unique path).
        """
        if document.owner_id != access.owner_id or document.scan_id != access.scan_id:
            raise CrossTenantViolationError("ReportDocument scope does not match AccessContext.")
        _verify_owned_scan(self._db, access)

        scan_uuid = parse_scan_uuid(access.scan_id)
        rep_uuid = _parse_report_uuid(artifact.report_id)
        analysis_uuid: Optional[uuid.UUID] = None
        if document.provenance.report_origin == "ai_assisted_validated":
            if not document.provenance.analysis_id:
                raise ContractViolationError("ai_assisted_validated report requires non-null analysis_id.")
            analysis_uuid = uuid.UUID(str(document.provenance.analysis_id))
        else:
            if document.provenance.analysis_id is not None:
                raise ContractViolationError("deterministic_rule_engine report must have analysis_id=None.")

        # 1. Mandatory ADR-007 storage protection check BEFORE writing a single byte to disk or DB!
        protected_env = self._guard.prepare_for_storage(
            artifact_kind="generated_report",
            owner_id=access.owner_id,
            scan_id=access.scan_id,
            analysis_id=document.provenance.analysis_id or f"deterministic-{artifact.report_id}",
            payload={
                "report_id": artifact.report_id,
                "report_type": artifact.report_type,
                "report_origin": artifact.report_origin,
                "content_hash": artifact.content_hash,
                "size_bytes": artifact.size_bytes,
            },
            data_origin=self._data_origin,
            execution_environment=self._env,
        )

        # 2. Prevent overwriting any existing historical report record or artifact file
        existing = self._db.query(TargetReport).filter(TargetReport.id == rep_uuid).first()
        if existing is not None:
            raise ContractViolationError(
                f"HISTORICAL_REPORT_IMMUTABLE: Report ID {artifact.report_id!r} already exists and cannot be overwritten."
            )

        rel_posix = f"owner_{access.owner_id}/scan_{scan_uuid}/report_{rep_uuid}_{artifact.filename}"
        self._storage_root.mkdir(parents=True, exist_ok=True)
        abs_path = _resolve_confined_artifact_path(self._storage_root, rel_posix)
        if abs_path.exists():
            raise ReportIntegrityError(
                f"HISTORICAL_REPORT_FILE_EXISTS: Refusing to overwrite existing report file {rel_posix!r}."
            )
        abs_path.parent.mkdir(parents=True, exist_ok=True)
        abs_path.write_bytes(artifact.content_bytes)

        # Verify written bytes hash immediately
        written_hash = hashlib.sha256(abs_path.read_bytes()).hexdigest()
        if not hmac.compare_digest(written_hash, artifact.content_hash):
            abs_path.unlink(missing_ok=True)
            raise ReportIntegrityError("REPORT_WRITE_HASH_MISMATCH: Written report artifact failed SHA-256 verification.")

        p = document.provenance
        envelope_record: Dict[str, Any] = {
            "owner_id": access.owner_id,
            "report_format": artifact.report_format,
            "audience": artifact.audience,
            "language": document.language,
            "filename": artifact.filename,
            "media_type": artifact.media_type,
            "size_bytes": artifact.size_bytes,
            "csp_header": artifact.csp_header,
            "reference_snapshot_digest": p.reference_snapshot_digest,
            "input_fingerprint": p.input_fingerprint,
            "analysis_content_hash": p.analysis_content_hash,
            "report_content_hash": artifact.content_hash,
            "template_version": p.template_version,
            "reporting_engine_version": p.reporting_engine_version,
            "versions_manifest": p.versions.model_dump(mode="json") if p.versions else None,
            "provider_provenance": {
                "report_origin": p.report_origin,
                "provider_name": p.provider_name,
                "actual_model_id": p.actual_model_id,
                "contains_fake_provider_output": p.contains_fake_provider_output,
                "provenance_label": p.provenance_label,
                "binding_proof_validation_id": p.binding_proof_validation_id,
                "binding_proof_verified": p.binding_proof_verified,
            },
            "operational_production_eligible": p.operational_production_eligible,
            "production_protected": protected_env.production_protected,
            "adr007_envelope": protected_env.envelope_metadata,
        }

        now_ts = artifact.rendered_at or datetime.now(timezone.utc)
        row = TargetReport(
            id=rep_uuid,
            scan_id=scan_uuid,
            analysis_id=analysis_uuid,
            report_origin=p.report_origin,
            report_type=artifact.report_type,
            file_path=rel_posix,
            content_hash=artifact.content_hash,
            status="completed",
            error_message=None,
            data_protection_envelope=envelope_record,
            completed_at=now_ts,
        )
        self._db.add(row)
        self._db.flush()
        return self._row_to_metadata(row, access.owner_id)

    def list_reports_for_scan(self, access: AccessContext) -> Tuple[Dict[str, Any], ...]:
        _verify_owned_scan(self._db, access)
        scan_uuid = parse_scan_uuid(access.scan_id)
        rows = (
            self._db.query(TargetReport)
            .join(TargetScanJob, TargetReport.scan_id == TargetScanJob.id)
            .filter(
                TargetReport.scan_id == scan_uuid,
                TargetScanJob.user_id == access.owner_id,
            )
            .order_by(TargetReport.created_at.desc())
            .all()
        )
        return tuple(self._row_to_metadata(r, access.owner_id) for r in rows)

    def get_report_metadata(self, access: AccessContext, report_id: str) -> Optional[Dict[str, Any]]:
        _verify_owned_scan(self._db, access)
        row = self._get_owned_row(access, report_id)
        if row is None:
            return None
        return self._row_to_metadata(row, access.owner_id)

    def load_verified_report_artifact(
        self, access: AccessContext, report_id: str
    ) -> Tuple[Dict[str, Any], bytes]:
        """
        Loads a persisted report artifact strictly within owner/scan scope and verifies:
        1. Path confinement inside `storage_root` (no traversal/symlinks)
        2. Exact SHA-256 `content_hash` integrity match against `TargetReport.content_hash`
        """
        _verify_owned_scan(self._db, access)
        row = self._get_owned_row(access, report_id)
        if row is None:
            raise RepositoryAccessError("REPORT_NOT_FOUND: Report does not exist in authorized owner/scan scope.")
        if row.status != "completed" or not row.file_path or not row.content_hash:
            raise ReportIntegrityError("REPORT_NOT_READY: Report is not in completed integrity-verified state.")

        abs_path = _resolve_confined_artifact_path(self._storage_root, row.file_path)
        if not abs_path.exists() or not abs_path.is_file():
            raise ReportIntegrityError("REPORT_ARTIFACT_MISSING: Stored report file could not be located.")

        raw_bytes = abs_path.read_bytes()
        actual_hash = hashlib.sha256(raw_bytes).hexdigest()
        if not hmac.compare_digest(actual_hash, row.content_hash):
            raise ReportIntegrityError(
                "REPORT_CONTENT_HASH_TAMPERED: Stored report bytes do not match persisted SHA-256 content_hash."
            )
        meta = self._row_to_metadata(row, access.owner_id)
        meta["integrity_verified"] = True
        return meta, raw_bytes
