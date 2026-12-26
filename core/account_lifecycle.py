"""
Account Lifecycle & Active Workload Governance for YemenScan (IAM Phase 04).

Responsibilities:
- IAM.4.5: Verify owner account is active in PostgreSQL before background workers
  begin queued scans/stages/tools. NEVER ties execution to browser Redis sessions
  (normal logout or browser session expiry MUST NOT stop running scans).
- IAM.4.6: When an administrator disables an account, safely cancel all pending,
  queued, and in-progress sequential/standalone scans and ISAE analyses belonging
  to that account using existing cancellation primitives while preserving partial
  scan artifacts and already-persisted Assets/VulnerabilityFindings.
"""

from __future__ import annotations

from datetime import datetime, timezone
import logging
import os
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from core.log_sanitizer import install_operational_log_sanitizer
from models.scan import ScanSessions
from models.user import User

logger = logging.getLogger("yemenscan.account_lifecycle")
install_operational_log_sanitizer(logger)

ACTIVE_OR_QUEUED_SCAN_STATUSES = (
    "pending",
    "created",
    "queued",
    "scheduled",
    "running",
    "resuming",
    "cancellation_requested",
)


def is_user_active_in_db(db: Session, user_id: Optional[int]) -> bool:
    """Returns True iff `user_id` exists in PostgreSQL and `is_active` is True."""
    if user_id is None:
        return False
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return False
    if uid <= 0:
        return False
    row = db.query(User.is_active).filter(User.id == uid).first()
    return bool(row is not None and row[0] is True)


def check_scan_owner_active(db: Session, scan_id: str) -> Tuple[ScanSessions, bool]:
    """
    Loads authoritative `ScanSessions` and checks whether its owning account is
    currently active in PostgreSQL (IAM.4.5).
    - Raises `LookupError` if `scan_id` is not registered.
    - Raises `PermissionError` if `scan.owner_id` is missing/invalid.
    """
    row = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
    if row is None:
        raise LookupError(f"ScanSession {scan_id!r} is not registered in PostgreSQL.")
    if row.owner_id is None or int(row.owner_id) <= 0:
        raise PermissionError(f"ScanSession {scan_id!r} has no authoritative owner_id.")
    return row, is_user_active_in_db(db, int(row.owner_id))


def mark_scan_stopped_owner_disabled(
    db: Session,
    scan_id: str,
    *,
    reason: str = "owner_account_disabled",
    tool_name: Optional[str] = None,
) -> None:
    """
    Marks a queued or running scan as safely `stopped` in both session status
    storage and PostgreSQL without deleting any partial scan outputs or DB rows.
    """
    from core.runner import mark_scan_cancelled
    from core.session import get_status, stop_scan_session, update_status

    try:
        mark_scan_cancelled(scan_id)
    except Exception as exc:
        logger.warning("Failed to set cancel marker for scan %s: %s", scan_id, exc)

    try:
        if get_status(scan_id) is not None:
            stop_scan_session(scan_id)
            update_status(
                scan_id,
                status="stopped",
                stage="stopped",
                tool=tool_name,
                is_completed=True,
                has_error=False,
                log_message="🛑 تم إيقاف المهمة بأمان بسبب تعطيل حساب المالك مع الحفاظ على النتائج الجزئية.",
            )
    except Exception as exc:
        logger.warning("Failed to update disk status for scan %s: %s", scan_id, exc)

    row = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
    if row is not None:
        now = datetime.now(timezone.utc)
        existing_stats = dict(row.stats_summary) if isinstance(row.stats_summary, dict) else {}
        existing_stats["termination_reason"] = reason
        existing_stats["partial_results_preserved"] = True
        row.stats_summary = existing_stats
        row.status = "stopped"
        row.current_stage = "stopped"
        if row.completed_at is None:
            row.completed_at = now
        db.flush()


def cancel_active_workloads_for_disabled_user(
    db: Session,
    user_id: int,
    *,
    runtime_store: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    IAM.4.6: Safely cancels all queued and in-progress scans (sequential & standalone)
    and active ISAE analyses owned by `user_id` upon account deactivation, preserving
    all partial scan artifacts and already-persisted Assets/VulnerabilityFindings.
    """
    from core.db_service import ingest_scan_from_directory
    from core.session import get_session_dir

    active_scans: List[ScanSessions] = (
        db.query(ScanSessions)
        .filter(
            ScanSessions.owner_id == int(user_id),
            ScanSessions.status.in_(ACTIVE_OR_QUEUED_SCAN_STATUSES),
        )
        .all()
    )

    cancelled_scan_ids: List[str] = []
    for scan in active_scans:
        sid = scan.scan_id
        # 1. Trigger existing cancellation & container stop primitives + preserve partial disk files
        mark_scan_stopped_owner_disabled(db, sid, reason="owner_account_disabled")
        # 2. Best-effort preservation of any partial sequential artifacts on disk into PostgreSQL
        try:
            sdir = get_session_dir(sid)
            if os.path.isdir(sdir) and not str(sid).startswith("standalone_"):
                domain_name = scan.target.domain_name if scan.target is not None else None
                if domain_name:
                    has_partial_files = any(
                        os.path.isfile(os.path.join(sdir, fname))
                        for fname in (
                            "subdomains.txt",
                            "active_urls.txt",
                            "httpx_results.json",
                            "nuclei_results.json",
                            "wapiti_results.json",
                            "kiterunner_results.json",
                        )
                    )
                    if has_partial_files:
                        ingest_scan_from_directory(db, sid, domain=domain_name, owner_id=int(user_id))
                        # Re-assert stopped status after partial ingestion
                        scan.status = "stopped"
                        scan.current_stage = "stopped"
                        db.flush()
        except Exception as exc:
            logger.warning("Partial artifact preservation notice for scan %s: %s", sid, exc)

        cancelled_scan_ids.append(sid)

    # 3. Cancel active ISAE analyses for this owner (non-destructive to completed runs/reports)
    cancelled_isae_ids: List[str] = []
    try:
        store = runtime_store
        if store is None:
            from core.ai_analysis.integration.live_runtime import _SINGLETON_STORE
            store = _SINGLETON_STORE
        if store is not None and hasattr(store, "cancel_active_analyses_for_owner"):
            cancelled_isae_ids = list(
                store.cancel_active_analyses_for_owner(
                    int(user_id),
                    reason="Cancelled safely because owner account was disabled.",
                )
            )
    except Exception as exc:
        logger.warning("Failed to cancel active ISAE analyses for user_id=%s: %s", user_id, exc)

    if cancelled_scan_ids or cancelled_isae_ids:
        logger.info(
            "Disabled account user_id=%s: safely cancelled %d scan(s) and %d active ISAE analysis(es) while preserving partial results.",
            user_id,
            len(cancelled_scan_ids),
            len(cancelled_isae_ids),
        )

    return {
        "cancelled_scans": cancelled_scan_ids,
        "cancelled_isae_analyses": cancelled_isae_ids,
        "partial_results_preserved": True,
    }
