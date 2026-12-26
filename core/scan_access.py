"""
Central scan-ownership resolution and authorization helper (Deny by Default).

IAM.2.1 & IAM.2.5 Authority Guarantees:
- PostgreSQL (`scan_sessions.owner_id`) is the SOLE official source of truth
  for scan existence and ownership across Sequential Scanning, Independent
  Scanning, ISAE Security Analysis, and Reporting.
- Filesystem `scans/<scan_id>/status.json` is NEVER consulted as an ownership
  authority and cannot revive deleted or untracked scans.
- Administrators receive ZERO exemption from per-user data ownership isolation.
"""

from __future__ import annotations

from typing import Iterable, Optional, Tuple

from fastapi import HTTPException
from sqlalchemy.orm import Session

from core.dependencies import verify_strict_scan_ownership
from core.session import validate_scan_id
from models import ScanSessions, User


def resolve_scan_owner(db: Session, scan_id: str) -> Tuple[bool, Optional[int]]:
    """
    Returns `(exists, owner_id)` strictly from PostgreSQL `scan_sessions`.
    Filesystem artifacts are never used to establish existence or ownership.
    """
    try:
        clean_id = validate_scan_id(scan_id)
    except ValueError:
        return False, None

    row = db.query(ScanSessions).filter(ScanSessions.scan_id == clean_id).first()
    if row is None:
        return False, None
    return True, (int(row.owner_id) if row.owner_id is not None else None)


def assert_scan_owner_id(db: Session, scan_id: str, owner_id: Optional[int]) -> ScanSessions:
    """
    Framework-agnostic authoritative ownership check shared by ISAE, Reports,
    and background workers.
    - Raises `ValueError` on invalid/unsafe `scan_id` or missing `owner_id`.
    - Raises `LookupError` if the scan session does not exist in PostgreSQL.
    - Raises `PermissionError` if `scan.owner_id` is NULL or != `owner_id`.
    """
    clean_id = validate_scan_id(scan_id)
    if owner_id is None or int(owner_id) <= 0:
        raise PermissionError("Authentication with a valid owner_id is required.")

    row = db.query(ScanSessions).filter(ScanSessions.scan_id == clean_id).first()
    if row is None:
        raise LookupError(f"SCAN_NOT_FOUND: Scan {clean_id!r} does not exist in PostgreSQL.")
    if row.owner_id is None or int(row.owner_id) != int(owner_id):
        raise PermissionError(
            "CROSS_TENANT_ACCESS_DENIED: Requested scan belongs to a different owner or is unowned."
        )
    return row


def resolve_owned_scan_session(
    db: Session,
    scan_id: str,
    current_user: Optional[User],
) -> ScanSessions:
    """
    Unified FastAPI ownership guard enforcing (IAM.4.8):
    1. Authentication (401)
    2. Safe scan_id format (400)
    3. Authoritative PostgreSQL existence & strict per-user ownership isolation
       (returns 404 Not Found both when missing and when outside the caller's
       ownership — including admins — to prevent private resource ID enumeration).
    Returns the verified `ScanSessions` ORM row.
    """
    if current_user is None:
        verify_strict_scan_ownership(None, None)  # raises 401
    try:
        clean_id = validate_scan_id(scan_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="معرف جلسة الفحص غير صالح.")

    row = db.query(ScanSessions).filter(ScanSessions.scan_id == clean_id).first()
    if row is None or row.owner_id is None or int(row.owner_id) != int(current_user.id):
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    return row


def authorize_scan_access(
    db: Session,
    scan_id: str,
    current_user: Optional[User],
) -> int:
    """
    Enforces strict PostgreSQL-backed ownership for `scan_id` and returns the
    verified integer `owner_id`.
    """
    row = resolve_owned_scan_session(db, scan_id, current_user)
    return int(row.owner_id)


def get_latest_owned_scan_session(
    db: Session,
    current_user: User,
    *,
    preferred_statuses: Optional[Iterable[str]] = None,
    exclude_terminal: bool = False,
) -> Optional[ScanSessions]:
    """
    Resolves the authenticated user's latest scan session strictly from PostgreSQL.
    Never reads untracked sessions from the filesystem.
    """
    if current_user is None or current_user.id is None:
        return None

    base_q = db.query(ScanSessions).filter(ScanSessions.owner_id == current_user.id)

    if preferred_statuses:
        status_list = [str(s).lower() for s in preferred_statuses]
        pref = (
            base_q.filter(ScanSessions.status.in_(status_list))
            .order_by(ScanSessions.started_at.desc())
            .first()
        )
        if pref is not None:
            return pref

    if exclude_terminal:
        active = (
            base_q.filter(
                ScanSessions.status.notin_(("completed", "failed", "stopped", "cancelled", "scheduling_failed"))
            )
            .order_by(ScanSessions.started_at.desc())
            .first()
        )
        if active is not None:
            return active

    return base_q.order_by(ScanSessions.started_at.desc()).first()
