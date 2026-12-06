"""
Central scan-ownership resolution helper (Deny by Default).

Resolves the owner of a scan session from PostgreSQL (`scan_sessions.owner_id`) and,
for disk-only / standalone sessions, from the `owner_id` recorded in `status.json`.
Sessions whose owner cannot be determined resolve to owner_id=None and are treated
as isolated legacy sessions (HTTP 403 for everyone, including administrators).
"""

from __future__ import annotations

from typing import Optional, Tuple

from fastapi import HTTPException
from sqlalchemy.orm import Session

from core.dependencies import verify_strict_scan_ownership
from core.session import get_status
from models import ScanSessions, User


def resolve_scan_owner(db: Session, scan_id: str) -> Tuple[bool, Optional[int]]:
    """Returns (exists, owner_id). owner_id is None for legacy/unowned sessions."""
    exists = False
    owner_id: Optional[int] = None
    try:
        row = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
    except Exception:
        row = None
    if row is not None:
        # PostgreSQL is authoritative: a DB row with owner_id NULL is an isolated legacy
        # session and disk metadata must never override it.
        exists = True
        owner_id = row.owner_id
    else:
        status = get_status(scan_id)
        if isinstance(status, dict):
            exists = True
            if status.get("owner_id") is not None:
                try:
                    owner_id = int(status.get("owner_id"))
                except (TypeError, ValueError):
                    owner_id = None
    return exists, owner_id


def authorize_scan_access(db: Session, scan_id: str, current_user: Optional[User]) -> Optional[int]:
    """
    Enforces strict ownership for a scan_id. Authentication is checked first (401),
    then existence (404), then ownership (403). Returns the verified owner id.
    """
    if current_user is None:
        verify_strict_scan_ownership(None, None)  # raises 401
    exists, owner_id = resolve_scan_owner(db, scan_id)
    if not exists:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")
    verify_strict_scan_ownership(owner_id, current_user)
    return owner_id
