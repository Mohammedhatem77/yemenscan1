"""
Admin User Management Router for YemenScan (IAM Phase 04).

Provides admin-only endpoints for listing/searching/filtering accounts, updating user
roles (admin/user), and enabling/disabling accounts with:
- IAM.4.1: Unified central `require_admin` RBAC dependency.
- IAM.4.4: Atomic PostgreSQL `auth_version` increment + Redis session revocation
  (guarantees immediate session invalidation even under concurrent requests or Redis outages).
- IAM.4.6: Safe cancellation of queued/active scans & ISAE analyses when disabling an account
  while preserving partial results.
- IAM.4.7: Race-condition-safe last active System Administrator protection via PostgreSQL
  row-level locking (`SELECT ... FOR UPDATE` in deterministic primary-key order).
- IAM.4.8: Standardized HTTP 401/403/404/409 responses (409 Conflict for self-action and
  last-active-admin protection).

Strictly returns account metadata only (no scan targets, findings, artifacts, or credentials).
"""

from datetime import datetime, timezone
import logging
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import or_
from sqlalchemy.orm import Session

from core.account_lifecycle import cancel_active_workloads_for_disabled_user
from core.audit_service import record_audit_event
from core.dependencies import require_admin
from core.log_sanitizer import install_operational_log_sanitizer
from core.session_store import (
    SessionStoreUnavailableError,
    list_user_sessions,
    revoke_all_user_sessions,
)
from database import get_db
from models.user import User, UserRole
from routers.auth import UserResponse

logger = logging.getLogger("yemenscan.admin_users")
install_operational_log_sanitizer(logger)

router = APIRouter(prefix="/api/admin", tags=["Administration - User Management"])


class UpdateUserRoleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: UserRole


class UpdateUserStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    is_active: bool


def _lock_target_and_active_admins(db: Session, user_id: int) -> tuple[Optional[User], List[User]]:
    """
    IAM.4.7: Acquires row-level `FOR UPDATE` locks on all active System Administrator
    rows PLUS the target user row in deterministic ascending `User.id` order within
    the active transaction. Eliminates both TOCTOU race conditions (two concurrent
    admins demoting/disabling each other) and lock-order deadlocks.
    """
    locked_rows: List[User] = (
        db.query(User)
        .filter(
            or_(
                User.id == int(user_id),
                (User.role == UserRole.admin.value) & (User.is_active.is_(True)),
            )
        )
        .order_by(User.id.asc())
        .with_for_update()
        .all()
    )
    target = next((u for u in locked_rows if int(u.id) == int(user_id)), None)
    active_admins = [
        u for u in locked_rows if u.role == UserRole.admin.value and bool(u.is_active)
    ]
    return target, active_admins


@router.get(
    "/users",
    response_model=List[UserResponse],
    summary="List and filter registered users (Admin only)",
)
def list_users(
    q: Optional[str] = Query(default=None, max_length=120, description="Search username, full_name, or email"),
    role: Optional[UserRole] = Query(default=None, description="Filter by role (admin or user)"),
    account_status: Optional[str] = Query(
        default=None,
        alias="status",
        description="Filter by account status (active or disabled)",
    ),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    del current_user
    query = db.query(User)
    if role is not None:
        query = query.filter(User.role == role.value)
    if account_status is not None:
        norm = account_status.strip().lower()
        if norm == "active":
            query = query.filter(User.is_active.is_(True))
        elif norm == "disabled":
            query = query.filter(User.is_active.is_(False))
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid status filter. Use 'active' or 'disabled'.",
            )
    if q and q.strip():
        like_pat = f"%{q.strip()}%"
        query = query.filter(
            or_(
                User.username.ilike(like_pat),
                User.email.ilike(like_pat),
                User.full_name.ilike(like_pat),
            )
        )
    return query.order_by(User.id.asc()).all()


@router.get(
    "/users/{user_id}",
    summary="Get account metadata and active session count for a user (Admin only, IAM.5.3)",
)
def get_user_details(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    del current_user
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    active_sessions_count = 0
    try:
        active_sessions_count = len(list_user_sessions(int(target.id)))
    except Exception:
        active_sessions_count = 0
    return {
        **UserResponse.model_validate(target).model_dump(mode="json"),
        "active_sessions_count": active_sessions_count,
    }


@router.patch(
    "/users/{user_id}/role",
    response_model=UserResponse,
    summary="Update a user's role between admin and user (Admin only)",
)
def update_user_role(
    user_id: int,
    payload: UpdateUserRoleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    target, active_admins = _lock_target_and_active_admins(db, user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if target.id == current_user.id:
        record_audit_event(
            category="Administrative Actions",
            event_type="ROLE_CHANGE_DENIED",
            severity="Warning",
            actor_user_id=int(current_user.id),
            actor_username=current_user.username,
            actor_role=current_user.role,
            target_type="user",
            target_id=str(target.id),
            component="UserManagement",
            outcome="Denied",
            summary=f"Blocked self-role modification attempt by '@{current_user.username}'.",
            details={"reason": "self_role_change_prohibited"},
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Self-escalation / self-demotion is blocked by server policy.",
        )

    next_role = payload.role.value
    if (
        target.role == UserRole.admin.value
        and next_role == UserRole.user.value
        and target.is_active
        and len(active_admins) <= 1
    ):
        record_audit_event(
            category="Administrative Actions",
            event_type="ROLE_CHANGE_DENIED",
            severity="Warning",
            actor_user_id=int(current_user.id),
            actor_username=current_user.username,
            actor_role=current_user.role,
            target_type="user",
            target_id=str(target.id),
            component="UserManagement",
            outcome="Denied",
            summary=f"Blocked attempt to demote the last active System Administrator '@{target.username}'.",
            details={"reason": "last_active_admin_protection"},
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot demote the last active System Administrator.",
        )

    previous_role = target.role
    if previous_role != next_role:
        target.role = next_role
        # IAM.4.4: Atomic auth_version fence guarantees session invalidation even under races or Redis outages
        target.auth_version = int(getattr(target, "auth_version", 1) or 1) + 1
        target.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(target)

        revoked_count = 0
        try:
            revoked_count = revoke_all_user_sessions(int(target.id), reason="role_changed")
        except SessionStoreUnavailableError:
            logger.warning(
                "Redis unavailable during role-change session revocation for user_id=%s; auth_version fence enforced.",
                target.id,
            )
        record_audit_event(
            category="Administrative Actions",
            event_type="ROLE_CHANGED",
            severity="Info",
            actor_user_id=int(current_user.id),
            actor_username=current_user.username,
            actor_role=current_user.role,
            target_type="user",
            target_id=str(target.id),
            component="UserManagement",
            outcome="Success",
            summary=f"Changed role for '@{target.username}' from '{previous_role}' to '{next_role}'.",
            details={
                "target_username": target.username,
                "previous_role": previous_role,
                "new_role": next_role,
                "revoked_sessions": revoked_count,
            },
        )
    else:
        db.commit()
        db.refresh(target)

    return target


@router.patch(
    "/users/{user_id}/status",
    response_model=UserResponse,
    summary="Enable or disable a user account (Admin only)",
)
def update_user_status(
    user_id: int,
    payload: UpdateUserStatusRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    target, active_admins = _lock_target_and_active_admins(db, user_id)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if target.id == current_user.id and not payload.is_active:
        record_audit_event(
            category="Administrative Actions",
            event_type="ACCOUNT_STATUS_DENIED",
            severity="Warning",
            actor_user_id=int(current_user.id),
            actor_username=current_user.username,
            actor_role=current_user.role,
            target_type="user",
            target_id=str(target.id),
            component="UserManagement",
            outcome="Denied",
            summary=f"Blocked self-disable attempt by administrator '@{current_user.username}'.",
            details={"reason": "self_disable_prohibited"},
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You cannot disable your own active administrator account.",
        )

    if (
        target.role == UserRole.admin.value
        and target.is_active
        and not payload.is_active
        and len(active_admins) <= 1
    ):
        record_audit_event(
            category="Administrative Actions",
            event_type="ACCOUNT_STATUS_DENIED",
            severity="Warning",
            actor_user_id=int(current_user.id),
            actor_username=current_user.username,
            actor_role=current_user.role,
            target_type="user",
            target_id=str(target.id),
            component="UserManagement",
            outcome="Denied",
            summary=f"Blocked attempt to disable the last active System Administrator '@{target.username}'.",
            details={"reason": "last_active_admin_protection"},
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot disable the last active System Administrator.",
        )

    previous_active = bool(target.is_active)
    next_active = bool(payload.is_active)
    if previous_active != next_active:
        target.is_active = next_active
        # IAM.4.4: Increment auth_version on deactivation so concurrent requests fail closed even if Redis fails
        if not next_active:
            target.auth_version = int(getattr(target, "auth_version", 1) or 1) + 1
        target.updated_at = datetime.now(timezone.utc)
        db.flush()

        # IAM.4.6: Safely cancel active/queued scans & ISAE analyses when disabling an account
        cancel_summary = {"cancelled_scans": [], "cancelled_isae_analyses": []}
        if previous_active and not next_active:
            cancel_summary = cancel_active_workloads_for_disabled_user(db, int(target.id))

        db.commit()
        db.refresh(target)

        revoked_count = 0
        if not next_active:
            try:
                revoked_count = revoke_all_user_sessions(int(target.id), reason="account_disabled")
            except SessionStoreUnavailableError:
                logger.warning(
                    "Redis unavailable during disable session revocation for user_id=%s; auth_version fence enforced.",
                    target.id,
                )

        prev_label = "Active" if previous_active else "Disabled"
        next_label = "Active" if next_active else "Disabled"
        record_audit_event(
            category="Administrative Actions",
            event_type="ACCOUNT_STATUS_CHANGED",
            severity="Warning" if not next_active else "Info",
            actor_user_id=int(current_user.id),
            actor_username=current_user.username,
            actor_role=current_user.role,
            target_type="user",
            target_id=str(target.id),
            component="UserManagement",
            outcome="Success",
            summary=f"Changed account status for '@{target.username}' from '{prev_label}' to '{next_label}'.",
            details={
                "target_username": target.username,
                "previous_status": prev_label,
                "new_status": next_label,
                "revoked_sessions": revoked_count,
                "cancelled_scans_count": len(cancel_summary.get("cancelled_scans") or []),
                "cancelled_isae_count": len(cancel_summary.get("cancelled_isae_analyses") or []),
            },
        )
    else:
        db.commit()
        db.refresh(target)

    return target
