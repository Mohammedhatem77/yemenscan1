"""
Authentication, RBAC and Data Ownership Dependencies for YemenScan (IAM Phase 03).

Provides:
- Fail-Closed Redis Server-Side Cookie Session validation (`get_current_user`).
- Explicit rejection of retired JWT / `Authorization: Bearer` tokens (IAM.3.8).
- Immediate invalidation if the live DB account is disabled or its role changed (IAM.3.6).
- Role-Based Access Control dependency factory (`RoleChecker`).
- Strict Ownership Isolation (Deny by Default; admins are not exempt from per-user data isolation).
"""

from typing import List, Optional

from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from core.audit_service import record_audit_event
from core.session_store import (
    SESSION_COOKIE_NAME,
    SessionStoreUnavailableError,
    clear_session_cookies,
    extract_client_ip,
    get_session,
    revoke_all_user_sessions,
    revoke_session,
)
from database import get_db
from models.user import User, UserRole


_SESSION_TERMINATION_PATHS = frozenset({
    "/api/auth/logout",
    "/api/auth/logout-all",
    "/api/auth/change-password",
})


def get_current_user(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> User:
    """
    FastAPI dependency that validates the HttpOnly server-side session cookie
    against Redis (Fail-Closed), loads the live user record from PostgreSQL,
    enforces active account status and role consistency, and rejects retired JWT
    `Authorization: Bearer` credentials.
    """
    session_id = request.cookies.get(SESSION_COOKIE_NAME)
    if not session_id:
        auth_header = (request.headers.get("authorization") or "").strip()
        if auth_header.lower().startswith("bearer "):
            record_audit_event(
                category="Security Events",
                event_type="ACCESS_DENIED",
                severity="Warning",
                outcome="Denied",
                component="Authentication",
                ip_address=extract_client_ip(request),
                summary="Rejected retired JWT Bearer authentication header.",
                details={"reason": "retired_jwt_bearer"},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="JWT Bearer authentication has been retired. Please log in with session cookies.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication credentials",
        )

    is_termination_path = request.url.path in _SESSION_TERMINATION_PATHS
    try:
        session_data = get_session(session_id, touch=not is_termination_path)
    except SessionStoreUnavailableError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Session validation service is temporarily unavailable.",
        )

    if not session_data:
        clear_session_cookies(response, request=request)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is invalid or expired. Please log in again.",
        )

    user_id = session_data.get("user_id")
    if user_id is None:
        try:
            revoke_session(session_id)
        except Exception:
            pass
        clear_session_cookies(response, request=request)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session state.",
        )

    user = db.query(User).filter(User.id == int(user_id)).first()
    if user is None:
        try:
            revoke_session(session_id)
        except Exception:
            pass
        clear_session_cookies(response, request=request)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
        )

    if not user.is_active:
        try:
            revoke_all_user_sessions(int(user.id), reason="deactivated_account_access")
        except Exception:
            pass
        clear_session_cookies(response, request=request)
        record_audit_event(
            category="Security Events",
            event_type="ACCESS_DENIED",
            severity="Warning",
            actor_user_id=int(user.id),
            actor_username=user.username,
            actor_role=user.role,
            target_type="user",
            target_id=str(user.id),
            component="Authentication",
            outcome="Denied",
            ip_address=extract_client_ip(request),
            summary="Blocked API request from deactivated user account.",
            details={"reason": "account_disabled"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated. Contact an administrator.",
        )

    # Defense-in-depth (IAM.3.6 & IAM.4.4):
    # Enforce both role consistency and PostgreSQL auth_version fence so password changes,
    # role changes, account disables, and logout-all invalidate sessions immediately even
    # under concurrent requests or transient Redis revocation failures.
    session_auth_version = session_data.get("auth_version")
    db_auth_version = int(getattr(user, "auth_version", 1) or 1)
    if (
        session_data.get("role") != user.role
        or (session_auth_version is not None and int(session_auth_version) != db_auth_version)
        or (session_auth_version is None and db_auth_version != 1)
    ):
        try:
            revoke_session(session_id)
        except Exception:
            pass
        clear_session_cookies(response, request=request)
        record_audit_event(
            category="Security Events",
            event_type="SESSION_REVOKED",
            severity="Info",
            actor_user_id=int(user.id),
            actor_username=user.username,
            actor_role=user.role,
            target_type="session",
            target_id=str(user.id),
            component="SessionStore",
            outcome="Denied",
            ip_address=extract_client_ip(request),
            summary="Rejected stale session due to account role or auth_version change.",
            details={"reason": "auth_version_or_role_drift"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been invalidated due to an account security change. Please log in again.",
        )

    request.state.session = session_data
    request.state.current_user = user
    if not is_termination_path and session_data.get("cookie_needs_refresh"):
        request.state.refresh_session_cookies = session_data
    return user


class RoleChecker:
    """
    RBAC dependency factory for endpoint-level authorization.
    Enforces allowed roles (admin, user).
    """

    def __init__(self, allowed_roles: List[str]):
        self.allowed_roles = [
            r.value if hasattr(r, "value") else str(r) for r in allowed_roles
        ]

    def __call__(self, current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in self.allowed_roles:
            uid = getattr(current_user, "id", None)
            record_audit_event(
                category="Security Events",
                event_type="ACCESS_DENIED",
                severity="Warning",
                actor_user_id=int(uid) if uid is not None else None,
                actor_username=getattr(current_user, "username", None),
                actor_role=getattr(current_user, "role", None),
                target_type="rbac_policy",
                component="RBAC",
                outcome="Denied",
                summary=f"Role '{current_user.role}' denied access to restricted endpoint.",
                details={"required_roles": list(self.allowed_roles)},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Access denied: Role '{current_user.role}' is not authorized "
                    f"for this action. Required: {', '.join(self.allowed_roles)}"
                ),
            )
        return current_user


# IAM.4.1: Unified central RBAC dependencies (Default Deny, strict two-role model)
require_authenticated_user = RoleChecker([UserRole.admin.value, UserRole.user.value])
require_admin = RoleChecker([UserRole.admin.value])


def verify_ownership(resource_owner_id: Optional[int], current_user: User) -> bool:
    """
    Enforces strict Data Ownership Isolation (Deny by Default).
    - Only the exact owner (resource_owner_id == current_user.id) is permitted.
    - Administrators are NOT exempt: admin role governs global reference/system
      operations only and never grants access to other users' private data.
    - Legacy unowned resources (resource_owner_id is None) are isolated/quarantined.
    Raises HTTP 403 Forbidden otherwise.
    """
    if current_user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    if resource_owner_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Access denied: legacy unowned resource is isolated under the "
                "Deny-by-Default policy."
            ),
        )

    if resource_owner_id == current_user.id:
        return True

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=(
            "Access denied: Cross-user access is strictly prohibited, "
            "including for administrators."
        ),
    )


def get_optional_current_user(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> Optional[User]:
    """
    Extracts the authenticated user when a session cookie (or retired Bearer header) is present.
    Returns None ONLY when no credentials were supplied; rejects invalid/expired sessions or
    retired Bearer tokens with HTTP 401 so bad credentials are never silently downgraded.
    """
    has_cookie = bool(request.cookies.get(SESSION_COOKIE_NAME))
    has_auth_hdr = bool((request.headers.get("authorization") or "").strip())
    if not has_cookie and not has_auth_hdr:
        return None
    return get_current_user(request=request, response=response, db=db)


def verify_strict_scan_ownership(
    resource_owner_id: Optional[int],
    current_user: Optional[User],
) -> bool:
    """
    Strict per-user isolation for private scan findings and scan enrichment
    (Deny by Default, no anonymous exception, no environment escape hatch):
      - Anonymous access                                   -> HTTP 401 Unauthorized.
      - Legacy unowned scan (resource_owner_id is None)    -> HTTP 403 Forbidden.
      - Any user whose id != resource_owner_id (INCLUDING admin) -> HTTP 403 Forbidden.
      - Exact owner                                        -> allowed.
    """
    if current_user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to access scan data.",
        )
    if resource_owner_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Access denied: legacy unowned scan session is isolated under the "
                "Deny-by-Default policy."
            ),
        )
    if current_user.id != resource_owner_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Cross-user scan access is strictly prohibited.",
        )
    return True


def filter_by_ownership(query, model, current_user: User):
    """
    Scope SQLAlchemy queries strictly to the current user's own data for EVERY role.
    Rows with owner_id IS NULL (legacy) and other users' rows are always excluded.
    """
    return query.filter(model.owner_id == current_user.id)
