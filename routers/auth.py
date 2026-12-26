"""
Authentication, Profile, Password & Server-Side Session Router for YemenScan (IAM Phase 03–04).

Provides endpoints for:
- POST  /api/auth/register: Self-registration with default role 'user' (rate-limited, 409 on duplicate).
- POST  /api/auth/login: Credential verification, anti-user enumeration, backend rate
  limiting, session rotation (anti-fixation), and Redis Server-Side Session issuance
  bound to `users.auth_version` via HttpOnly/Secure/SameSite cookies + CSRF token.
- POST  /api/auth/logout: Revokes current server-side session in Redis and clears cookies.
- POST  /api/auth/logout-all: Atomically bumps `users.auth_version` in PostgreSQL and revokes
  every active Redis session across all devices.
- GET   /api/auth/me: Returns authenticated user profile (`full_name`, `updated_at`, etc.) and syncs CSRF token.
- PATCH /api/auth/me/profile: Updates personal profile (`full_name`, optional `email`) in PostgreSQL (IAM.4.2).
- POST  /api/auth/change-password: Verifies current password, hashes new password with Argon2id,
  bumps `users.auth_version`, and invalidates all active sessions across all devices (IAM.4.3).
- GET   /api/auth/sessions: Lists active multi-device session metadata (no raw tokens).

Note: JWT Access Tokens, Refresh Tokens, and `/api/auth/refresh` remain permanently
removed (IAM.3.8). Browser session logout/expiry NEVER cancels running background scans.
"""

from datetime import datetime, timezone
import logging
import re
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func
from sqlalchemy.orm import Session

from core.audit_service import record_audit_event
from core.dependencies import require_authenticated_user
from core.log_sanitizer import install_operational_log_sanitizer
from core.platform_settings import get_platform_settings
from core.security import (
    get_password_hash,
    validate_password_strength,
    verify_password,
)
from core.session_store import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    SessionStoreUnavailableError,
    check_auth_rate_limit,
    clear_session_cookies,
    create_session,
    extract_client_ip,
    list_user_sessions,
    reset_account_rate_limit,
    revoke_all_user_sessions,
    revoke_session,
    revoke_sessions_on_password_change,
    set_session_cookies,
)
from database import get_db
from models.user import User, UserRole

logger = logging.getLogger("yemenscan.auth")
install_operational_log_sanitizer(logger)

router = APIRouter(prefix="", tags=["Authentication & RBAC"])

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")
# Dummy Argon2id hash for constant-time mitigation against timing-based account enumeration
DUMMY_HASH = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$dGVzdGhhc2h2YWx1ZQ"


# ---------------------------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------------------------

class UserRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=3, max_length=50, description="Unique username")
    email: str = Field(..., max_length=255, description="Valid corporate or user email")
    password: str = Field(..., min_length=8, max_length=128, description="Strong password")
    full_name: Optional[str] = Field(default=None, max_length=255, description="Optional display name")

    @field_validator("username")
    @classmethod
    def validate_username(cls, v: str) -> str:
        clean = v.strip().lower()
        if not re.match(r"^[a-z0-9_-]+$", clean):
            raise ValueError("Username can only contain alphanumeric characters, underscores, and hyphens.")
        return clean

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        clean = v.strip().lower()
        if not EMAIL_REGEX.match(clean):
            raise ValueError("Invalid email format.")
        return clean

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = " ".join(v.strip().split())
        if not clean:
            return None
        if len(clean) < 2:
            raise ValueError("Full name must be at least 2 characters.")
        return clean[:255]

    @field_validator("password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        is_valid, msg = validate_password_strength(v)
        if not is_valid:
            raise ValueError(msg)
        return v


class UserLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username_or_email: str = Field(..., description="Username or registered email address")
    password: str = Field(..., min_length=1, description="Account password")


class ProfileUpdateRequest(BaseModel):
    """IAM.4.2: Strict profile update schema (forbids role, is_active, auth_version injection)."""

    model_config = ConfigDict(extra="forbid")

    full_name: Optional[str] = Field(default=None, min_length=2, max_length=255)
    email: Optional[str] = Field(default=None, max_length=255)

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = " ".join(v.strip().split())
        if len(clean) < 2:
            raise ValueError("Full name must be at least 2 characters.")
        if any(ord(ch) < 32 for ch in clean):
            raise ValueError("Full name contains invalid control characters.")
        return clean[:255]

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip().lower()
        if not EMAIL_REGEX.match(clean):
            raise ValueError("Invalid email format.")
        return clean


class ChangePasswordRequest(BaseModel):
    """IAM.4.3: Strict password change schema with Argon2id policy validation."""

    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)
    confirm_password: Optional[str] = Field(default=None, min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, v: str) -> str:
        is_valid, msg = validate_password_strength(v)
        if not is_valid:
            raise ValueError(msg)
        return v


class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    full_name: Optional[str] = None
    role: str
    is_active: bool
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class SessionAuthResponse(BaseModel):
    authenticated: bool = True
    csrf_token: str
    session_expires_in_seconds: int
    user: UserResponse


class ActiveSessionMetadata(BaseModel):
    session_ref: str
    created_at: Optional[str] = None
    last_seen_at: Optional[str] = None
    absolute_expires_at: Optional[str] = None
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    is_current: bool = False


class ActiveSessionsResponse(BaseModel):
    count: int
    sessions: List[ActiveSessionMetadata]


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register new user account",
    description="Registers a new platform user with the default role of 'user' and Argon2id password hashing.",
)
def register(
    payload: UserRegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """
    Registers a new user account with backend rate limiting (IAM.3.5).
    Always assigns default role 'user' (prevents self-escalation via extra='forbid').
    Returns HTTP 409 Conflict when username or email already exists (IAM.4.8).
    """
    client_ip = extract_client_ip(request)
    # IAM.5.5: Enforce server-approved self_registration_enabled policy
    platform_cfg = get_platform_settings(db)
    if not platform_cfg.self_registration_enabled:
        record_audit_event(
            category="Security Events",
            event_type="AUTH_REGISTER_DENIED",
            severity="Warning",
            actor_username=payload.username,
            component="Authentication",
            outcome="Denied",
            ip_address=client_ip,
            summary="Self-registration rejected because registration is disabled by system policy.",
            details={"reason": "self_registration_disabled"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Self-registration is currently disabled by the system administrator.",
        )

    try:
        allowed, retry_after = check_auth_rate_limit(
            scope="register",
            client_ip=client_ip,
        )
    except SessionStoreUnavailableError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is temporarily unavailable.",
        )

    if not allowed:
        record_audit_event(
            category="Security Events",
            event_type="AUTH_REGISTER_DENIED",
            severity="Warning",
            actor_username=payload.username,
            component="Authentication",
            outcome="Denied",
            ip_address=client_ip,
            summary="Registration rate limit exceeded.",
            details={"reason": "rate_limited", "retry_after": retry_after},
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many registration attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    existing_user = db.query(User).filter(
        (func.lower(User.username) == payload.username) | (func.lower(User.email) == payload.email)
    ).first()

    if existing_user:
        if existing_user.username.lower() == payload.username:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username is already taken",
            )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email address is already registered",
        )

    now = datetime.now(timezone.utc)
    hashed_pwd = get_password_hash(payload.password)
    new_user = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name,
        hashed_password=hashed_pwd,
        role=UserRole.user.value,
        is_active=True,
        auth_version=1,
        updated_at=now,
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    record_audit_event(
        category="Security Events",
        event_type="AUTH_REGISTER",
        severity="Info",
        actor_user_id=int(new_user.id),
        actor_username=new_user.username,
        actor_role=new_user.role,
        target_type="user",
        target_id=str(new_user.id),
        component="Authentication",
        outcome="Success",
        ip_address=client_ip,
        summary=f"Registered new user account '@{new_user.username}' with default role 'user'.",
        details={"role": new_user.role},
    )
    return new_user


@router.post(
    "/login",
    response_model=SessionAuthResponse,
    summary="User login with Redis Server-Side Session",
    description=(
        "Authenticates via username/email and password, enforces backend rate limiting, "
        "rotates session ID against Session Fixation, and issues HttpOnly session + CSRF cookies."
    ),
)
def login(
    payload: UserLoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    """
    Authenticates user and establishes a Redis-backed Server-Side Session bound to
    PostgreSQL `users.auth_version`. Returns uniform 'Invalid credentials' on failure.
    """
    identifier = payload.username_or_email.strip().lower()
    client_ip = extract_client_ip(request)

    try:
        allowed, retry_after = check_auth_rate_limit(
            scope="login",
            client_ip=client_ip,
            identifier=identifier,
        )
    except SessionStoreUnavailableError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is temporarily unavailable.",
        )

    if not allowed:
        record_audit_event(
            category="Security Events",
            event_type="AUTH_LOGIN_RATE_LIMITED",
            severity="Warning",
            actor_username=identifier,
            component="Authentication",
            outcome="Denied",
            ip_address=client_ip,
            summary="Login rate limit exceeded.",
            details={"retry_after": retry_after},
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    user = db.query(User).filter(
        (func.lower(User.username) == identifier) | (func.lower(User.email) == identifier)
    ).first()

    if not user:
        verify_password("dummy_password_for_timing", DUMMY_HASH)
        record_audit_event(
            category="Security Events",
            event_type="AUTH_LOGIN_FAILED",
            severity="Warning",
            actor_username=identifier,
            component="Authentication",
            outcome="Failed",
            ip_address=client_ip,
            summary="Failed login attempt (invalid credentials).",
            details={"reason": "invalid_credentials"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    if not verify_password(payload.password, user.hashed_password):
        record_audit_event(
            category="Security Events",
            event_type="AUTH_LOGIN_FAILED",
            severity="Warning",
            actor_user_id=int(user.id),
            actor_username=user.username,
            actor_role=user.role,
            target_type="user",
            target_id=str(user.id),
            component="Authentication",
            outcome="Failed",
            ip_address=client_ip,
            summary=f"Failed login attempt for '@{user.username}' (invalid credentials).",
            details={"reason": "invalid_credentials"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    if not user.is_active:
        record_audit_event(
            category="Security Events",
            event_type="AUTH_LOGIN_DENIED",
            severity="Warning",
            actor_user_id=int(user.id),
            actor_username=user.username,
            actor_role=user.role,
            target_type="user",
            target_id=str(user.id),
            component="Authentication",
            outcome="Denied",
            ip_address=client_ip,
            summary=f"Denied login attempt for disabled account '@{user.username}'.",
            details={"reason": "account_disabled"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated. Please contact an administrator.",
        )

    # IAM.3.4 & IAM.5.5: Rotate session ID on login & honor server-approved idle TTL setting
    platform_cfg = get_platform_settings(db)
    configured_idle_ttl = int(platform_cfg.session_idle_ttl_minutes) * 60
    prior_sid = request.cookies.get(SESSION_COOKIE_NAME) if request is not None else None
    try:
        if prior_sid:
            revoke_session(prior_sid)
        session_data = create_session(
            user_id=int(user.id),
            username=user.username,
            role=user.role,
            auth_version=int(getattr(user, "auth_version", 1) or 1),
            ip_address=client_ip,
            user_agent=(request.headers.get("user-agent") if request is not None else None),
            idle_ttl_seconds=configured_idle_ttl,
        )
    except SessionStoreUnavailableError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Session store is temporarily unavailable. Login failed safely.",
        )

    reset_account_rate_limit(scope="login", identifier=identifier)
    set_session_cookies(response, session_data, request=request)
    response.headers[CSRF_HEADER_NAME] = str(session_data["csrf_token"])
    record_audit_event(
        category="Security Events",
        event_type="AUTH_LOGIN_SUCCESS",
        severity="Info",
        actor_user_id=int(user.id),
        actor_username=user.username,
        actor_role=user.role,
        target_type="session",
        target_id=str(user.id),
        component="Authentication",
        outcome="Success",
        ip_address=client_ip,
        summary=f"User '@{user.username}' authenticated via server-side session.",
        details={"session_rotated": bool(prior_sid), "idle_ttl_seconds": int(session_data["ttl_seconds"])},
    )

    return SessionAuthResponse(
        authenticated=True,
        csrf_token=str(session_data["csrf_token"]),
        session_expires_in_seconds=int(session_data["ttl_seconds"]),
        user=UserResponse.model_validate(user),
    )


@router.post(
    "/logout",
    summary="Log out current session",
    description="Revokes the active Redis server-side session and clears session/CSRF cookies. Does not cancel running scans.",
)
def logout(
    request: Request,
    response: Response,
    current_user: User = Depends(require_authenticated_user),
):
    sid = request.cookies.get(SESSION_COOKIE_NAME)
    try:
        if sid:
            revoke_session(sid)
    except SessionStoreUnavailableError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Session store is temporarily unavailable.",
        )
    clear_session_cookies(response, request=request)
    record_audit_event(
        category="Security Events",
        event_type="AUTH_LOGOUT",
        severity="Info",
        actor_user_id=int(current_user.id),
        actor_username=current_user.username,
        actor_role=current_user.role,
        target_type="session",
        target_id=str(current_user.id),
        component="Authentication",
        outcome="Success",
        ip_address=extract_client_ip(request),
        summary=f"User '@{current_user.username}' logged out of current session.",
    )
    return {"status": "logged_out"}


@router.post(
    "/logout-all",
    summary="Log out all sessions across all devices",
    description="Atomically increments auth_version and revokes every active Redis server-side session across all devices.",
)
def logout_all(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    # IAM.4.4: Increment PostgreSQL auth_version first so sessions are invalidated even if Redis revocation fails
    locked = db.query(User).filter(User.id == current_user.id).with_for_update().first()
    if locked is not None:
        locked.auth_version = int(getattr(locked, "auth_version", 1) or 1) + 1
        locked.updated_at = datetime.now(timezone.utc)
        db.commit()

    revoked = 0
    try:
        revoked = revoke_all_user_sessions(int(current_user.id), reason="user_logout_all")
    except SessionStoreUnavailableError:
        logger.warning(
            "Redis unavailable during logout-all for user_id=%s; auth_version fence in PostgreSQL invalidated all sessions.",
            current_user.id,
        )
    clear_session_cookies(response, request=request)
    record_audit_event(
        category="Security Events",
        event_type="AUTH_LOGOUT_ALL",
        severity="Info",
        actor_user_id=int(current_user.id),
        actor_username=current_user.username,
        actor_role=current_user.role,
        target_type="session",
        target_id=str(current_user.id),
        component="SessionStore",
        outcome="Success",
        ip_address=extract_client_ip(request),
        summary=f"User '@{current_user.username}' revoked all active sessions across all devices.",
        details={"revoked_sessions": revoked},
    )
    return {"status": "logged_out_all", "revoked_sessions": revoked}


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get current user profile",
    description="Returns identity, full_name, email, and assigned RBAC role of the currently authenticated user.",
)
def get_me(
    request: Request,
    response: Response,
    current_user: User = Depends(require_authenticated_user),
):
    session_data = getattr(request.state, "session", None)
    if isinstance(session_data, dict) and session_data.get("csrf_token"):
        response.headers[CSRF_HEADER_NAME] = str(session_data["csrf_token"])
    return current_user


@router.patch(
    "/me/profile",
    response_model=UserResponse,
    summary="Update personal profile in PostgreSQL (IAM.4.2)",
    description="Updates the authenticated user's full_name (and optionally email) in PostgreSQL without allowing role or status changes.",
)
def update_my_profile(
    payload: ProfileUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    if payload.full_name is None and payload.email is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide at least one profile field to update (full_name or email).",
        )

    user_row = db.query(User).filter(User.id == current_user.id).with_for_update().first()
    if user_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if payload.email is not None and payload.email != user_row.email.lower():
        conflict = (
            db.query(User)
            .filter(func.lower(User.email) == payload.email, User.id != user_row.id)
            .first()
        )
        if conflict is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email address is already registered to another account.",
            )
        user_row.email = payload.email

    if payload.full_name is not None:
        user_row.full_name = payload.full_name

    user_row.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user_row)
    changed_fields = [f for f in ("full_name", "email") if getattr(payload, f) is not None]
    record_audit_event(
        category="Security Events",
        event_type="PROFILE_UPDATED",
        severity="Info",
        actor_user_id=int(user_row.id),
        actor_username=user_row.username,
        actor_role=user_row.role,
        target_type="user",
        target_id=str(user_row.id),
        component="UserManagement",
        outcome="Success",
        summary=f"User '@{user_row.username}' updated personal profile fields.",
        details={"updated_fields": changed_fields},
    )
    return user_row


@router.post(
    "/change-password",
    summary="Change password and invalidate all active sessions (IAM.4.3)",
    description=(
        "Verifies the current password, hashes the new password using Argon2id, "
        "increments auth_version in PostgreSQL, and revokes all active sessions across all devices."
    ),
)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    if payload.confirm_password is not None and payload.new_password != payload.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password and confirmation do not match.",
        )

    user_row = db.query(User).filter(User.id == current_user.id).with_for_update().first()
    if user_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    if not verify_password(payload.current_password, user_row.hashed_password):
        record_audit_event(
            category="Security Events",
            event_type="PASSWORD_CHANGE_FAILED",
            severity="Warning",
            actor_user_id=int(user_row.id),
            actor_username=user_row.username,
            actor_role=user_row.role,
            target_type="user",
            target_id=str(user_row.id),
            component="Authentication",
            outcome="Failed",
            ip_address=extract_client_ip(request),
            summary=f"Password change rejected for '@{user_row.username}' due to invalid current password.",
            details={"reason": "invalid_current_password"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )

    if verify_password(payload.new_password, user_row.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from your current password.",
        )

    user_row.hashed_password = get_password_hash(payload.new_password)
    user_row.auth_version = int(getattr(user_row, "auth_version", 1) or 1) + 1
    user_row.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user_row)

    # IAM.4.3 & IAM.4.4: Revoke all Redis sessions; auth_version bump guarantees invalidation even if Redis fails
    revoked = 0
    try:
        revoked = revoke_sessions_on_password_change(int(user_row.id))
    except SessionStoreUnavailableError:
        logger.warning(
            "Redis unavailable while revoking sessions after password change for user_id=%s; auth_version fence enforced.",
            user_row.id,
        )

    clear_session_cookies(response, request=request)
    record_audit_event(
        category="Security Events",
        event_type="PASSWORD_CHANGED",
        severity="Info",
        actor_user_id=int(user_row.id),
        actor_username=user_row.username,
        actor_role=user_row.role,
        target_type="user",
        target_id=str(user_row.id),
        component="Authentication",
        outcome="Success",
        ip_address=extract_client_ip(request),
        summary=f"User '@{user_row.username}' changed password (Argon2id) and invalidated all active sessions.",
        details={"revoked_sessions": revoked},
    )
    return {
        "status": "password_changed",
        "reauth_required": True,
        "revoked_sessions": revoked,
        "message": "Password updated successfully. All active sessions have been invalidated; please log in again.",
    }


@router.get(
    "/sessions",
    response_model=ActiveSessionsResponse,
    summary="List active sessions for current user",
    description="Returns non-sensitive metadata for active sessions across devices (never exposes raw session IDs or CSRF tokens).",
)
def get_active_sessions(
    request: Request,
    current_user: User = Depends(require_authenticated_user),
):
    current_sid = request.cookies.get(SESSION_COOKIE_NAME)
    try:
        items = list_user_sessions(int(current_user.id), current_session_id=current_sid)
    except SessionStoreUnavailableError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Session store is temporarily unavailable.",
        )
    return ActiveSessionsResponse(
        count=len(items),
        sessions=[ActiveSessionMetadata(**item) for item in items],
    )
