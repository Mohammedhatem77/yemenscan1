"""
Server-Side Session Management, CSRF Protection, Cookie Security & Auth Rate Limiting
backed by Redis for YemenScan (IAM Phase 03 — IAM.3.1 through IAM.3.6).

Security Guarantees:
- Fail-Closed: raises `SessionStoreUnavailableError` if Redis cannot be reached;
  authentication NEVER silently falls back to JWT, local state, or anonymous access.
- Cryptographically random 256-bit session IDs and CSRF tokens (`secrets.token_urlsafe(32)`).
- Enforces both sliding idle expiration (`SESSION_IDLE_TTL_SECONDS`) and absolute
  maximum lifetime (`SESSION_ABSOLUTE_TTL_SECONDS`).
- Multi-device session tracking via `yemscan:user_sessions:<user_id>` for instant
  account-wide revocation on role change, account deactivation, logout-all, or
  password change (Phase 04 hook `revoke_sessions_on_password_change`).
- Constant-time CSRF verification (`hmac.compare_digest`).
- Environment-aware Cookie flags (`HttpOnly`, `Secure`, `SameSite`).
- Redis-backed backend rate limiting for `/api/auth/login` and `/api/auth/register`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from dotenv import load_dotenv
from fastapi import Request, Response

from core.log_sanitizer import install_operational_log_sanitizer

load_dotenv()

logger = logging.getLogger("yemenscan.session_store")
install_operational_log_sanitizer(logger)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

SESSION_COOKIE_NAME: str = (os.getenv("SESSION_COOKIE_NAME") or "yemscan_session").strip()
CSRF_COOKIE_NAME: str = (os.getenv("CSRF_COOKIE_NAME") or "yemscan_csrf").strip()
CSRF_HEADER_NAME: str = "X-CSRF-Token"

SESSION_IDLE_TTL_SECONDS: int = max(60, int(os.getenv("SESSION_IDLE_TTL_SECONDS", "1800")))
SESSION_ABSOLUTE_TTL_SECONDS: int = max(
    SESSION_IDLE_TTL_SECONDS,
    int(os.getenv("SESSION_ABSOLUTE_TTL_SECONDS", "28800")),
)
SESSION_COOKIE_REFRESH_INTERVAL_SECONDS: int = max(
    1, int(os.getenv("SESSION_COOKIE_REFRESH_INTERVAL_SECONDS", "60"))
)

_RAW_SAMESITE = (os.getenv("SESSION_COOKIE_SAMESITE") or "lax").strip().lower()
SESSION_COOKIE_SAMESITE: str = _RAW_SAMESITE if _RAW_SAMESITE in ("lax", "strict", "none") else "lax"

AUTH_LOGIN_RATE_LIMIT_IP: int = max(1, int(os.getenv("AUTH_LOGIN_RATE_LIMIT_IP", "10")))
AUTH_LOGIN_RATE_LIMIT_ACCOUNT: int = max(1, int(os.getenv("AUTH_LOGIN_RATE_LIMIT_ACCOUNT", "6")))
AUTH_LOGIN_RATE_WINDOW_SECONDS: int = max(10, int(os.getenv("AUTH_LOGIN_RATE_WINDOW_SECONDS", "300")))

AUTH_REGISTER_RATE_LIMIT_IP: int = max(1, int(os.getenv("AUTH_REGISTER_RATE_LIMIT_IP", "5")))
AUTH_REGISTER_RATE_WINDOW_SECONDS: int = max(10, int(os.getenv("AUTH_REGISTER_RATE_WINDOW_SECONDS", "600")))

_SESSION_KEY_PREFIX = "yemscan:session:"
_USER_SESSIONS_PREFIX = "yemscan:user_sessions:"
_RATE_LIMIT_PREFIX = "yemscan:rl:auth:"
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")

_CLIENT_OVERRIDE = None
_REDIS_CLIENT = None
_REDIS_CLIENT_URL: Optional[str] = None


class SessionStoreUnavailableError(RuntimeError):
    """Raised whenever Redis cannot validate or persist session / rate-limit state (Fail-Closed)."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _hash_key_part(raw: str) -> str:
    return hashlib.sha256((raw or "").strip().lower().encode("utf-8")).hexdigest()[:24]


def _resolve_session_redis_url() -> str:
    explicit = (os.getenv("SESSION_REDIS_URL") or "").strip()
    if explicit:
        return explicit
    from core.celery_app import REDIS_URL

    return REDIS_URL


def set_redis_client_override(client: Any) -> None:
    """Testing hook to inject an isolated Redis client / fake store in unit tests."""
    global _CLIENT_OVERRIDE
    _CLIENT_OVERRIDE = client


def _get_redis_client():
    """Returns a pooled authenticated Redis client or raises `SessionStoreUnavailableError` (Fail-Closed)."""
    global _REDIS_CLIENT, _REDIS_CLIENT_URL
    if _CLIENT_OVERRIDE is not None:
        return _CLIENT_OVERRIDE
    try:
        import redis

        url = _resolve_session_redis_url()
        if _REDIS_CLIENT is None or _REDIS_CLIENT_URL != url:
            _REDIS_CLIENT = redis.Redis.from_url(
                url,
                decode_responses=True,
                socket_connect_timeout=3.0,
                socket_timeout=3.0,
                retry_on_timeout=False,
            )
            _REDIS_CLIENT_URL = url
        return _REDIS_CLIENT
    except Exception as exc:
        logger.error("Redis session client initialization failed.")
        raise SessionStoreUnavailableError("Session store is unavailable.") from exc


def ping_session_store() -> bool:
    """Checks Redis session store reachability."""
    try:
        client = _get_redis_client()
        return bool(client.ping())
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Cookie Policy Helpers (IAM.3.3)
# ---------------------------------------------------------------------------

def resolve_cookie_secure(request: Optional[Request] = None) -> bool:
    """
    Determines the Cookie `Secure` attribute according to runtime environment:
    - Explicit `SESSION_COOKIE_SECURE=true/1` -> True
    - Explicit `SESSION_COOKIE_SECURE=false/0` -> False
    - Auto (default): True in production/staging or HTTPS (including X-Forwarded-Proto=https);
      False only on local plain HTTP loopback (`localhost` / `127.0.0.1` / `testserver`).
    """
    explicit = (os.getenv("SESSION_COOKIE_SECURE") or "auto").strip().lower()
    if explicit in ("1", "true", "yes", "on"):
        return True
    if explicit in ("0", "false", "no", "off"):
        return False

    env_mode = (
        os.getenv("APP_ENV") or os.getenv("YEMENSCAN_ENV") or os.getenv("ENVIRONMENT") or ""
    ).strip().lower()
    if env_mode in ("prod", "production", "staging"):
        return True

    if request is not None:
        fwd_proto = (request.headers.get("x-forwarded-proto") or "").strip().lower()
        if fwd_proto == "https" or request.url.scheme == "https":
            return True
        host = (request.url.hostname or "").strip().lower()
        if host in ("localhost", "127.0.0.1", "::1", "testserver"):
            return False
        return True

    return True


def _strip_cookie_headers(response: Response, cookie_names: Tuple[str, ...]) -> None:
    """Removes any existing Set-Cookie headers for `cookie_names` to avoid duplicates."""
    raw_headers = getattr(response, "raw_headers", None)
    if not isinstance(raw_headers, list) or not raw_headers:
        return
    prefixes = tuple(f"{name}=".encode("latin-1") for name in cookie_names)
    response.raw_headers = [
        (k, v)
        for k, v in raw_headers
        if not (k.lower() == b"set-cookie" and v.startswith(prefixes))
    ]


def response_has_session_cookie_header(response: Response) -> bool:
    """Returns True if `response` already emits a Set-Cookie header for the session cookie."""
    prefix = f"{SESSION_COOKIE_NAME}=".encode("latin-1")
    for k, v in getattr(response, "raw_headers", []) or []:
        if k.lower() == b"set-cookie" and v.startswith(prefix):
            return True
    return False


def set_session_cookies(
    response: Response,
    session_data: Dict[str, Any],
    request: Optional[Request] = None,
) -> None:
    """Attaches HttpOnly session cookie and companion CSRF cookie to `response`."""
    _strip_cookie_headers(response, (SESSION_COOKIE_NAME, CSRF_COOKIE_NAME))
    secure_flag = resolve_cookie_secure(request)
    samesite = SESSION_COOKIE_SAMESITE
    if samesite == "none" and not secure_flag:
        samesite = "lax"

    max_age = int(session_data.get("ttl_seconds") or SESSION_IDLE_TTL_SECONDS)

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=str(session_data["session_id"]),
        httponly=True,
        secure=secure_flag,
        samesite=samesite,
        path="/",
        max_age=max_age,
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=str(session_data["csrf_token"]),
        httponly=False,
        secure=secure_flag,
        samesite=samesite,
        path="/",
        max_age=max_age,
    )


def clear_session_cookies(
    response: Response,
    request: Optional[Request] = None,
) -> None:
    """Clears both session and CSRF cookies cleanly."""
    _strip_cookie_headers(response, (SESSION_COOKIE_NAME, CSRF_COOKIE_NAME))
    secure_flag = resolve_cookie_secure(request)
    samesite = SESSION_COOKIE_SAMESITE
    if samesite == "none" and not secure_flag:
        samesite = "lax"
    for cookie_name, is_httponly in ((SESSION_COOKIE_NAME, True), (CSRF_COOKIE_NAME, False)):
        response.delete_cookie(
            key=cookie_name,
            path="/",
            httponly=is_httponly,
            secure=secure_flag,
            samesite=samesite,
        )


# ---------------------------------------------------------------------------
# Server-Side Session Operations (IAM.3.1 & IAM.3.6)
# ---------------------------------------------------------------------------

def _session_key(session_id: str) -> str:
    return f"{_SESSION_KEY_PREFIX}{session_id}"


def _user_sessions_key(user_id: int) -> str:
    return f"{_USER_SESSIONS_PREFIX}{int(user_id)}"


def is_valid_session_id_format(session_id: Optional[str]) -> bool:
    return isinstance(session_id, str) and bool(_SAFE_TOKEN_RE.match(session_id))


def create_session(
    *,
    user_id: int,
    username: str,
    role: str,
    auth_version: int = 1,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    idle_ttl_seconds: Optional[int] = None,
    absolute_ttl_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Creates a new Redis-backed server-side session with 256-bit random session_id
    and bound 256-bit csrf_token, indexed under the user's multi-device set.
    """
    abs_ttl = max(60, int(absolute_ttl_seconds or SESSION_ABSOLUTE_TTL_SECONDS))
    idle_ttl = min(abs_ttl, max(60, int(idle_ttl_seconds or SESSION_IDLE_TTL_SECONDS)))

    now = _utc_now()
    abs_exp = now + timedelta(seconds=abs_ttl)
    session_id = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)

    record: Dict[str, Any] = {
        "session_id": session_id,
        "user_id": int(user_id),
        "username": str(username),
        "role": str(role),
        "auth_version": int(auth_version),
        "csrf_token": csrf_token,
        "created_at": now.isoformat(),
        "last_seen_at": now.isoformat(),
        "cookie_refreshed_at": now.isoformat(),
        "cookie_max_age_seconds": idle_ttl,
        "absolute_expires_at": abs_exp.isoformat(),
        "idle_ttl_seconds": idle_ttl,
        "ip_address": (ip_address or "")[:64] or None,
        "user_agent": (user_agent or "")[:200] or None,
    }

    try:
        client = _get_redis_client()
        pipe = client.pipeline()
        pipe.set(_session_key(session_id), json.dumps(record), ex=idle_ttl)
        pipe.sadd(_user_sessions_key(user_id), session_id)
        pipe.expire(_user_sessions_key(user_id), abs_ttl + 300)
        pipe.execute()
    except SessionStoreUnavailableError:
        raise
    except Exception as exc:
        logger.error("Failed to create Redis server-side session for user_id=%s.", user_id)
        raise SessionStoreUnavailableError("Failed to persist session in Redis.") from exc

    return {**record, "ttl_seconds": idle_ttl, "cookie_needs_refresh": False}


def get_session(
    session_id: Optional[str],
    *,
    touch: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    Retrieves and validates a Redis server-side session.
    Enforces absolute expiration and updates sliding idle TTL when `touch=True`.
    Raises `SessionStoreUnavailableError` if Redis is unreachable (Fail-Closed).
    """
    if not is_valid_session_id_format(session_id):
        return None
    assert session_id is not None

    try:
        client = _get_redis_client()
        raw = client.get(_session_key(session_id))
    except SessionStoreUnavailableError:
        raise
    except Exception as exc:
        logger.error("Failed to read session from Redis.")
        raise SessionStoreUnavailableError("Session validation store is unavailable.") from exc

    if not raw:
        return None

    try:
        record = json.loads(raw)
        if not isinstance(record, dict) or record.get("session_id") != session_id:
            return None
        abs_exp = datetime.fromisoformat(str(record["absolute_expires_at"]))
    except Exception:
        return None

    now = _utc_now()
    remaining_abs = int((abs_exp - now).total_seconds())
    if remaining_abs <= 0:
        try:
            revoke_session(session_id)
        except Exception:
            pass
        return None

    idle_ttl = max(60, int(record.get("idle_ttl_seconds") or SESSION_IDLE_TTL_SECONDS))
    next_ttl = min(idle_ttl, remaining_abs)
    cookie_needs_refresh = False

    if touch:
        effective_interval = min(SESSION_COOKIE_REFRESH_INTERVAL_SECONDS, max(1, idle_ttl // 3))
        raw_refreshed_at = record.get("cookie_refreshed_at")
        if not raw_refreshed_at:
            cookie_needs_refresh = True
        else:
            try:
                refreshed_dt = datetime.fromisoformat(str(raw_refreshed_at))
                if (now - refreshed_dt).total_seconds() >= effective_interval:
                    cookie_needs_refresh = True
            except Exception:
                cookie_needs_refresh = True

        prev_max_age = record.get("cookie_max_age_seconds")
        if prev_max_age is not None:
            try:
                if next_ttl < int(prev_max_age) - effective_interval:
                    cookie_needs_refresh = True
            except (TypeError, ValueError):
                cookie_needs_refresh = True

        if cookie_needs_refresh:
            record["cookie_refreshed_at"] = now.isoformat()
            record["cookie_max_age_seconds"] = next_ttl

        record["last_seen_at"] = now.isoformat()
        try:
            client.set(_session_key(session_id), json.dumps(record), ex=next_ttl)
        except Exception as exc:
            logger.error("Failed to refresh sliding TTL for session in Redis.")
            raise SessionStoreUnavailableError("Session store refresh failed.") from exc

    record["ttl_seconds"] = next_ttl
    record["cookie_needs_refresh"] = cookie_needs_refresh
    return record


def revoke_session(session_id: Optional[str]) -> bool:
    """Immediately invalidates a single session ID in Redis and unlinks it from the user's index."""
    if not is_valid_session_id_format(session_id):
        return False
    assert session_id is not None

    try:
        client = _get_redis_client()
        raw = client.get(_session_key(session_id))
        user_id = None
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and parsed.get("user_id") is not None:
                    user_id = int(parsed["user_id"])
            except Exception:
                user_id = None
        pipe = client.pipeline()
        pipe.delete(_session_key(session_id))
        if user_id is not None:
            pipe.srem(_user_sessions_key(user_id), session_id)
        results = pipe.execute()
        return bool(results and results[0])
    except SessionStoreUnavailableError:
        raise
    except Exception as exc:
        logger.error("Failed to revoke session in Redis.")
        raise SessionStoreUnavailableError("Session revocation failed.") from exc


def revoke_all_user_sessions(
    user_id: int,
    *,
    reason: str = "security_event",
    except_session_id: Optional[str] = None,
) -> int:
    """
    Revokes ALL active server-side sessions for `user_id` across all devices (IAM.3.6).
    Optionally keeps `except_session_id` alive (e.g., current device after password change).
    """
    uid = int(user_id)
    try:
        client = _get_redis_client()
        u_key = _user_sessions_key(uid)
        members = list(client.smembers(u_key) or [])
        revoked = 0
        pipe = client.pipeline()
        for sid in members:
            if except_session_id and hmac.compare_digest(str(sid), str(except_session_id)):
                continue
            pipe.delete(_session_key(str(sid)))
            pipe.srem(u_key, str(sid))
            revoked += 1
        if not except_session_id:
            pipe.delete(u_key)
        pipe.execute()
        logger.info("Revoked %d active sessions for user_id=%s (reason=%s).", revoked, uid, reason)
        return revoked
    except SessionStoreUnavailableError:
        raise
    except Exception as exc:
        logger.error("Failed to revoke all sessions for user_id=%s (reason=%s).", uid, reason)
        raise SessionStoreUnavailableError("Account-wide session revocation failed.") from exc


def revoke_sessions_on_password_change(
    user_id: int,
    *,
    keep_session_id: Optional[str] = None,
) -> int:
    """
    Reusable IAM.3.6 / Phase 04 hook to invalidate all sessions of an account
    immediately upon password change or administrative password reset.
    """
    return revoke_all_user_sessions(
        user_id,
        reason="password_changed",
        except_session_id=keep_session_id,
    )


def list_user_sessions(
    user_id: int,
    *,
    current_session_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Returns safe metadata for active sessions of `user_id` (multi-device visibility).
    Never exposes raw `session_id` or `csrf_token`.
    """
    uid = int(user_id)
    try:
        client = _get_redis_client()
        u_key = _user_sessions_key(uid)
        members = list(client.smembers(u_key) or [])
    except SessionStoreUnavailableError:
        raise
    except Exception as exc:
        raise SessionStoreUnavailableError("Failed to list user sessions.") from exc

    active: List[Dict[str, Any]] = []
    stale: List[str] = []
    now = _utc_now()
    for sid in members:
        raw = client.get(_session_key(str(sid)))
        if not raw:
            stale.append(str(sid))
            continue
        try:
            rec = json.loads(raw)
            abs_exp = datetime.fromisoformat(str(rec["absolute_expires_at"]))
            if abs_exp <= now:
                stale.append(str(sid))
                client.delete(_session_key(str(sid)))
                continue
            active.append({
                "session_ref": hashlib.sha256(str(sid).encode("utf-8")).hexdigest()[:12],
                "created_at": rec.get("created_at"),
                "last_seen_at": rec.get("last_seen_at"),
                "absolute_expires_at": rec.get("absolute_expires_at"),
                "ip_address": rec.get("ip_address"),
                "user_agent": rec.get("user_agent"),
                "is_current": bool(
                    current_session_id and hmac.compare_digest(str(sid), str(current_session_id))
                ),
            })
        except Exception:
            stale.append(str(sid))

    if stale:
        try:
            client.srem(u_key, *stale)
        except Exception:
            pass

    active.sort(key=lambda x: str(x.get("last_seen_at") or ""), reverse=True)
    return active


# ---------------------------------------------------------------------------
# CSRF Verification (IAM.3.4)
# ---------------------------------------------------------------------------

def verify_csrf_token(
    session_data: Dict[str, Any],
    header_token: Optional[str],
    cookie_token: Optional[str] = None,
) -> bool:
    """
    Constant-time verification of CSRF token against the server-side Redis session's
    bound `csrf_token` (and matching double-submit cookie when present).
    """
    expected = session_data.get("csrf_token")
    if not isinstance(expected, str) or not expected:
        return False
    if not isinstance(header_token, str) or not header_token.strip():
        return False
    clean_hdr = header_token.strip()
    if not hmac.compare_digest(expected, clean_hdr):
        return False
    if cookie_token is not None and not hmac.compare_digest(expected, cookie_token.strip()):
        return False
    return True


# ---------------------------------------------------------------------------
# Backend Auth Rate Limiting (IAM.3.5)
# ---------------------------------------------------------------------------

def extract_client_ip(request: Optional[Request]) -> str:
    if request is None:
        return "unknown"
    if request.client and request.client.host:
        return str(request.client.host)
    return "unknown"


def check_auth_rate_limit(
    *,
    scope: str,
    client_ip: str,
    identifier: Optional[str] = None,
) -> Tuple[bool, int]:
    """
    Enforces Redis-backed fixed-window rate limits for authentication endpoints
    (`login` and `register`). Returns `(allowed, retry_after_seconds)`.
    Fails closed (`SessionStoreUnavailableError`) if Redis is unavailable.
    """
    scope_clean = scope.strip().lower()
    if scope_clean == "login":
        ip_limit = AUTH_LOGIN_RATE_LIMIT_IP
        id_limit = AUTH_LOGIN_RATE_LIMIT_ACCOUNT
        window = AUTH_LOGIN_RATE_WINDOW_SECONDS
    elif scope_clean == "register":
        ip_limit = AUTH_REGISTER_RATE_LIMIT_IP
        id_limit = None
        window = AUTH_REGISTER_RATE_WINDOW_SECONDS
    else:
        raise ValueError(f"Unknown auth rate-limit scope: {scope!r}")

    ip_key = f"{_RATE_LIMIT_PREFIX}{scope_clean}:ip:{_hash_key_part(client_ip)}"
    id_key = (
        f"{_RATE_LIMIT_PREFIX}{scope_clean}:id:{_hash_key_part(identifier)}"
        if (id_limit is not None and identifier)
        else None
    )

    try:
        client = _get_redis_client()
        pipe = client.pipeline()
        pipe.incr(ip_key)
        pipe.ttl(ip_key)
        if id_key:
            pipe.incr(id_key)
            pipe.ttl(id_key)
        res = pipe.execute()

        ip_count = int(res[0])
        ip_ttl = int(res[1])
        if ip_count == 1 or ip_ttl < 0:
            client.expire(ip_key, window)
            ip_ttl = window

        id_count = 0
        id_ttl = 0
        if id_key:
            id_count = int(res[2])
            id_ttl = int(res[3])
            if id_count == 1 or id_ttl < 0:
                client.expire(id_key, window)
                id_ttl = window

        if ip_count > ip_limit:
            return False, max(1, ip_ttl)
        if id_key and id_limit is not None and id_count > id_limit:
            return False, max(1, id_ttl)
        return True, 0
    except SessionStoreUnavailableError:
        raise
    except Exception as exc:
        logger.error("Auth rate-limiter failed against Redis (scope=%s).", scope_clean)
        raise SessionStoreUnavailableError("Authentication rate-limit store is unavailable.") from exc


def reset_account_rate_limit(*, scope: str, identifier: Optional[str]) -> None:
    """Resets the per-account login failure counter upon successful authentication."""
    if not identifier:
        return
    key = f"{_RATE_LIMIT_PREFIX}{scope.strip().lower()}:id:{_hash_key_part(identifier)}"
    try:
        client = _get_redis_client()
        client.delete(key)
    except Exception:
        pass
