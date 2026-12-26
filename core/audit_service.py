"""
Central Security & Administrative Audit Logging Service for YemenScan (IAM.5.1 & IAM.5.2).

Guarantees:
- Persists append-only audit records into PostgreSQL `audit_logs` in an isolated
  short-lived transaction so denied/failed security events survive route rollbacks.
- Strictly sanitizes summaries and structured details, stripping passwords, session IDs,
  CSRF tokens, API keys, raw scan targets/URLs, and scan findings before storage.
- Provides read-only search, filtering, and pagination for Admin Logs (`IAM.5.6`).
"""

from __future__ import annotations

from datetime import datetime, timezone
import logging
import secrets
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import or_
from sqlalchemy.orm import Session

from core.log_sanitizer import install_operational_log_sanitizer, sanitize_log_text
from database import SessionLocal
from models.audit import AuditLog

logger = logging.getLogger("yemenscan.audit")
install_operational_log_sanitizer(logger)

VALID_CATEGORIES = frozenset({"Security Events", "Administrative Actions", "Operational Events"})
VALID_OUTCOMES = frozenset({"Success", "Denied", "Failed"})
VALID_SEVERITIES = frozenset({"Info", "Warning", "High", "Critical"})

_FORBIDDEN_DETAIL_KEY_SUBSTRINGS = (
    "password",
    "passwd",
    "secret",
    "token",
    "cookie",
    "session_id",
    "csrf",
    "api_key",
    "apikey",
    "authorization",
    "private_key",
    "kek",
    "dek",
    "target_domain",
    "target_url",
    "affected_url",
    "raw_output",
    "finding",
    "evidence",
)


def _sanitize_audit_value(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "[TRUNCATED]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return sanitize_log_text(value)[:300]
    if isinstance(value, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in value.items():
            k_str = str(k)[:80]
            k_low = k_str.lower()
            if any(bad in k_low for bad in _FORBIDDEN_DETAIL_KEY_SUBSTRINGS):
                cleaned[k_str] = "[REDACTED]"
            else:
                cleaned[k_str] = _sanitize_audit_value(v, depth + 1)
        return cleaned
    if isinstance(value, (list, tuple, set)):
        return [_sanitize_audit_value(item, depth + 1) for item in list(value)[:30]]
    return sanitize_log_text(str(value))[:300]


def _generate_event_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    return f"AUD-{ts}-{secrets.token_hex(4).upper()}"


def record_audit_event(
    *,
    category: str,
    event_type: str,
    outcome: str,
    summary: str,
    severity: str = "Info",
    actor_user_id: Optional[int] = None,
    actor_username: Optional[str] = None,
    actor_role: Optional[str] = None,
    target_type: Optional[str] = None,
    target_id: Optional[str] = None,
    component: str = "IAM",
    ip_address: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """
    Appends a single sanitized, immutable audit record to PostgreSQL `audit_logs`.
    Uses an independent session so security denials/failures persist even when the
    caller's request aborts with an HTTPException.
    """
    safe_cat = category if category in VALID_CATEGORIES else "Operational Events"
    safe_out = outcome if outcome in VALID_OUTCOMES else "Failed"
    safe_sev = severity if severity in VALID_SEVERITIES else "Info"
    safe_summary = sanitize_log_text(str(summary or event_type))[:495]
    safe_details = _sanitize_audit_value(details) if isinstance(details, dict) else {}
    ev_id = _generate_event_id()

    try:
        with SessionLocal() as audit_db:
            entry = AuditLog(
                event_id=ev_id,
                created_at=datetime.now(timezone.utc),
                category=safe_cat,
                event_type=str(event_type)[:80],
                severity=safe_sev,
                actor_user_id=(int(actor_user_id) if actor_user_id is not None else None),
                actor_username=(sanitize_log_text(str(actor_username))[:120] if actor_username else None),
                actor_role=(str(actor_role)[:40] if actor_role else None),
                target_type=(str(target_type)[:60] if target_type else None),
                target_id=(sanitize_log_text(str(target_id))[:120] if target_id is not None else None),
                component=str(component or "IAM")[:60],
                outcome=safe_out,
                summary=safe_summary,
                ip_address=(str(ip_address)[:64] if ip_address else None),
                details=safe_details,
            )
            audit_db.add(entry)
            audit_db.commit()
            return ev_id
    except Exception as exc:
        logger.warning("Failed to persist audit event %s: %s", event_type, sanitize_log_text(str(exc)))
        return None


def query_audit_logs(
    db: Session,
    *,
    category: Optional[str] = None,
    outcome: Optional[str] = None,
    event_type: Optional[str] = None,
    actor: Optional[str] = None,
    q: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> Tuple[List[AuditLog], int]:
    """Read-only paginated query over persistent `audit_logs`."""
    query = db.query(AuditLog)

    if category and category.strip() and category.strip().lower() != "all":
        query = query.filter(AuditLog.category == category.strip())
    if outcome and outcome.strip() and outcome.strip().lower() != "all":
        query = query.filter(AuditLog.outcome == outcome.strip())
    if event_type and event_type.strip():
        query = query.filter(AuditLog.event_type == event_type.strip())
    if actor and actor.strip():
        query = query.filter(AuditLog.actor_username.ilike(f"%{actor.strip()}%"))
    if q and q.strip():
        pat = f"%{q.strip()}%"
        query = query.filter(
            or_(
                AuditLog.event_id.ilike(pat),
                AuditLog.event_type.ilike(pat),
                AuditLog.summary.ilike(pat),
                AuditLog.actor_username.ilike(pat),
                AuditLog.component.ilike(pat),
                AuditLog.target_id.ilike(pat),
            )
        )

    total = query.count()
    safe_page = max(1, int(page))
    safe_size = min(200, max(1, int(page_size)))
    items = (
        query.order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .offset((safe_page - 1) * safe_size)
        .limit(safe_size)
        .all()
    )
    return items, total
