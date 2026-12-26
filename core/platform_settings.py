"""
Server-Approved Operational Platform Settings Service for YemenScan (IAM.5.5).

Persists bounded, non-secret administrative settings in PostgreSQL (`system_settings`)
and exposes typed getters that are genuinely enforced at runtime across:
- Self-registration toggle (`POST /api/auth/register`)
- Server-side session idle TTL (`POST /api/auth/login` -> `create_session`)
- Nuclei execution rate-limit and concurrency caps (`core/standalone_nuclei_service.py`)
- Worker queue concurrency operational bound (`System Overview` & policy reporting)

Security Guarantees:
- Strict allowlist (`ConfigDict(extra="forbid")`): rejects API keys, secrets, SSRF/scope
  bypass flags, or arbitrary parameters with HTTP 422.
- SSRF/scope guards and audit immutability remain permanently read-only and enforced.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from typing import Any, Dict, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from database import SessionLocal
from models.scan import SystemSettings

PLATFORM_SETTINGS_DB_KEY = "platform_iam_execution_settings"
_EXECUTING_CONCURRENCY_STATUSES = ("running", "resuming")
_ACTIVE_CONCURRENCY_STATUSES = ("running", "resuming", "queued", "scheduled")
WORKER_CONCURRENCY_LOCK_KEY = 742910384


class WorkerSlotAcquisitionResult(BaseModel):
    """Atomic result from PostgreSQL advisory-locked worker execution slot acquisition."""

    acquired: bool
    active_running: int
    max_concurrency: int


class WorkerConcurrencyLimitError(RuntimeError):
    """Raised when active/queued scans reach the admin-configured worker_queue_concurrency ceiling."""

    def __init__(self, active_count: int, limit: int) -> None:
        self.active_count = int(active_count)
        self.limit = int(limit)
        super().__init__(
            f"Worker concurrency limit reached ({self.active_count}/{self.limit} active/queued scans). "
            "Wait for an active scan to finish before starting another."
        )


class PlatformManagedSettings(BaseModel):
    """Canonical server-bounded platform settings persisted in PostgreSQL."""

    model_config = ConfigDict(extra="forbid")

    self_registration_enabled: bool = True
    session_idle_ttl_minutes: int = Field(default=30, ge=15, le=480)
    worker_queue_concurrency: int = Field(default=2, ge=1, le=4)
    nuclei_rate_limit: int = Field(default=10, ge=1, le=50)
    nuclei_concurrency: int = Field(default=5, ge=1, le=15)


class UpdatePlatformSettingsRequest(BaseModel):
    """Strict PATCH payload for admin settings (forbids secrets & guard overrides)."""

    model_config = ConfigDict(extra="forbid")

    self_registration_enabled: Optional[bool] = None
    session_idle_ttl_minutes: Optional[int] = Field(default=None, ge=15, le=480)
    worker_queue_concurrency: Optional[int] = Field(default=None, ge=1, le=4)
    nuclei_rate_limit: Optional[int] = Field(default=None, ge=1, le=50)
    nuclei_concurrency: Optional[int] = Field(default=None, ge=1, le=15)


def get_platform_settings(db: Optional[Session] = None) -> PlatformManagedSettings:
    """Loads validated platform settings from PostgreSQL `system_settings` (falls back to safe defaults)."""
    close_db = False
    if db is None:
        try:
            db = SessionLocal()
            close_db = True
        except Exception:
            return PlatformManagedSettings()

    try:
        row = db.query(SystemSettings).filter(SystemSettings.key == PLATFORM_SETTINGS_DB_KEY).first()
        if row is None or not row.value:
            return PlatformManagedSettings()
        raw = json.loads(row.value)
        if not isinstance(raw, dict):
            return PlatformManagedSettings()
        return PlatformManagedSettings.model_validate(raw)
    except Exception:
        return PlatformManagedSettings()
    finally:
        if close_db and db is not None:
            db.close()


def update_platform_settings(
    db: Session,
    patch: UpdatePlatformSettingsRequest,
) -> Tuple[PlatformManagedSettings, Dict[str, Any], Dict[str, Any]]:
    """
    Atomically updates bounded platform settings in PostgreSQL `system_settings`.
    Returns `(new_settings, previous_changed_fields, new_changed_fields)`.
    """
    current = get_platform_settings(db)
    updates = patch.model_dump(exclude_none=True)
    if not updates:
        return current, {}, {}

    merged = current.model_dump()
    previous_changed: Dict[str, Any] = {}
    new_changed: Dict[str, Any] = {}
    for k, v in updates.items():
        if merged.get(k) != v:
            previous_changed[k] = merged.get(k)
            new_changed[k] = v
            merged[k] = v

    validated = PlatformManagedSettings.model_validate(merged)
    serialized = json.dumps(validated.model_dump(), sort_keys=True)
    now = datetime.now(timezone.utc)

    row = (
        db.query(SystemSettings)
        .filter(SystemSettings.key == PLATFORM_SETTINGS_DB_KEY)
        .with_for_update()
        .first()
    )
    if row is None:
        row = SystemSettings(
            key=PLATFORM_SETTINGS_DB_KEY,
            value=serialized,
            description="Server-approved bounded IAM and execution settings (IAM.5.5)",
            updated_at=now,
        )
        db.add(row)
    else:
        row.value = serialized
        row.updated_at = now
    db.commit()
    return validated, previous_changed, new_changed


def build_admin_settings_payload(db: Session) -> Dict[str, Any]:
    """Returns both manageable settings and read-only security invariants (zero secrets)."""
    managed = get_platform_settings(db)
    row = db.query(SystemSettings).filter(SystemSettings.key == PLATFORM_SETTINGS_DB_KEY).first()
    ai_key_configured = bool((os.getenv("GEMINI_API_KEY") or "").strip())

    return {
        "settings": managed.model_dump(),
        "bounds": {
            "session_idle_ttl_minutes": {"min": 15, "max": 480},
            "worker_queue_concurrency": {"min": 1, "max": 4},
            "nuclei_rate_limit": {"min": 1, "max": 50},
            "nuclei_concurrency": {"min": 1, "max": 15},
        },
        "read_only_invariants": {
            "ssrf_scope_guard": "Enforced (Read-Only)",
            "ai_provider_name": "gemini",
            "ai_provider_configured": ai_key_configured,
            "artifact_encryption_status": "Pending (ADR-007 Not Yet Active)",
            "session_architecture": "Redis Server-Side Sessions (HttpOnly Cookies + CSRF)",
            "session_absolute_ttl_minutes": 480,
            "audit_log_immutability": "Enforced (PostgreSQL Append-Only Triggers)",
        },
        "updated_at": row.updated_at.isoformat() if row and row.updated_at else None,
    }


def apply_nuclei_platform_ceilings(
    rate_limit: int,
    concurrency: int,
    db: Optional[Session] = None,
) -> Tuple[int, int]:
    """
    IAM.5.5 / IAM.6.5: Enforces server-approved Nuclei rate-limit and concurrency
    upper bounds from PostgreSQL `system_settings` across both sequential and
    standalone Nuclei execution engines.
    """
    cfg = get_platform_settings(db)
    eff_rl = max(1, min(int(rate_limit or cfg.nuclei_rate_limit), int(cfg.nuclei_rate_limit)))
    eff_c = max(1, min(int(concurrency or cfg.nuclei_concurrency), int(cfg.nuclei_concurrency)))
    return eff_rl, eff_c


def try_acquire_worker_execution_slot(
    scan_id: str,
    db: Optional[Session] = None,
    *,
    target_status: str = "running",
) -> WorkerSlotAcquisitionResult:
    """
    Atomically enforces `worker_queue_concurrency` (1..4) at worker execution start
    WITHOUT disabling Celery task queuing:
    - Acquires PostgreSQL transaction advisory lock `pg_advisory_xact_lock` so
      concurrent workers/requests cannot race past the concurrency ceiling.
    - Counts ONLY currently executing scans (`status IN ('running', 'resuming')`)
      excluding `scan_id` itself.
    - If capacity is full (`active_running >= limit`), leaves the scan `queued`
      and returns `acquired=False` so Celery retries/waits in the queue cleanly.
    - If a slot is free, atomically transitions `ScanSessions.status` to
      `target_status` (`running` / `resuming`) and commits before releasing the lock.
    """
    from models.scan import ScanSessions

    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True

    try:
        bind = db.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": WORKER_CONCURRENCY_LOCK_KEY})

        cfg = get_platform_settings(db)
        limit = int(cfg.worker_queue_concurrency)

        active_running = (
            db.query(ScanSessions)
            .filter(
                ScanSessions.status.in_(_EXECUTING_CONCURRENCY_STATUSES),
                ScanSessions.scan_id != scan_id,
            )
            .count()
        )
        if active_running >= limit:
            db.commit()
            return WorkerSlotAcquisitionResult(
                acquired=False,
                active_running=active_running,
                max_concurrency=limit,
            )

        row = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        if row is not None:
            row.status = target_status
        db.commit()
        return WorkerSlotAcquisitionResult(
            acquired=True,
            active_running=active_running + 1,
            max_concurrency=limit,
        )
    except Exception:
        db.rollback()
        raise
    finally:
        if close_db and db is not None:
            db.close()


def enforce_worker_concurrency_limit(db: Optional[Session] = None) -> Dict[str, int]:
    """
    Observational/legacy helper returning current executing scan count vs
    `worker_queue_concurrency` ceiling. Task queuing is intentionally permitted
    at HTTP dispatch; atomic slot gating occurs in `try_acquire_worker_execution_slot`.
    """
    from models.scan import ScanSessions

    close_db = False
    if db is None:
        db = SessionLocal()
        close_db = True

    try:
        cfg = get_platform_settings(db)
        limit = int(cfg.worker_queue_concurrency)
        active_count = (
            db.query(ScanSessions)
            .filter(ScanSessions.status.in_(_EXECUTING_CONCURRENCY_STATUSES))
            .count()
        )
        return {"active_scans": active_count, "max_concurrency": limit}
    finally:
        if close_db and db is not None:
            db.close()
