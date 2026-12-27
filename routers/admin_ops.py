"""
Admin Operations, Monitoring, Settings, Audit Logs & Template Repository Router (IAM Phase 05).

All endpoints strictly require System Administrator role (`require_admin`) and enforce
strict zero-leakage guarantees:
- NEVER expose other users' scan targets, URLs, findings, artifacts, or reports.
- NEVER expose passwords, session tokens, CSRF tokens, or API/encryption keys.
- Audit logs are strictly read-only (no UPDATE/DELETE routes; PostgreSQL triggers enforce immutability).

Endpoints:
- GET   /api/admin/system/overview                          (IAM.5.4)
- GET   /api/admin/settings                                 (IAM.5.5)
- PATCH /api/admin/settings                                 (IAM.5.5)
- GET   /api/admin/audit-logs                               (IAM.5.6)
- GET   /api/admin/nuclei/repository                        (IAM.5.7)
- POST  /api/admin/nuclei/repository/update                 (IAM.5.7)
- POST  /api/admin/nuclei/repository/versions/{id}/verify   (IAM.5.7)
- POST  /api/admin/nuclei/repository/versions/{id}/publish  (IAM.5.7)
"""

from __future__ import annotations

from datetime import datetime, timezone
import math
import os
import shutil
import time
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from core.audit_service import query_audit_logs, record_audit_event
from core.dependencies import require_admin
from core.nuclei_repository_service import (
    RepositoryLockError,
    SnapshotIntegrityError,
    VersionNotFoundError,
    VersionStateError,
    get_active_version,
    list_versions,
    publish_version,
    verify_snapshot_integrity,
)
from core.platform_settings import (
    UpdatePlatformSettingsRequest,
    build_admin_settings_payload,
    get_platform_settings,
    update_platform_settings,
)
from core.runner import is_docker_available
from core.session import SCANS_DIR
from core.session_store import _SESSION_KEY_PREFIX, _get_redis_client, extract_client_ip
from core.standalone_tools.common import get_tools_readiness_status
from core.template_updater import get_template_status
from database import get_db
from models.audit import AuditLog
from models.template_catalog import NucleiTemplate
from models.template_repository import TemplateRepositoryVersion
from models.user import User, UserRole

router = APIRouter(prefix="/api/admin", tags=["Administration - Operations & Governance"])


def _probe_database_metrics(db: Session) -> Dict[str, Any]:
    t0 = time.monotonic()
    try:
        db.execute(text("SELECT 1"))
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        total_users = db.query(User).count()
        active_users = db.query(User).filter(User.is_active.is_(True)).count()
        disabled_users = total_users - active_users
        admin_users = db.query(User).filter(User.role == UserRole.admin.value).count()
        audit_events = db.query(AuditLog).count()
        dialect = db.get_bind().dialect.name if db.get_bind() is not None else "unknown"
        return {
            "status": "Healthy",
            "dialect": dialect,
            "latency_ms": latency_ms,
            "accounts": {
                "total": total_users,
                "active": active_users,
                "disabled": disabled_users,
                "admins": admin_users,
                "standard_users": max(0, total_users - admin_users),
            },
            "audit_events_count": audit_events,
        }
    except Exception:
        return {
            "status": "Unavailable",
            "dialect": "unknown",
            "latency_ms": None,
            "accounts": {"total": 0, "active": 0, "disabled": 0, "admins": 0, "standard_users": 0},
            "audit_events_count": 0,
        }


def _probe_redis_metrics() -> Dict[str, Any]:
    t0 = time.monotonic()
    try:
        client = _get_redis_client()
        client.ping()
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        info_mem = client.info("memory") or {}
        info_cli = client.info("clients") or {}
        active_sessions = 0
        for _ in client.scan_iter(match=f"{_SESSION_KEY_PREFIX}*", count=200):
            active_sessions += 1
        queue_depth = int(client.llen("celery") or 0)
        return {
            "status": "Healthy",
            "latency_ms": latency_ms,
            "used_memory_human": str(info_mem.get("used_memory_human") or "N/A"),
            "connected_clients": int(info_cli.get("connected_clients") or 0),
            "active_sessions_count": active_sessions,
            "celery_queue_depth": queue_depth,
        }
    except Exception:
        return {
            "status": "Unavailable",
            "latency_ms": None,
            "used_memory_human": "Unavailable",
            "connected_clients": 0,
            "active_sessions_count": 0,
            "celery_queue_depth": None,
        }


def _probe_celery_metrics(redis_metrics: Dict[str, Any], worker_concurrency_setting: int) -> Dict[str, Any]:
    queue_depth = redis_metrics.get("celery_queue_depth")
    try:
        from core.celery_app import celery_app

        insp = celery_app.control.inspect(timeout=1.0)
        ping_res = insp.ping() or {}
        worker_count = len(ping_res)
        return {
            "status": "Healthy" if worker_count > 0 else "Degraded",
            "active_workers": worker_count,
            "queue_depth": queue_depth if queue_depth is not None else 0,
            "configured_concurrency_bound": int(worker_concurrency_setting),
        }
    except Exception:
        return {
            "status": "Unavailable" if redis_metrics.get("status") != "Healthy" else "Degraded",
            "active_workers": 0,
            "queue_depth": queue_depth,
            "configured_concurrency_bound": int(worker_concurrency_setting),
        }


def _probe_storage_metrics() -> Dict[str, Any]:
    try:
        target_path = SCANS_DIR if os.path.exists(SCANS_DIR) else os.getcwd()
        usage = shutil.disk_usage(target_path)
        total_gb = round(usage.total / (1024 ** 3), 2)
        used_gb = round(usage.used / (1024 ** 3), 2)
        free_gb = round(usage.free / (1024 ** 3), 2)
        used_pct = round((usage.used / usage.total) * 100.0, 1) if usage.total > 0 else 0.0
        st = "Healthy" if used_pct < 85.0 else ("Warning" if used_pct < 95.0 else "Critical")
        return {
            "status": st,
            "total_gb": total_gb,
            "used_gb": used_gb,
            "free_gb": free_gb,
            "used_percent": used_pct,
        }
    except Exception:
        return {
            "status": "Unavailable",
            "total_gb": None,
            "used_gb": None,
            "free_gb": None,
            "used_percent": None,
        }


def _probe_nuclei_repository_summary(db: Session) -> Dict[str, Any]:
    versions = list_versions(db=db)
    active_ver = get_active_version(db=db)
    selected_ver = active_ver or (versions[0] if versions else None)
    update_st = get_template_status()

    total_indexed = 0
    seq_eligible = 0
    ind_eligible = 0
    validated = 0
    ineligible = 0
    if selected_ver is not None:
        rows = (
            db.query(
                NucleiTemplate.sequential_eligible,
                NucleiTemplate.independent_eligible,
                NucleiTemplate.policy_details,
            )
            .filter(NucleiTemplate.repository_version_id == selected_ver.id)
            .all()
        )
        total_indexed = len(rows)
        for seq_ok, ind_ok, p_details in rows:
            if seq_ok:
                seq_eligible += 1
            if ind_ok:
                ind_eligible += 1
            if not seq_ok and not ind_ok:
                ineligible += 1
            ev = (p_details or {}).get("engine_validation") if isinstance(p_details, dict) else None
            if isinstance(ev, dict) and ev.get("status") == "validated":
                validated += 1

    return {
        "status": selected_ver.status.capitalize() if selected_ver else "Uninitialized",
        "active_version_id": active_ver.id if active_ver else None,
        "upstream_version": selected_ver.upstream_version if selected_ver else update_st.get("upstream_version"),
        "policy_version": selected_ver.policy_version if selected_ver else None,
        "versions_count": len(versions),
        "total_indexed": total_indexed if total_indexed > 0 else int(update_st.get("total_templates") or 0),
        "sequential_eligible": seq_eligible,
        "independent_eligible": ind_eligible,
        "ineligible": ineligible,
        "validated": validated,
        "update_status": update_st.get("status", "idle"),
        "last_updated_at": update_st.get("last_updated_at"),
    }


def _probe_isae_summary() -> Dict[str, Any]:
    api_key_configured = bool((os.getenv("GEMINI_API_KEY") or "").strip())
    try:
        from core.ai_analysis.integration.live_runtime import get_live_settings_store

        cfg = get_live_settings_store().get_runtime_settings()
        return {
            "status": "Healthy" if (api_key_configured and cfg.external_ai_enabled) else "Degraded",
            "provider_name": cfg.provider_name,
            "api_key_configured": api_key_configured,
            "external_ai_enabled": bool(cfg.external_ai_enabled),
            "account_tier": str(cfg.account_tier),
            "default_model_id": str(cfg.default_model_id),
            "artifact_encryption_status": "Pending (ADR-007 Not Yet Active)",
        }
    except Exception:
        return {
            "status": "Healthy" if api_key_configured else "Unavailable",
            "provider_name": "gemini",
            "api_key_configured": api_key_configured,
            "external_ai_enabled": False,
            "account_tier": "unverified",
            "default_model_id": None,
            "artifact_encryption_status": "Pending (ADR-007 Not Yet Active)",
        }


# ---------------------------------------------------------------------------
# 1. IAM.5.4 — Real System Overview & Operational Monitoring
# ---------------------------------------------------------------------------

@router.get(
    "/system/overview",
    summary="Real operational platform metrics for System Overview (Admin only, IAM.5.4)",
)
def get_admin_system_overview(
    include_tools: bool = Query(default=True, description="Include Docker image readiness for the 6 security tools"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    del current_user
    checked_at = datetime.now(timezone.utc).isoformat()
    settings_cfg = get_platform_settings(db)
    db_metrics = _probe_database_metrics(db)
    redis_metrics = _probe_redis_metrics()
    celery_metrics = _probe_celery_metrics(redis_metrics, settings_cfg.worker_queue_concurrency)
    docker_ok = bool(is_docker_available())
    storage_metrics = _probe_storage_metrics()
    repo_metrics = _probe_nuclei_repository_summary(db)
    isae_metrics = _probe_isae_summary()

    tools_summary: Dict[str, Any] = {"checked": False, "ready_count": 0, "total_count": 6, "tools": []}
    if include_tools:
        try:
            raw_tools = get_tools_readiness_status()
            tool_map = raw_tools.get("tools") if isinstance(raw_tools, dict) else {}
            items: List[Dict[str, Any]] = []
            ready_n = 0
            if isinstance(tool_map, dict):
                for tkey, tval in tool_map.items():
                    if not isinstance(tval, dict):
                        continue
                    is_ready = bool(tval.get("ready") or tval.get("available") or tval.get("image_available"))
                    if is_ready:
                        ready_n += 1
                    items.append(
                        {
                            "id": str(tkey),
                            "name": str(tval.get("name") or tkey),
                            "ready": is_ready,
                            "image": str(tval.get("docker_image") or tval.get("image") or ""),
                        }
                    )
            tools_summary = {
                "checked": True,
                "ready_count": ready_n,
                "total_count": len(items) or 6,
                "tools": items,
            }
        except Exception:
            tools_summary = {"checked": True, "ready_count": 0, "total_count": 6, "tools": []}

    return {
        "checked_at": checked_at,
        "api": {"status": "Healthy"},
        "database": db_metrics,
        "redis": redis_metrics,
        "celery": celery_metrics,
        "docker": {"status": "Healthy" if docker_ok else "Unavailable", "available": docker_ok},
        "storage": storage_metrics,
        "tools": tools_summary,
        "nuclei_repository": repo_metrics,
        "isae": isae_metrics,
    }


# ---------------------------------------------------------------------------
# 2. IAM.5.5 — Managed System Settings (Backed by PostgreSQL & Enforced)
# ---------------------------------------------------------------------------

@router.get(
    "/settings",
    summary="Read server-approved operational platform settings (Admin only, IAM.5.5)",
)
def get_admin_settings(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    del current_user
    return build_admin_settings_payload(db)


@router.patch(
    "/settings",
    summary="Update server-approved bounded platform settings (Admin only, IAM.5.5)",
)
def patch_admin_settings(
    payload: UpdatePlatformSettingsRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    _, previous_changed, new_changed = update_platform_settings(db, payload)
    if new_changed:
        record_audit_event(
            category="Administrative Actions",
            event_type="SETTINGS_UPDATED",
            severity="Info",
            actor_user_id=int(current_user.id),
            actor_username=current_user.username,
            actor_role=current_user.role,
            target_type="system_settings",
            target_id="platform_iam_execution_settings",
            component="SystemSettings",
            outcome="Success",
            ip_address=extract_client_ip(request),
            summary=f"Administrator '@{current_user.username}' updated platform settings ({', '.join(sorted(new_changed.keys()))}).",
            details={"previous_values": previous_changed, "new_values": new_changed},
        )
    return build_admin_settings_payload(db)


# ---------------------------------------------------------------------------
# 3. IAM.5.6 — Persistent Immutable Audit Logs (Read-Only, Search & Filter)
# ---------------------------------------------------------------------------

@router.get(
    "/audit-logs",
    summary="Query persistent immutable audit logs with search and filtering (Admin only, IAM.5.6)",
)
def get_admin_audit_logs(
    category: Optional[str] = Query(default=None),
    outcome: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    actor: Optional[str] = Query(default=None, max_length=120),
    q: Optional[str] = Query(default=None, max_length=120),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    del current_user
    items, total = query_audit_logs(
        db,
        category=category,
        outcome=outcome,
        event_type=event_type,
        actor=actor,
        q=q,
        page=page,
        page_size=page_size,
    )
    total_pages = max(1, math.ceil(total / page_size)) if total > 0 else 1
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "items": [row.to_dict() for row in items],
    }


# ---------------------------------------------------------------------------
# 4. IAM.5.7 — Nuclei Template Repository Governance (Update, Verify, Publish)
# ---------------------------------------------------------------------------

def _serialize_version(v: TemplateRepositoryVersion) -> Dict[str, Any]:
    return {
        "version_id": v.id,
        "upstream_version": v.upstream_version,
        "upstream_commit": v.upstream_commit,
        "policy_version": v.policy_version,
        "status": v.status,
        "integrity_hash": f"sha256:{v.snapshot_hash}" if v.snapshot_hash else None,
        "error_message": v.error_message,
        "created_at": v.created_at.isoformat() if v.created_at else None,
        "published_at": v.published_at.isoformat() if v.published_at else None,
    }


@router.get(
    "/nuclei/repository",
    summary="Inspect real Nuclei repository versions, validation metrics & catalog preview (Admin only, IAM.5.7)",
)
def get_admin_nuclei_repository(
    preview_limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    del current_user
    versions = list_versions(db=db)
    summary = _probe_nuclei_repository_summary(db)
    selected_ver = get_active_version(db=db) or (versions[0] if versions else None)

    preview_items: List[Dict[str, Any]] = []
    if selected_ver is not None:
        rows = (
            db.query(NucleiTemplate)
            .filter(NucleiTemplate.repository_version_id == selected_ver.id)
            .order_by(NucleiTemplate.template_id.asc())
            .limit(preview_limit)
            .all()
        )
        for r in rows:
            ev = (r.policy_details or {}).get("engine_validation") if isinstance(r.policy_details, dict) else None
            ev_st = ev.get("status") if isinstance(ev, dict) else "pending"
            preview_items.append(
                {
                    "template_id": r.template_id,
                    "name": r.name or r.template_id,
                    "severity": (r.severity or "unknown").lower(),
                    "protocols": list(r.protocols or []),
                    "tags": list(r.tags or []),
                    "cve_ids": list(r.cve_ids or []),
                    "security_status": (r.security_status or "ineligible").capitalize(),
                    "sequential_eligible": bool(r.sequential_eligible),
                    "independent_eligible": bool(r.independent_eligible),
                    "engine_validation_status": str(ev_st or "pending").capitalize(),
                }
            )

    return {
        "summary": summary,
        "update_status": get_template_status(),
        "versions": [_serialize_version(v) for v in versions],
        "catalog_preview": preview_items,
    }


@router.post(
    "/nuclei/repository/update",
    summary="Trigger approved background Nuclei template sync & validation (Admin only, IAM.5.7)",
)
def trigger_admin_nuclei_update(
    background_tasks: BackgroundTasks,
    request: Request,
    current_user: User = Depends(require_admin),
):
    from core.tasks import dispatch_template_update

    result = dispatch_template_update(background_tasks=background_tasks)
    record_audit_event(
        category="Administrative Actions",
        event_type="TEMPLATE_UPDATE_TRIGGERED",
        severity="Info",
        actor_user_id=int(current_user.id),
        actor_username=current_user.username,
        actor_role=current_user.role,
        target_type="nuclei_repository",
        target_id="templates_sync",
        component="TemplateRepository",
        outcome="Success",
        ip_address=extract_client_ip(request),
        summary=f"Administrator '@{current_user.username}' triggered Nuclei template repository update.",
        details={"dispatch_mode": result.get("mode"), "status": result.get("status")},
    )
    return result


@router.post(
    "/nuclei/repository/versions/{version_id}/verify",
    summary="Verify cryptographic SHA-256 snapshot integrity for a repository version (Admin only, IAM.5.7)",
)
def verify_admin_nuclei_version(
    version_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    try:
        is_valid, info = verify_snapshot_integrity(version_id, db=db)
    except VersionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))

    record_audit_event(
        category="Administrative Actions",
        event_type="TEMPLATE_VERSION_VERIFIED",
        severity="Info" if is_valid else "High",
        actor_user_id=int(current_user.id),
        actor_username=current_user.username,
        actor_role=current_user.role,
        target_type="nuclei_repository_version",
        target_id=version_id,
        component="TemplateRepository",
        outcome="Success" if is_valid else "Failed",
        ip_address=extract_client_ip(request),
        summary=f"Snapshot integrity verification for version '{version_id}' {'passed' if is_valid else 'failed'}.",
        details={"is_valid": is_valid, "file_count": info.get("file_count")},
    )
    return {
        "version_id": version_id,
        "is_valid": is_valid,
        "file_count": info.get("file_count"),
        "expected_hash": info.get("expected_hash"),
        "actual_hash": info.get("actual_hash"),
        "error": info.get("error"),
    }


@router.post(
    "/nuclei/repository/versions/{version_id}/publish",
    summary="Atomically publish a validated staging Nuclei repository version to active (Admin only, IAM.5.7)",
)
def publish_admin_nuclei_version(
    version_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    try:
        published = publish_version(version_id, db=db)
    except VersionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    except (VersionStateError, SnapshotIntegrityError, RepositoryLockError) as exc:
        record_audit_event(
            category="Administrative Actions",
            event_type="TEMPLATE_VERSION_PUBLISH_DENIED",
            severity="Warning",
            actor_user_id=int(current_user.id),
            actor_username=current_user.username,
            actor_role=current_user.role,
            target_type="nuclei_repository_version",
            target_id=version_id,
            component="TemplateRepository",
            outcome="Denied",
            ip_address=extract_client_ip(request),
            summary=f"Rejected publication of repository version '{version_id}': governance preconditions unmet.",
            details={"reason": str(exc)[:240]},
        )
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    record_audit_event(
        category="Administrative Actions",
        event_type="TEMPLATE_VERSION_PUBLISHED",
        severity="Info",
        actor_user_id=int(current_user.id),
        actor_username=current_user.username,
        actor_role=current_user.role,
        target_type="nuclei_repository_version",
        target_id=published.id,
        component="TemplateRepository",
        outcome="Success",
        ip_address=extract_client_ip(request),
        summary=f"Administrator '@{current_user.username}' published template repository version '{published.upstream_version}' to active.",
        details={
            "version_id": published.id,
            "upstream_version": published.upstream_version,
            "policy_version": published.policy_version,
        },
    )
    return _serialize_version(published)
