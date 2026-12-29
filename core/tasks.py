"""
Celery Distributed Tasks Definition & Dispatcher for YemenScan.

Defines asynchronous tasks for the full scanning pipeline, individual stages,
and tools, with a seamless fallback to in-process execution when Redis/Celery
is unavailable (e.g. during local tests).
"""

import os
import sys
import json
import uuid
import logging
from typing import Optional, Dict, Any

from requests.exceptions import RequestException

from core.celery_app import celery_app, is_celery_broker_reachable
from core.fs_utils import atomic_write_json
from core.runner import cleanup_scan_containers, ScanCancelledException


def run_full_pipeline(*args, **kwargs):
    """Lazy proxy to core.pipeline.run_full_pipeline preserving standalone import isolation and test patchability."""
    from core.pipeline import run_full_pipeline as _run_full_pipeline_impl
    return _run_full_pipeline_impl(*args, **kwargs)
from core.session import (
    create_standalone_session,
    get_session_dir,
    get_session_execution_context,
    get_status,
    update_status,
)
from core.target_validator import (
    TargetErrorCode,
    TargetValidationError,
    evaluate_target_policy,
    parse_and_normalize_target,
    redact_target_string,
    validate_standalone_target,
    validate_target_decision,
)
from core.db_service import (
    complete_scan_session,
    create_target_and_session,
    ingest_scan_from_directory,
    persist_standalone_results_to_db,
)
from core.log_sanitizer import install_operational_log_sanitizer, redact_target_ref, sanitize_log_text
from database import SessionLocal

logger = logging.getLogger("yemenscan.tasks")
install_operational_log_sanitizer(logger)


class BrokerConnectionError(Exception):
    """Raised when task scheduling fails due to broker unreachability or Celery errors."""
    pass


ALLOWED_STANDALONE_TOOLS = {"subfinder", "naabu", "httpx", "kiterunner", "nuclei", "wapiti", "origin"}
ALLOWED_STANDALONE_OPTIONS = {"ports", "severity", "category", "tags", "modules", "profile", "targets"}



def _extract_db_domain(raw_target: Any) -> str:
    from urllib.parse import urlparse as _urlparse

    if isinstance(raw_target, list):
        sample = str(raw_target[0]) if raw_target else "standalone-target"
    else:
        sample = str(raw_target or "standalone-target")
    dom = sample.strip().lower()
    if "://" in dom:
        dom = _urlparse(dom).netloc or dom
    dom = dom.split("/")[0].split(":")[0].rstrip(".")
    return dom or "standalone-target"


def _load_scan_execution_context(scan_id: str) -> Dict[str, Any]:
    """
    Loads authoritative ownership, owner active status (IAM.4.5), and execution
    parameters for `scan_id` from PostgreSQL (IAM.2.1 & IAM.2.7), refusing execution
    if the scan is missing or has no authoritative owner_id.
    Note: Checks PostgreSQL `users.is_active` ONLY — never ties background execution
    to browser Redis sessions (logout/expiry never cancels running scans).
    """
    from models.scan import ScanSessions
    from models.user import User

    with SessionLocal() as db:
        row = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        if row is None:
            raise LookupError(f"ScanSession {scan_id!r} is not registered in PostgreSQL.")
        if row.owner_id is None or int(row.owner_id) <= 0:
            raise PermissionError(f"ScanSession {scan_id!r} has no authoritative owner_id.")
        owner_row = db.query(User.is_active).filter(User.id == int(row.owner_id)).first()
        owner_is_active = bool(owner_row is not None and owner_row[0] is True)
        stats = row.stats_summary if isinstance(row.stats_summary, dict) else {}
        exec_spec = stats.get("_exec_spec") if isinstance(stats.get("_exec_spec"), dict) else {}
        domain_name = row.target.domain_name if row.target is not None else None
        return {
            "scan_id": row.scan_id,
            "owner_id": int(row.owner_id),
            "owner_is_active": owner_is_active,
            "domain": domain_name,
            "exec_spec": dict(exec_spec),
        }


def _abort_task_for_disabled_owner(scan_id: str, *, tool_name: Optional[str] = None) -> Dict[str, Any]:
    """IAM.4.5: Safely halts a queued task whose owning account was disabled before start."""
    from core.account_lifecycle import mark_scan_stopped_owner_disabled

    logger.info(
        "[Celery Worker] Refusing to start queued task for scan %s because owner account is disabled.",
        scan_id,
    )
    try:
        with SessionLocal() as db:
            mark_scan_stopped_owner_disabled(
                db,
                scan_id,
                reason="owner_account_disabled_before_start",
                tool_name=tool_name,
            )
            db.commit()
    except Exception as exc:
        logger.warning("[Celery Worker] Could not update stopped status for %s: %s", scan_id, exc)
    result: Dict[str, Any] = {
        "status": "stopped",
        "reason": "owner_account_disabled",
        "scan_id": scan_id,
    }
    if tool_name:
        result["tool"] = tool_name
    return result


# ---------------------------------------------------------------------------
# Celery Asynchronous Tasks
# ---------------------------------------------------------------------------

def _verify_worker_session_target(scan_id: str, supplied_domain: Optional[str] = None) -> None:
    """
    Defense-in-depth Celery worker verification: ensures bound session target parity,
    re-checks server-side local lab posture, and enforces central SSRF/target policy
    so queued or tampered jobs cannot bypass FastAPI ingress validation.
    """
    session_dir = get_session_dir(scan_id)
    stat = get_status(scan_id) or {}
    if stat:
        get_session_execution_context(session_dir)

    bound = stat.get("target_domain")
    if supplied_domain and bound:
        p_sup = parse_and_normalize_target(supplied_domain)
        p_bnd = parse_and_normalize_target(bound)
        if p_sup.normalized_host != p_bnd.normalized_host:
            raise TargetValidationError(
                f"تم رفض تنفيذ المهمة: الهدف '{supplied_domain}' لا يطابق هدف الجلسة '{bound}'.",
                status_code=403,
                code=TargetErrorCode.TARGET_OUT_OF_SCOPE,
                stage="worker_execution",
            )

    effective = bound or supplied_domain
    if effective and effective != "unknown":
        validate_target_decision(effective, check_dns=False, verify_lab_network=True)


def _validate_standalone_with_lab(tool_clean: str, target: Any) -> Any:
    try:
        return validate_standalone_target(tool_clean, target, verify_lab_network=True)
    except TypeError:
        return validate_standalone_target(tool_clean, target)


def _safe_set_db_terminal_status(scan_id: str, status: str, fencing_token: Optional[int] = None) -> None:
    try:
        with SessionLocal() as db:
            if fencing_token is not None:
                from models import ScanSessions
                sess = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
                if sess and isinstance(sess.stats_summary, dict):
                    pub_tok = int(sess.stats_summary.get("published_fencing_token") or 0)
                    if fencing_token < pub_tok:
                        return
            complete_scan_session(db, scan_id, status=status)
    except Exception:
        pass


def _safe_ingest_terminal_outcome(
    scan_id: str,
    domain: str,
    session_dir: str,
    identity: Any,
    final_status: str,
) -> None:
    try:
        with SessionLocal() as db:
            ingest_scan_from_directory(
                db,
                scan_id,
                domain=domain,
                session_dir=session_dir,
                attempt_id=identity.attempt_id,
                fencing_token=identity.fencing_token,
                replace_existing_findings=True,
                override_final_status=final_status,
                override_stage=final_status,
                override_progress=100 if final_status in ("completed", "blocked_no_targets") else None,
            )
    except Exception:
        _safe_set_db_terminal_status(scan_id, final_status, fencing_token=identity.fencing_token)


@celery_app.task(bind=True, name="yemenscan.tasks.full_scan_pipeline",
                 soft_time_limit=1800, time_limit=2400)
def celery_run_full_pipeline(
    self,
    domain: Optional[str] = None,
    scan_id: Optional[str] = None,
    scan_profile: str = "comprehensive",
    resume: bool = False,
):
    """
    Executes the full pipeline via Celery worker under:
    - IAM.2.7 scan_id-only invocation (loading target domain and authoritative owner_id from PostgreSQL)
    - IAM.4.5 active-owner verification before execution start
    - IAM.5.5 atomic worker concurrency slot gating
    - Idempotent task admission & stale-redelivery protection
    - Atomic lease-first acquisition BEFORE attempt/fencing allocation
    - Background lease heartbeat & progress-based stall watchdog
    - Durable checkpointed adaptive slice continuation without handoff gaps
    - Atomic fenced result publication into files & PostgreSQL
    """
    import time as _time
    from core.security_scan_planner import SecurityScanPlanner, normalize_sequential_scan_policy
    from core.scan_lifecycle import (
        ExecutionManifestStore,
        LeaseHeartbeatManager,
        OwnershipLostError,
        ScanExecutionLease,
        ScanSliceBudgetExceeded,
        ScanStalledError,
        _get_accumulated_consumed_seconds,
        acquire_owned_attempt,
        compute_adaptive_lifecycle_budget,
        default_worker_owner,
        evaluate_task_admission,
        reconcile_interrupted_publication,
    )
    try:
        from celery.exceptions import SoftTimeLimitExceeded as _CelerySoftTimeout
    except Exception:
        class _CelerySoftTimeout(Exception):
            pass

    # Support both new scan_id-only calls and legacy positional (domain, scan_id) calls
    resolved_scan_id = scan_id
    resolved_domain = domain
    if not resolved_scan_id and domain and str(domain).startswith("scan_"):
        resolved_scan_id = str(domain)
        resolved_domain = None
    if not resolved_scan_id:
        raise ValueError("scan_id is required to execute full_scan_pipeline.")

    ctx = _load_scan_execution_context(resolved_scan_id)
    if not ctx["owner_is_active"]:
        return _abort_task_for_disabled_owner(resolved_scan_id)

    resolved_domain = ctx["domain"] or resolved_domain
    if not resolved_domain:
        raise ValueError(f"Could not resolve target domain for scan_id={resolved_scan_id!r}.")
    if not scan_profile and ctx["exec_spec"].get("scan_profile"):
        scan_profile = str(ctx["exec_spec"]["scan_profile"])

    scan_id = resolved_scan_id
    domain = resolved_domain

    # IAM.5.5 / IAM.6.5: Atomically acquire a worker execution slot without disabling queuing.
    from core.platform_settings import try_acquire_worker_execution_slot
    slot = try_acquire_worker_execution_slot(
        scan_id,
        target_status=("resuming" if resume else "running"),
    )
    if not slot.acquired:
        logger.info(
            "[Celery Worker] Worker concurrency limit reached (%s/%s running); keeping scan %s queued for retry.",
            slot.active_running,
            slot.max_concurrency,
            scan_id,
        )
        raise self.retry(countdown=5, max_retries=None)

    scan_profile = normalize_sequential_scan_policy(scan_profile)
    req_obj = getattr(self, "request", None)
    task_id = str(getattr(req_obj, "id", None) or f"local-{uuid.uuid4().hex[:8]}")
    delivery_info = getattr(req_obj, "delivery_info", None) or {}
    redelivered = bool(delivery_info.get("redelivered", False))
    session_dir = get_session_dir(scan_id)
    os.makedirs(session_dir, exist_ok=True)

    decision = evaluate_task_admission(
        scan_id=scan_id,
        session_dir=session_dir,
        task_id=task_id,
        resume=resume,
        redelivered=redelivered,
    )
    if decision.action == "handoff_wait":
        wait_max = max(0.5, float(os.getenv("YEMENSCAN_CONTINUATION_HANDOFF_WAIT_SECONDS", "10.0")))
        deadline = _time.monotonic() + wait_max
        while _time.monotonic() < deadline:
            if not ScanExecutionLease.is_actively_locked(scan_id, session_dir):
                break
            _time.sleep(0.1)
        decision = evaluate_task_admission(
            scan_id=scan_id,
            session_dir=session_dir,
            task_id=task_id,
            resume=resume,
            redelivered=redelivered,
        )
        if decision.action == "handoff_wait":
            is_async_worker = bool(req_obj and not getattr(req_obj, "called_directly", True) and hasattr(self, "retry"))
            if is_async_worker:
                raise self.retry(countdown=3, max_retries=6)
            return {
                "status": "retry_handoff",
                "action": "handoff_wait",
                "reason": decision.reason,
                "scan_id": scan_id,
                "task_id": task_id,
            }

    if not decision.allowed:
        logger.info(
            "[Celery Worker] Admission skipped scan %s (task=%s, action=%s, reason=%s, redelivered=%s).",
            scan_id, task_id, decision.action, decision.reason, redelivered,
        )
        return {
            "status": "skipped",
            "action": decision.action,
            "reason": decision.reason,
            "scan_id": scan_id,
            "task_id": task_id,
        }

    manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id, domain=domain)
    planner = SecurityScanPlanner()
    profile_cfg = planner.get_profile_config(scan_profile)
    completed_cp = [
        k for k, v in (manifest.get("checkpoints") or {}).items()
        if isinstance(v, dict) and v.get("status") in ("completed", "success", "empty", "not_applicable")
    ]
    budget_plan = compute_adaptive_lifecycle_budget(
        profile_cfg,
        session_dir=session_dir,
        completed_stages=completed_cp,
        continuations_used=int(manifest.get("continuations_used") or 0),
        consumed_seconds=_get_accumulated_consumed_seconds(session_dir, manifest),
    )
    applied_b = manifest.get("applied_slice_budget") if isinstance(manifest.get("applied_slice_budget"), dict) else {}
    if applied_b.get("task_id") == task_id:
        budget_plan = {
            **budget_plan,
            "slice_soft_limit": int(applied_b.get("soft_time_limit") or budget_plan["slice_soft_limit"]),
            "slice_hard_limit": int(applied_b.get("hard_time_limit") or budget_plan["slice_hard_limit"]),
        }

    # Acquire exclusive ownership atomically BEFORE allocating attempt/fencing token
    acquired, identity, lease, holder = acquire_owned_attempt(
        scan_id=scan_id,
        session_dir=session_dir,
        task_id=task_id,
        owner=default_worker_owner(),
        domain=domain,
        ttl_seconds=float(budget_plan.get("lease_ttl_seconds") or 300.0),
        db_session_factory=SessionLocal,
    )
    if not acquired or identity is None or lease is None:
        logger.info("[Celery Worker] Lease acquisition failed/lost for %s (task=%s, holder=%s).", scan_id, task_id, holder)
        return {
            "status": "skipped",
            "reason": (holder or {}).get("reason", "lease_race_lost") if isinstance(holder, dict) else "lease_race_lost",
            "scan_id": scan_id,
            "task_id": task_id,
        }

    if decision.recovered_stale_attempt:
        logger.warning(
            "[Celery Worker] Cleaning stale attempt %s and reconciling publication for scan %s.",
            decision.recovered_stale_attempt, scan_id,
        )
        cleanup_scan_containers(scan_id, attempt_id=decision.recovered_stale_attempt)
        reconcile_interrupted_publication(
            session_dir, scan_id, SessionLocal, ingest_scan_from_directory, lease_or_mgr=lease
        )

    from core.scan_lifecycle import reconcile_stranded_scan_status

    def _on_lease_abort(reason: str) -> None:
        logger.warning("[Celery Worker] Lease abort triggered for %s (attempt=%s): %s", scan_id, identity.attempt_id, reason)
        cleanup_scan_containers(scan_id, attempt_id=identity.attempt_id)

    hb_mgr = LeaseHeartbeatManager(
        lease=lease,
        stall_timeout_seconds=float(budget_plan.get("stall_timeout_seconds") or 900.0),
        no_progress_timeout_seconds=float(budget_plan.get("no_progress_timeout_seconds") or budget_plan.get("stall_timeout_seconds") or 900.0),
        silent_process_grace_seconds=float(budget_plan.get("silent_process_grace_seconds") or 1800.0),
        on_abort=_on_lease_abort,
    )
    logger.info(
        "[Celery Worker] Starting scan %s attempt=%s token=%d (resume=%s, task=%s, redelivered=%s)",
        scan_id, identity.attempt_id, identity.fencing_token, decision.effective_resume, task_id, redelivered,
    )

    reconcile_ctx: Optional[Dict[str, Any]] = None
    try:
        with hb_mgr:
            try:
                _verify_worker_session_target(scan_id, domain)
                outcome = run_full_pipeline(
                    domain,
                    scan_id,
                    scan_profile=scan_profile,
                    resume=decision.effective_resume,
                    attempt_context=identity,
                    lease_manager=hb_mgr,
                    budget_plan=budget_plan,
                    db_ingest_fn=(SessionLocal, ingest_scan_from_directory),
                )
                final_st = str(
                    (outcome.get("status") if isinstance(outcome, dict) else None)
                    or (get_status(scan_id) or {}).get("status")
                    or "completed"
                ).strip().lower()

                if final_st in ("stopped", "cancelled"):
                    ExecutionManifestStore.mark_attempt_status(session_dir, identity.attempt_id, "cancelled", reason="pipeline_cancelled")
                    cur_manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
                    if cur_manifest.get("published_attempt_id") != identity.attempt_id and hb_mgr.has_ownership():
                        _safe_ingest_terminal_outcome(scan_id, domain, session_dir, identity, "stopped")
                    out_dict = outcome if isinstance(outcome, dict) else {}
                    return {
                        "status": "stopped",
                        "final_status": "stopped",
                        "scan_id": scan_id,
                        "attempt_id": identity.attempt_id,
                        "fencing_token": identity.fencing_token,
                        "published_attempt_id": out_dict.get("published_attempt_id") or cur_manifest.get("published_attempt_id"),
                        "findings_count": out_dict.get("findings_count", 0),
                        "progress_percentage": out_dict.get("progress_percentage"),
                        "terminal_reason": out_dict.get("terminal_reason") or "user_requested",
                    }

                if final_st in ("failed", "partial", "timed_out"):
                    err_txt = outcome.get("error") if isinstance(outcome, dict) else None
                    ExecutionManifestStore.mark_attempt_status(session_dir, identity.attempt_id, final_st, reason=err_txt)
                    cur_manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
                    if cur_manifest.get("published_attempt_id") != identity.attempt_id and hb_mgr.has_ownership():
                        _safe_ingest_terminal_outcome(scan_id, domain, session_dir, identity, final_st)
                    out_dict = outcome if isinstance(outcome, dict) else {}
                    return {
                        "status": final_st,
                        "final_status": final_st,
                        "error": err_txt,
                        "scan_id": scan_id,
                        "attempt_id": identity.attempt_id,
                        "fencing_token": identity.fencing_token,
                        "published_attempt_id": out_dict.get("published_attempt_id") or cur_manifest.get("published_attempt_id"),
                        "findings_count": out_dict.get("findings_count", 0),
                        "progress_percentage": out_dict.get("progress_percentage"),
                        "terminal_reason": out_dict.get("terminal_reason") or final_st,
                    }

                ExecutionManifestStore.mark_attempt_status(session_dir, identity.attempt_id, final_st)
                out_dict = outcome if isinstance(outcome, dict) else {}
                return {
                    "status": "success" if final_st == "completed" else final_st,
                    "final_status": final_st,
                    "scan_id": scan_id,
                    "attempt_id": identity.attempt_id,
                    "fencing_token": identity.fencing_token,
                    "published_attempt_id": out_dict.get("published_attempt_id"),
                    "findings_count": out_dict.get("findings_count", 0),
                    "progress_percentage": out_dict.get("progress_percentage"),
                    "terminal_reason": out_dict.get("terminal_reason") or final_st,
                    "domain": domain,
                    "scan_profile": scan_profile,
                    "resume": decision.effective_resume,
                }
            except ScanSliceBudgetExceeded:
                latest_m = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
                cur_cont = int(latest_m.get("continuations_used") or 0) + 1
                next_task_id = str(uuid.uuid4())
                comp_now = [
                    k for k, v in (latest_m.get("checkpoints") or {}).items()
                    if isinstance(v, dict) and v.get("status") in ("completed", "success", "empty", "not_applicable")
                ]
                next_budget = compute_adaptive_lifecycle_budget(
                    profile_cfg,
                    session_dir=session_dir,
                    completed_stages=comp_now,
                    continuations_used=cur_cont,
                    consumed_seconds=_get_accumulated_consumed_seconds(session_dir, latest_m),
                )
                if not next_budget.get("can_continue"):
                    ExecutionManifestStore.mark_attempt_status(
                        session_dir, identity.attempt_id, "timed_out", reason="adaptive_global_budget_exhausted"
                    )
                    _publish_budget_exhausted_outcome(
                        scan_id, domain, session_dir, identity, hb_mgr,
                        "adaptive_global_budget_exhausted",
                    )
                    return {
                        "status": "timed_out",
                        "final_status": "timed_out",
                        "terminal_reason": "adaptive_global_budget_exhausted",
                        "scan_id": scan_id,
                        "attempt_id": identity.attempt_id,
                    }
                ExecutionManifestStore.record_dispatch(
                    session_dir,
                    scan_id,
                    domain,
                    task_id=next_task_id,
                    scan_profile=scan_profile,
                    resume=True,
                    budget_plan=next_budget,
                    continuations_used=cur_cont,
                    from_attempt_id=identity.attempt_id,
                    is_continuation=True,
                )
                # Enqueue continuation BEFORE releasing lease (never run synchronous fallback inside Celery worker)
                try:
                    dispatch_scan_pipeline(
                        domain,
                        scan_id,
                        scan_profile=scan_profile,
                        resume=True,
                        pre_recorded_task_id=next_task_id,
                        allow_in_process_fallback=False,
                    )
                except Exception as disp_exc:
                    ExecutionManifestStore.update_pending_continuation_state(
                        session_dir, next_task_id, "dispatch_failed", detail=str(disp_exc)
                    )
                    ExecutionManifestStore.mark_attempt_status(
                        session_dir, identity.attempt_id, "interrupted", reason=f"continuation_dispatch_failed:{disp_exc}"
                    )
                    ExecutionManifestStore.mark_manual_recovery_required(
                        session_dir, scan_id, reason=f"continuation_dispatch_failed:{disp_exc}", task_id=next_task_id
                    )
                    if hb_mgr.has_ownership():
                        update_status(
                            scan_id,
                            status="interrupted",
                            stage="interrupted",
                            is_completed=False,
                            has_error=True,
                            attempt_id=identity.attempt_id,
                            fencing_token=identity.fencing_token,
                            error="تعذر إرسال شريحة الاستكمال إلى قائمة الانتظار؛ الجلسة محفوظة بحالة interrupted للاستئناف الصريح.",
                            extra_fields={"manual_recovery_required": True},
                            force_transition=True,
                        )
                        _safe_set_db_terminal_status(scan_id, "interrupted", fencing_token=identity.fencing_token)
                    return {
                        "status": "interrupted",
                        "reason": "continuation_dispatch_failed",
                        "scan_id": scan_id,
                        "attempt_id": identity.attempt_id,
                        "next_task_id": next_task_id,
                    }

                ExecutionManifestStore.update_pending_continuation_state(session_dir, next_task_id, "enqueued")
                ExecutionManifestStore.mark_attempt_status(
                    session_dir, identity.attempt_id, "continued", reason="slice_budget_checkpoint"
                )
                return {
                    "status": "continued",
                    "scan_id": scan_id,
                    "attempt_id": identity.attempt_id,
                    "next_task_id": next_task_id,
                    "continuations_used": cur_cont,
                }
            except OwnershipLostError as ole:
                abort_snap = hb_mgr.get_snapshot() if hasattr(hb_mgr, "get_snapshot") else {}
                p_cause = getattr(ole, "primary_cause", None) or abort_snap.get("primary_abort_kind")
                p_reason = getattr(ole, "primary_reason", None) or abort_snap.get("primary_abort_reason")
                sec_reason = (
                    getattr(ole, "secondary_ownership_loss_reason", None)
                    or abort_snap.get("secondary_ownership_loss_reason")
                    or str(ole)
                )
                ExecutionManifestStore.mark_attempt_status(
                    session_dir,
                    identity.attempt_id,
                    "ownership_lost",
                    reason=str(ole),
                    extra={
                        "original_abort_cause": p_cause,
                        "original_abort_reason": p_reason,
                        "secondary_ownership_loss_reason": sec_reason,
                    },
                )
                reconcile_ctx = {
                    "primary_cause": p_cause or "ownership_lost",
                    "primary_reason": p_reason or str(ole),
                    "secondary_ownership_loss_reason": sec_reason,
                }
                logger.warning(
                    "[Celery Worker] Ownership lost for %s attempt=%s (primary=%s); aborting cleanly without DB overwrite.",
                    scan_id, identity.attempt_id, p_cause,
                )
                return {
                    "status": "aborted_ownership_lost",
                    "scan_id": scan_id,
                    "attempt_id": identity.attempt_id,
                    "primary_cause": p_cause,
                }
            except ScanCancelledException:
                ExecutionManifestStore.mark_attempt_status(session_dir, identity.attempt_id, "cancelled")
                cur_manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
                if hb_mgr.has_ownership():
                    if cur_manifest.get("published_attempt_id") != identity.attempt_id:
                        _safe_ingest_terminal_outcome(scan_id, domain, session_dir, identity, "stopped")
                else:
                    reconcile_ctx = {
                        "primary_cause": "cancelled",
                        "primary_reason": "user_requested",
                        "secondary_ownership_loss_reason": "ownership_lost_before_cancelled_publish",
                    }
                return {"status": "stopped", "final_status": "stopped", "scan_id": scan_id, "attempt_id": identity.attempt_id}
            except (ScanStalledError, _CelerySoftTimeout) as te:
                abort_snap = hb_mgr.get_snapshot() if hasattr(hb_mgr, "get_snapshot") else {}
                p_cause = abort_snap.get("primary_abort_kind") or ("stalled" if isinstance(te, ScanStalledError) else "soft_time_limit_exceeded")
                p_reason = abort_snap.get("primary_abort_reason") or str(te)
                ExecutionManifestStore.mark_attempt_status(
                    session_dir,
                    identity.attempt_id,
                    "timed_out",
                    reason=str(te) or p_reason,
                    extra={
                        "original_abort_cause": p_cause,
                        "original_abort_reason": p_reason,
                    },
                )
                cur_manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
                if hb_mgr.has_ownership():
                    if cur_manifest.get("published_attempt_id") != identity.attempt_id:
                        _safe_ingest_terminal_outcome(scan_id, domain, session_dir, identity, "timed_out")
                    return {
                        "status": "timed_out",
                        "final_status": "timed_out",
                        "scan_id": scan_id,
                        "attempt_id": identity.attempt_id,
                        "fencing_token": identity.fencing_token,
                        "published_attempt_id": cur_manifest.get("published_attempt_id"),
                        "terminal_reason": p_cause,
                    }
                reconcile_ctx = {
                    "primary_cause": p_cause,
                    "primary_reason": p_reason or str(te),
                    "secondary_ownership_loss_reason": abort_snap.get("secondary_ownership_loss_reason") or "ownership_lost_before_timed_out_publish",
                }
                return {
                    "status": "aborted_ownership_lost",
                    "scan_id": scan_id,
                    "attempt_id": identity.attempt_id,
                    "primary_cause": p_cause,
                }
            except Exception as e:
                disk_st = str((get_status(scan_id) or {}).get("status") or "").strip().lower()
                terminal_st = disk_st if disk_st in ("partial", "failed") else "failed"
                ExecutionManifestStore.mark_attempt_status(session_dir, identity.attempt_id, terminal_st, reason=str(e))
                logger.error("[Celery Worker] Error in full scan %s attempt=%s: %s", scan_id, identity.attempt_id, e)
                cur_manifest = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
                if hb_mgr.has_ownership():
                    if cur_manifest.get("published_attempt_id") != identity.attempt_id:
                        _safe_ingest_terminal_outcome(scan_id, domain, session_dir, identity, terminal_st)
                else:
                    reconcile_ctx = {
                        "primary_cause": terminal_st,
                        "primary_reason": str(e),
                        "secondary_ownership_loss_reason": "ownership_lost_before_error_publish",
                    }
                raise
    finally:
        if reconcile_ctx is not None:
            try:
                rec_res = reconcile_stranded_scan_status(
                    session_dir,
                    scan_id,
                    expected_attempt_id=identity.attempt_id,
                    expected_fencing_token=identity.fencing_token,
                    primary_cause=reconcile_ctx.get("primary_cause"),
                    primary_reason=reconcile_ctx.get("primary_reason"),
                    secondary_ownership_loss_reason=reconcile_ctx.get("secondary_ownership_loss_reason"),
                    db_session_factory=SessionLocal,
                    ingest_fn=ingest_scan_from_directory,
                )
                if isinstance(rec_res, dict) and rec_res.get("reconciled"):
                    logger.info(
                        "[Celery Worker] Reconciled stranded scan %s attempt=%s -> status=%s",
                        scan_id, identity.attempt_id, rec_res.get("status"),
                    )
                else:
                    logger.warning(
                        "[Celery Worker] Stranded scan reconciliation skipped for %s attempt=%s: %s",
                        scan_id, identity.attempt_id, rec_res,
                    )
            except Exception as rec_exc:
                logger.warning("[Celery Worker] Stranded scan reconciliation skipped/failed for %s: %s", scan_id, rec_exc)


def _publish_budget_exhausted_outcome(
    scan_id: str,
    domain: str,
    session_dir: str,
    identity: Any,
    hb_mgr: Any,
    reason: str,
) -> None:
    """Publishes verified partial findings as timed_out when the global adaptive budget is exhausted."""
    from core.pipeline import _collect_verified_findings_for_terminal_publish
    from core.scan_lifecycle import AttemptResultPublisher
    from core.stage3_vulnerabilities import unify_and_save_vulnerabilities

    if not hb_mgr.has_ownership():
        return
    try:
        nuc_f, wap_f, _ = _collect_verified_findings_for_terminal_publish(
            session_dir, scan_id, identity.attempt_id, {}
        )
        unified = unify_and_save_vulnerabilities(
            session_dir, scan_id, nuc_f, wap_f,
            write_canonical=False, update_session_status=False, allow_network_probes=False,
        ) or []
        publisher = AttemptResultPublisher(session_dir, scan_id, identity)
        publisher.publish_atomic(
            domain=domain,
            final_status="timed_out",
            tool_statuses={},
            scan_profile="comprehensive",
            unified_findings=unified,
            metadata_dict={"terminal_reason": reason, "budget_exhausted": True},
            lease_or_mgr=hb_mgr,
            db_session_factory=SessionLocal,
            ingest_fn=ingest_scan_from_directory,
            terminal_reason=reason,
        )
        update_status(
            scan_id,
            status="timed_out",
            stage="timed_out",
            tool="none",
            is_completed=True,
            has_error=True,
            error="استُنفد السقف الزمني الإجمالي للفحص؛ تم نشر النتائج الموثقة المتاحة.",
            attempt_id=identity.attempt_id,
            fencing_token=identity.fencing_token,
            clear_active_attempt=True,
            extra_fields={"terminal_reason": reason, "execution_finished": True, "resume_eligible": True},
            force_transition=True,
        )
    except Exception as exc:
        logger.warning("[Lifecycle] Budget-exhausted publication failed for %s: %s", scan_id, exc)


def _run_stage_with_lease(scan_id: str, task_obj: Any, fn) -> Any:
    from core.runner import (
        clear_active_execution_context,
        set_active_execution_context,
    )
    from core.scan_lifecycle import (
        ExecutionManifestStore,
        LeaseHeartbeatManager,
        OwnershipLostError,
        ScanStalledError,
        acquire_owned_attempt,
        default_worker_owner,
        reconcile_stranded_scan_status,
    )
    session_dir = get_session_dir(scan_id)
    os.makedirs(session_dir, exist_ok=True)
    task_id = str(getattr(getattr(task_obj, "request", None), "id", None) or f"stage-{uuid.uuid4().hex[:8]}")
    acquired, identity, lease, holder = acquire_owned_attempt(
        scan_id=scan_id,
        session_dir=session_dir,
        task_id=task_id,
        owner=default_worker_owner(),
        db_session_factory=SessionLocal,
    )
    if not acquired or identity is None or lease is None:
        return {"status": "skipped", "reason": "already_running_active_lease", "holder": holder, "scan_id": scan_id}
    hb_stage = LeaseHeartbeatManager(
        lease=lease,
        on_abort=lambda _: cleanup_scan_containers(scan_id, attempt_id=identity.attempt_id),
    )
    stage_reconcile_ctx: Optional[Dict[str, Any]] = None
    set_active_execution_context(scan_id, identity.attempt_id, lease_manager=hb_stage)
    try:
        with hb_stage:
            try:
                res = fn()
                ExecutionManifestStore.mark_attempt_status(session_dir, identity.attempt_id, "completed")
                return res
            except OwnershipLostError as ole:
                snap = hb_stage.get_snapshot() if hasattr(hb_stage, "get_snapshot") else {}
                p_cause = getattr(ole, "primary_cause", None) or snap.get("primary_abort_kind")
                p_reason = getattr(ole, "primary_reason", None) or snap.get("primary_abort_reason")
                sec_reason = (
                    getattr(ole, "secondary_ownership_loss_reason", None)
                    or snap.get("secondary_ownership_loss_reason")
                    or str(ole)
                )
                ExecutionManifestStore.mark_attempt_status(
                    session_dir,
                    identity.attempt_id,
                    "ownership_lost",
                    reason=str(ole),
                    extra={
                        "original_abort_cause": p_cause,
                        "original_abort_reason": p_reason,
                        "secondary_ownership_loss_reason": sec_reason,
                    },
                )
                stage_reconcile_ctx = {
                    "primary_cause": p_cause or "ownership_lost",
                    "primary_reason": p_reason or str(ole),
                    "secondary_ownership_loss_reason": sec_reason,
                }
                return {"status": "aborted_ownership_lost", "scan_id": scan_id, "attempt_id": identity.attempt_id}
            except ScanStalledError as se:
                ExecutionManifestStore.mark_attempt_status(
                    session_dir,
                    identity.attempt_id,
                    "timed_out",
                    reason=str(se),
                    extra={"original_abort_cause": "stalled", "original_abort_reason": str(se)},
                )
                if not hb_stage.has_ownership():
                    stage_reconcile_ctx = {
                        "primary_cause": "stalled",
                        "primary_reason": str(se),
                        "secondary_ownership_loss_reason": "ownership_lost_before_stage_timeout",
                    }
                raise
            except ScanCancelledException as ce:
                ExecutionManifestStore.mark_attempt_status(session_dir, identity.attempt_id, "cancelled", reason=str(ce))
                raise
            except Exception as exc:
                ExecutionManifestStore.mark_attempt_status(session_dir, identity.attempt_id, "failed", reason=str(exc))
                raise
    finally:
        clear_active_execution_context(scan_id)
        if stage_reconcile_ctx is not None:
            try:
                rec_res = reconcile_stranded_scan_status(
                    session_dir,
                    scan_id,
                    expected_attempt_id=identity.attempt_id,
                    expected_fencing_token=identity.fencing_token,
                    primary_cause=stage_reconcile_ctx.get("primary_cause"),
                    primary_reason=stage_reconcile_ctx.get("primary_reason"),
                    secondary_ownership_loss_reason=stage_reconcile_ctx.get("secondary_ownership_loss_reason"),
                    db_session_factory=SessionLocal,
                )
                if isinstance(rec_res, dict) and rec_res.get("reconciled"):
                    logger.info(
                        "[Celery Worker] Reconciled stranded scan %s attempt=%s -> status=%s",
                        scan_id, identity.attempt_id, rec_res.get("status"),
                    )
                else:
                    logger.warning(
                        "[Celery Worker] Stranded scan reconciliation skipped for %s attempt=%s: %s",
                        scan_id, identity.attempt_id, rec_res,
                    )
            except Exception as rec_exc:
                logger.warning("[Celery Worker] Stranded scan reconciliation skipped/failed for %s: %s", scan_id, rec_exc)


@celery_app.task(bind=True, name="yemenscan.tasks.stage1_discovery")
def celery_run_stage1(self, scan_id: str, domain: Optional[str] = None):
    """Executes stage 1 (Discovery) via Celery worker under scan lease, resolving domain from PostgreSQL."""
    from core.execution_engine import run_stage1_pipeline

    ctx = _load_scan_execution_context(scan_id)
    if not ctx["owner_is_active"]:
        return _abort_task_for_disabled_owner(scan_id)
    resolved_domain = ctx["domain"] or domain
    if not resolved_domain:
        raise ValueError(f"Could not resolve target domain for stage1 scan_id={scan_id!r}.")
    _verify_worker_session_target(scan_id, resolved_domain)
    return _run_stage_with_lease(scan_id, self, lambda: run_stage1_pipeline(scan_id, resolved_domain))


@celery_app.task(bind=True, name="yemenscan.tasks.stage2_web_probing")
def celery_run_stage2(self, scan_id: str):
    """Executes stage 2 (Web Probing) via Celery worker under scan lease."""
    from core.execution_engine import run_stage2_pipeline
    ctx = _load_scan_execution_context(scan_id)
    if not ctx["owner_is_active"]:
        return _abort_task_for_disabled_owner(scan_id)
    _verify_worker_session_target(scan_id)
    return _run_stage_with_lease(scan_id, self, lambda: run_stage2_pipeline(scan_id))


@celery_app.task(bind=True, name="yemenscan.tasks.stage3_vulnerabilities",
                 soft_time_limit=1800, time_limit=2400)
def celery_run_stage3(self, scan_id: str, scan_profile: str = "comprehensive"):
    """Executes stage 3 (Vulnerabilities) via Celery worker under scan lease and comprehensive policy."""
    from core.execution_engine import run_stage3_pipeline
    from core.security_scan_planner import normalize_sequential_scan_policy
    ctx = _load_scan_execution_context(scan_id)
    if not ctx["owner_is_active"]:
        return _abort_task_for_disabled_owner(scan_id)
    scan_profile = normalize_sequential_scan_policy(scan_profile)
    _verify_worker_session_target(scan_id)
    return _run_stage_with_lease(scan_id, self, lambda: run_stage3_pipeline(scan_id, scan_profile=scan_profile))


@celery_app.task(bind=True, name="yemenscan.tasks.tool_in_session")
def celery_run_tool(self, scan_id: str, tool_name: str, options: Dict[str, Any]):
    """Executes an individual tool in a session via Celery worker under scan lease."""
    from core.execution_engine import run_tool_in_session
    ctx = _load_scan_execution_context(scan_id)
    if not ctx["owner_is_active"]:
        return _abort_task_for_disabled_owner(scan_id, tool_name=tool_name)
    _verify_worker_session_target(scan_id)
    return _run_stage_with_lease(scan_id, self, lambda: run_tool_in_session(scan_id, tool_name, options))


@celery_app.task(bind=True, name="yemenscan.tasks.update_nuclei_templates")
def celery_update_nuclei_templates(self):
    """Executes asynchronous background template update & validation."""
    from core.template_updater import run_template_update_job
    return run_template_update_job()


@celery_app.task(
    bind=True,
    name="yemenscan.tasks.standalone_tool",
    soft_time_limit=1800,
    time_limit=2400
)
def celery_run_standalone_tool(
    self,
    scan_id: str,
    tool_name: Optional[str] = None,
    target: Any = None,
    options: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Executes an independent security tool asynchronously inside a Celery worker.
    IAM.2.1 / IAM.2.6 / IAM.2.7:
    - Loads authoritative owner_id, tool_name, target, and options from PostgreSQL
      (`ScanSessions.stats_summary['_exec_spec']`) so Celery broker args carry ONLY `scan_id`.
    - Refuses execution for any session not registered with a valid `owner_id` in PostgreSQL.
    - Persists verified results into PostgreSQL under the authoritative owner.
    """
    ctx = _load_scan_execution_context(scan_id)
    owner_id: int = ctx["owner_id"]
    exec_spec = ctx.get("exec_spec") or {}

    resolved_tool = tool_name or exec_spec.get("tool")
    if not ctx["owner_is_active"]:
        return _abort_task_for_disabled_owner(
            scan_id,
            tool_name=(str(resolved_tool).strip().lower() if resolved_tool else None),
        )
    resolved_target = target if target is not None else exec_spec.get("target")
    resolved_opts = options if options is not None else (exec_spec.get("options") or {})

    # Fallback to server-side frozen Nuclei manifest if needed
    if not resolved_target and resolved_tool == "nuclei":
        try:
            frozen_path = os.path.join(get_session_dir(scan_id), "nuclei_frozen_selection.json")
            if os.path.exists(frozen_path):
                with open(frozen_path, "r", encoding="utf-8") as fh:
                    f_data = json.load(fh)
                resolved_target = f_data.get("target")
                if not resolved_opts:
                    resolved_opts = {
                        "profile": "independent_catalog",
                        "targets": f_data.get("frozen_ready_ids") or [],
                    }
        except Exception:
            pass

    tool_clean = str(resolved_tool or "").strip().lower()
    if tool_clean not in ALLOWED_STANDALONE_TOOLS:
        err = f"Tool '{tool_clean}' is not in allowed standalone tools list."
        logger.error("[Celery Worker] %s", err)
        update_status(scan_id, status="failed", stage="failed", is_completed=True, has_error=True, error=err)
        raise ValueError(err)

    # Defense-in-depth: re-verify target safety & lab posture inside Celery Worker before Docker execution
    session_dir = get_session_dir(scan_id)
    try:
        clean_target = _validate_standalone_with_lab(tool_clean, resolved_target)
        if os.path.isfile(os.path.join(session_dir, "status.json")):
            get_session_execution_context(session_dir)
    except TargetValidationError as ve:
        err_ui = f"فشل التحقق الأمني داخل عامل Celery للهدف: {str(ve)}"
        err_console = f"Target security validation failed inside Celery worker: {str(ve)}"
        logger.error("[Celery Worker] %s", err_console)
        update_status(scan_id, status="failed", stage="failed", is_completed=True, has_error=True, error=err_ui, log_message=err_ui)
        raise ValueError(err_ui)

    from core.runner import ScanCancelledException, is_scan_cancelled

    session_dir = get_session_dir(scan_id)
    opts = options or {}

    # Cross-container cancellation guard: abort cleanly if user stopped scan while queued
    if is_scan_cancelled(scan_id):
        logger.info("[Celery Worker] Standalone tool %s for %s cancelled before start.", tool_clean, scan_id)
        stopped_res = {
            "tool": tool_clean,
            "status": "stopped",
            "scan_id": scan_id,
            "target": str(clean_target),
            "total_findings": 0,
            "findings": [],
            "error_message": "تم إيقاف الفحص بواسطة المستخدم قبل بدء التنفيذ.",
        }
        update_status(
            scan_id,
            status="stopped",
            stage="stopped",
            tool=tool_clean,
            progress=100,
            is_completed=True,
            has_error=False,
            error=None,
            tool_status={tool_clean: "stopped"},
            log_message=f"🛑 تم إيقاف تنفيذ أداة {tool_clean} قبل البدء بناءً على طلب المستخدم.",
        )
        try:
            with SessionLocal() as db:
                complete_scan_session(db, scan_id, status="stopped")
        except Exception:
            pass
        return stopped_res

    # IAM.5.5 / IAM.6.5: Atomically acquire a worker execution slot without disabling queuing.
    from core.platform_settings import try_acquire_worker_execution_slot
    slot = try_acquire_worker_execution_slot(scan_id, target_status="running")
    if not slot.acquired:
        logger.info(
            "[Celery Worker] Worker concurrency limit reached (%s/%s running); keeping standalone %s (%s) queued for retry.",
            slot.active_running,
            slot.max_concurrency,
            tool_clean,
            scan_id,
        )
        raise self.retry(countdown=5, max_retries=None)

    session_dir = get_session_dir(scan_id)
    os.makedirs(session_dir, exist_ok=True)
    opts = resolved_opts or {}

    from core.runner import clear_active_execution_context, set_active_execution_context
    from core.scan_lifecycle import (
        ExecutionManifestStore,
        LeaseHeartbeatManager,
        acquire_owned_attempt,
        default_worker_owner,
    )

    standalone_task_id = str(
        getattr(getattr(self, "request", None), "id", None)
        or f"standalone-{uuid.uuid4().hex[:8]}"
    )
    lease_acquired, standalone_identity, standalone_lease, lease_holder = acquire_owned_attempt(
        scan_id=scan_id,
        session_dir=session_dir,
        task_id=standalone_task_id,
        owner=default_worker_owner(),
        domain=str(clean_target),
        db_session_factory=SessionLocal,
    )
    if not lease_acquired or standalone_identity is None or standalone_lease is None:
        logger.warning(
            "[Celery Worker] Skipping duplicate standalone %s for %s: active lease held by %s",
            tool_clean,
            scan_id,
            lease_holder,
        )
        return {
            "status": "skipped",
            "final_status": "skipped",
            "reason": "already_running_active_lease",
            "scan_id": scan_id,
            "tool": tool_clean,
        }

    standalone_stall_timeout = max(
        1800.0,
        float(os.getenv("YEMENSCAN_STANDALONE_STALL_TIMEOUT_SECONDS", "1800")),
    )
    hb_standalone = LeaseHeartbeatManager(
        lease=standalone_lease,
        stall_timeout_seconds=standalone_stall_timeout,
        no_progress_timeout_seconds=standalone_stall_timeout,
        silent_process_grace_seconds=max(standalone_stall_timeout, 2100.0),
        check_cancelled_fn=is_scan_cancelled,
        on_abort=lambda _: cleanup_scan_containers(
            scan_id, attempt_id=standalone_identity.attempt_id
        ),
    )

    logger.info(
        "[Celery Worker] Starting standalone tool %s for scan %s (%s, attempt=%s)",
        tool_clean,
        scan_id,
        redact_target_ref(clean_target),
        standalone_identity.attempt_id,
    )

    update_status(
        scan_id,
        status="running",
        stage=f"running_{tool_clean}",
        tool=tool_clean,
        progress=20,
        log_message=f"بدء تشغيل أداة {tool_clean} المستقلة في عامل Celery..."
    )

    set_active_execution_context(scan_id, standalone_identity.attempt_id, lease_manager=hb_standalone)
    try:
        with hb_standalone:
            try:
                if tool_clean == "subfinder":
                    from core.standalone_tools.subfinder_standalone import run_standalone_subfinder
                    res = run_standalone_subfinder(domain=str(clean_target), session_dir=session_dir, scan_id=scan_id)
                elif tool_clean == "naabu":
                    from core.standalone_tools.naabu_standalone import run_standalone_naabu
                    ports = opts.get("ports")
                    res = run_standalone_naabu(target=str(clean_target), ports=ports, session_dir=session_dir, scan_id=scan_id)
                elif tool_clean == "httpx":
                    from core.standalone_tools.httpx_standalone import run_standalone_httpx
                    targets = clean_target if isinstance(clean_target, list) else [str(clean_target)]
                    res = run_standalone_httpx(targets=targets, session_dir=session_dir, scan_id=scan_id)
                elif tool_clean == "kiterunner":
                    from core.standalone_tools.kiterunner_standalone import run_standalone_kiterunner
                    res = run_standalone_kiterunner(target_url=str(clean_target), session_dir=session_dir, scan_id=scan_id)
                elif tool_clean == "nuclei":
                    from core.standalone_tools import run_standalone_nuclei_task
                    if opts.get("profile") == "independent_catalog":
                        res = run_standalone_nuclei_task(
                            target_url=str(clean_target),
                            session_dir=session_dir,
                            scan_id=scan_id,
                            options=opts,
                        )
                    else:
                        res = run_standalone_nuclei_task(
                            target_url=str(clean_target),
                            severity=opts.get("severity"),
                            category=opts.get("category"),
                            tags=opts.get("tags"),
                            session_dir=session_dir,
                            scan_id=scan_id,
                        )
                elif tool_clean == "wapiti":
                    from core.standalone_tools.wapiti_standalone import run_standalone_wapiti
                    res = run_standalone_wapiti(
                        target_url=str(clean_target),
                        modules=opts.get("modules"),
                        profile=opts.get("profile", "safe"),
                        session_dir=session_dir,
                        scan_id=scan_id
                    )
                elif tool_clean == "origin":
                    from core.standalone_tools.origin_standalone import run_standalone_origin_recon
                    res = run_standalone_origin_recon(
                        domain=str(clean_target),
                        session_dir=session_dir,
                        scan_id=scan_id,
                    )
                else:
                    raise ValueError(f"Unhandled tool: {tool_clean}")

                # Persist results atomically in session directory
                results_file = os.path.join(session_dir, "results.json")
                try:
                    atomic_write_json(
                        results_file,
                        res,
                        indent=2,
                        ensure_ascii=False,
                        prefix=".results.",
                        suffix=".tmp",
                    )
                except Exception as fe:
                    logger.warning("[Celery Worker] Could not write results.json for %s: %s", scan_id, fe)

                # Resolve honest completion status preserving both catalog lifecycle states & unified target guard states
                # Never overwrite a user-issued cross-container stop with completed/failed
                raw_status = str(res.get("status") or "failed").strip().lower()
                if is_scan_cancelled(scan_id) and raw_status != "stopped":
                    raw_status = "stopped"
                    if isinstance(res, dict):
                        res["status"] = "stopped"
                        res.setdefault("error_message", "تم إيقاف الفحص بواسطة المستخدم.")
                if raw_status == "success":
                    final_status = "completed"
                    stage_status = "completed"
                    tool_stat = "success"
                    has_err = False
                    log_msg = f"اكتمل تنفيذ أداة {tool_clean} بنجاح."
                elif raw_status == "partial":
                    final_status = "partial"
                    stage_status = "partial"
                    tool_stat = "partial"
                    has_err = True
                    log_msg = f"انتهى تنفيذ أداة {tool_clean} بشكل جزئي مع حفظ النتائج المتاحة."
                elif raw_status == "stopped":
                    final_status = "stopped"
                    stage_status = "stopped"
                    tool_stat = "stopped"
                    has_err = False
                    log_msg = f"تم إيقاف تنفيذ أداة {tool_clean} مع حفظ النتائج المتاحة."
                elif raw_status in ("not_applicable", "skipped"):
                    final_status = "skipped"
                    stage_status = "skipped"
                    tool_stat = raw_status
                    has_err = False
                    log_msg = f"أداة {tool_clean} غير منطبقة على نوع الهدف وتم تخطيها ({res.get('reason') or raw_status})."
                elif raw_status in ("unsupported", "blocked"):
                    final_status = raw_status
                    stage_status = raw_status
                    tool_stat = raw_status
                    has_err = True
                    log_msg = f"تعذر تشغيل أداة {tool_clean} ({raw_status}): {res.get('reason') or res.get('error_code') or raw_status}"
                else:
                    final_status = "failed"
                    stage_status = "failed"
                    tool_stat = "failed"
                    has_err = True
                    log_msg = res.get("error_message") or res.get("reason") or f"انتهى تنفيذ أداة {tool_clean} بحالة فشل."

                # Save results and 7-state template_lifecycle atomically in status.json
                status_file = os.path.join(session_dir, "status.json")
                try:
                    if os.path.exists(status_file):
                        with open(status_file, "r", encoding="utf-8") as sf:
                            s_dict = json.load(sf)
                        s_dict["results"] = res
                        if isinstance(res.get("template_lifecycle"), dict):
                            s_dict["template_lifecycle"] = res["template_lifecycle"]
                        atomic_write_json(
                            status_file,
                            s_dict,
                            indent=2,
                            ensure_ascii=False,
                            prefix=".status.",
                            suffix=".tmp",
                        )
                except Exception:
                    pass

                # Persist standalone results atomically into PostgreSQL under the authoritative DB owner (IAM.2.6)
                try:
                    with SessionLocal() as db:
                        persist_standalone_results_to_db(
                            db,
                            scan_id=scan_id,
                            owner_id=owner_id,
                            tool_name=tool_clean,
                            results=res if isinstance(res, dict) else {},
                            final_status=final_status,
                        )
                except Exception as db_err:
                    logger.warning("[Celery Worker] DB persistence warning for standalone %s %s: %s", tool_clean, scan_id, db_err)
                update_status(
                    scan_id,
                    status=final_status,
                    stage=stage_status,
                    tool=tool_clean,
                    progress=100,
                    is_completed=True,
                    has_error=has_err,
                    error=(res.get("error_message") or res.get("reason")) if has_err else None,
                    tool_status={tool_clean: tool_stat},
                    log_message=log_msg,
                )
                attempt_terminal = (
                    "completed"
                    if final_status in ("completed", "skipped")
                    else ("cancelled" if final_status == "stopped" else final_status)
                )
                ExecutionManifestStore.mark_attempt_status(
                    session_dir,
                    standalone_identity.attempt_id,
                    attempt_terminal,
                    reason=(res.get("error_message") or res.get("reason")) if has_err else None,
                )
                # IAM.2.7: Return minimal non-sensitive status metadata to Celery result backend
                # (full scan findings/assets remain safely stored in server-side session storage + PostgreSQL).
                return {
                    "status": raw_status,
                    "final_status": final_status,
                    "scan_id": scan_id,
                    "tool": tool_clean,
                }
            except ScanCancelledException:
                logger.info("[Celery Worker] Standalone tool %s for %s stopped by user.", tool_clean, scan_id)
                ExecutionManifestStore.mark_attempt_status(
                    session_dir,
                    standalone_identity.attempt_id,
                    "cancelled",
                    reason="user_cancelled",
                )
                update_status(
                    scan_id,
                    status="stopped",
                    stage="stopped",
                    tool=tool_clean,
                    progress=100,
                    is_completed=True,
                    has_error=False,
                    error=None,
                    tool_status={tool_clean: "stopped"},
                    log_message=f"🛑 تم إيقاف تنفيذ أداة {tool_clean} بواسطة المستخدم.",
                )
                try:
                    with SessionLocal() as db:
                        complete_scan_session(db, scan_id, status="stopped")
                except Exception:
                    pass
                return {
                    "tool": tool_clean,
                    "status": "stopped",
                    "scan_id": scan_id,
                    "target": str(clean_target),
                    "total_findings": 0,
                    "findings": [],
                    "error_message": "تم إيقاف الفحص بواسطة المستخدم.",
                }
            except Exception as e:
                logger.error("[Celery Worker] Error executing standalone tool %s for %s: %s", tool_clean, scan_id, e)
                ExecutionManifestStore.mark_attempt_status(
                    session_dir,
                    standalone_identity.attempt_id,
                    "failed",
                    reason=str(e),
                )
                update_status(
                    scan_id,
                    status="failed",
                    stage="failed",
                    tool=tool_clean,
                    progress=100,
                    is_completed=True,
                    has_error=True,
                    error=str(e),
                    log_message=f"حدث استثناء أثناء تشغيل أداة {tool_clean}: {str(e)}"
                )
                raise e
    finally:
        clear_active_execution_context(scan_id)


# ---------------------------------------------------------------------------
# Smart Dispatcher (Celery with graceful BackgroundTasks fallback)
# ---------------------------------------------------------------------------

def _compute_dynamic_celery_limits(
    profile_cfg: Dict[str, Any],
    session_dir: Optional[str] = None,
    continuations_used: int = 0,
) -> tuple[int, int]:
    """
    Computes adaptive Celery (soft_time_limit, time_limit) for a single bounded
    execution slice, strictly below Redis/Kombu `visibility_timeout - 1800` headroom.
    """
    from core.scan_lifecycle import compute_adaptive_lifecycle_budget
    plan = compute_adaptive_lifecycle_budget(
        profile_cfg,
        session_dir=session_dir,
        continuations_used=continuations_used,
    )
    return int(plan["slice_soft_limit"]), int(plan["slice_hard_limit"])


def dispatch_scan_pipeline(
    domain: str,
    scan_id: str,
    scan_profile: str = "comprehensive",
    background_tasks=None,
    resume: bool = False,
    pre_recorded_task_id: Optional[str] = None,
    allow_in_process_fallback: bool = True,
) -> str:
    """
    Dispatches full scan to Celery worker with single-recorded dispatch epoch & task_id;
    otherwise falls back to FastAPI BackgroundTasks / in-process ONLY when
    `allow_in_process_fallback=True`.
    """
    from core.security_scan_planner import SecurityScanPlanner, normalize_sequential_scan_policy
    from core.scan_lifecycle import ExecutionManifestStore, _get_accumulated_consumed_seconds, compute_adaptive_lifecycle_budget
    scan_profile = normalize_sequential_scan_policy(scan_profile)
    planner = SecurityScanPlanner()
    profile_cfg = planner.get_profile_config(scan_profile)
    sess_dir = None
    try:
        sess_dir = get_session_dir(scan_id)
    except Exception:
        sess_dir = None
    manifest = ExecutionManifestStore.load(sess_dir, scan_id=scan_id, domain=domain) if sess_dir else {}
    cont_used = int(manifest.get("continuations_used") or 0)
    completed_cp = [
        k for k, v in (manifest.get("checkpoints") or {}).items()
        if isinstance(v, dict) and v.get("status") in ("completed", "success", "empty", "not_applicable")
    ]
    applied_b = manifest.get("applied_slice_budget") if isinstance(manifest.get("applied_slice_budget"), dict) else {}
    if pre_recorded_task_id and isinstance(manifest.get("budget_plan"), dict) and applied_b.get("task_id") == pre_recorded_task_id:
        budget_plan = dict(manifest["budget_plan"])
    else:
        budget_plan = compute_adaptive_lifecycle_budget(
            profile_cfg,
            session_dir=sess_dir,
            completed_stages=completed_cp,
            continuations_used=cont_used,
            consumed_seconds=_get_accumulated_consumed_seconds(sess_dir, manifest),
        )
    soft_tl = int(budget_plan["slice_soft_limit"])
    hard_tl = int(budget_plan["slice_hard_limit"])
    task_id = pre_recorded_task_id or str(uuid.uuid4())

    if sess_dir and not pre_recorded_task_id:
        try:
            ExecutionManifestStore.record_dispatch(
                sess_dir,
                scan_id=scan_id,
                domain=domain,
                task_id=task_id,
                scan_profile=scan_profile,
                resume=resume,
                budget_plan=budget_plan,
                continuations_used=cont_used,
            )
        except Exception as man_err:
            logger.warning("[Dispatcher] Failed recording dispatch manifest for %s: %s", scan_id, man_err)

    if is_celery_broker_reachable():
        try:
            # IAM.2.7: Pass ONLY scan_id & non-sensitive profile/resume flags (NO raw target domain in Celery args)
            celery_run_full_pipeline.apply_async(
                kwargs={"scan_id": scan_id, "scan_profile": scan_profile, "resume": resume},
                task_id=task_id,
                soft_time_limit=soft_tl,
                time_limit=hard_tl,
                ignore_result=True
            )
            print(f"[+] Scan {scan_id} (task_id={task_id}, resume={resume}) dispatched to Celery worker (profile={scan_profile}, slice_soft={soft_tl}s, slice_hard={hard_tl}s, vis_timeout={budget_plan['visibility_timeout']}s).", flush=True)
            return "celery"
        except Exception as ex:
            if not allow_in_process_fallback:
                raise BrokerConnectionError(f"Celery continuation dispatch failed for {scan_id}: {sanitize_log_text(ex)}") from ex
            print(f"[!] Warning: Celery dispatch failed ({sanitize_log_text(ex)}), falling back to background tasks.", flush=True)
    elif not allow_in_process_fallback:
        raise BrokerConnectionError(f"Celery broker unreachable for continuation dispatch of {scan_id}.")

    # Fallback to local background tasks (web ingress only)
    if background_tasks:
        background_tasks.add_task(_execute_full_scan_fallback, domain, scan_id, scan_profile, resume)
    else:
        _execute_full_scan_fallback(domain, scan_id, scan_profile, resume)
    return "background_tasks"


def dispatch_stage1(scan_id: str, domain: str, background_tasks=None) -> str:
    _verify_worker_session_target(scan_id, domain)
    if is_celery_broker_reachable():
        try:
            # IAM.2.7: Pass ONLY scan_id (worker loads target domain from PostgreSQL)
            celery_run_stage1.apply_async(args=[scan_id], ignore_result=True)
            print(f"[+] Stage 1 for {scan_id} dispatched to Celery worker.", flush=True)
            return "celery"
        except Exception:
            pass
    from core.execution_engine import run_stage1_pipeline
    if background_tasks:
        background_tasks.add_task(run_stage1_pipeline, scan_id, domain)
    else:
        run_stage1_pipeline(scan_id, domain)
    return "background_tasks"


def dispatch_stage2(scan_id: str, background_tasks=None) -> str:
    if is_celery_broker_reachable():
        try:
            celery_run_stage2.apply_async(args=[scan_id], ignore_result=True)
            print(f"[+] Stage 2 for {scan_id} dispatched to Celery worker.", flush=True)
            return "celery"
        except Exception:
            pass
    from core.execution_engine import run_stage2_pipeline
    if background_tasks:
        background_tasks.add_task(run_stage2_pipeline, scan_id)
    else:
        run_stage2_pipeline(scan_id)
    return "background_tasks"


def dispatch_stage3(scan_id: str, scan_profile: str = "comprehensive", background_tasks=None) -> str:
    """Dispatches sequential Stage 3 under unified comprehensive policy."""
    from core.security_scan_planner import SecurityScanPlanner, normalize_sequential_scan_policy
    scan_profile = normalize_sequential_scan_policy(scan_profile)
    planner = SecurityScanPlanner()
    profile_cfg = planner.get_profile_config(scan_profile)
    sess_dir = None
    try:
        sess_dir = get_session_dir(scan_id)
    except Exception:
        sess_dir = None
    soft_tl, hard_tl = _compute_dynamic_celery_limits(profile_cfg, session_dir=sess_dir)

    if is_celery_broker_reachable():
        try:
            celery_run_stage3.apply_async(
                args=[scan_id, scan_profile],
                soft_time_limit=soft_tl,
                time_limit=hard_tl,
                ignore_result=True
            )
            print(f"[+] Stage 3 for {scan_id} dispatched to Celery worker (profile={scan_profile}, soft_limit={soft_tl}s, hard_limit={hard_tl}s).", flush=True)
            return "celery"
        except Exception:
            pass
    from core.execution_engine import run_stage3_pipeline
    if background_tasks:
        background_tasks.add_task(run_stage3_pipeline, scan_id, scan_profile)
    else:
        run_stage3_pipeline(scan_id, scan_profile)
    return "background_tasks"


def dispatch_tool(scan_id: str, tool_name: str, options: Dict[str, Any], background_tasks=None) -> str:
    if is_celery_broker_reachable():
        try:
            celery_run_tool.apply_async(args=[scan_id, tool_name, options], ignore_result=True)
            print(f"[+] Tool {tool_name} for {scan_id} dispatched to Celery worker.", flush=True)
            return "celery"
        except Exception:
            pass
    from core.execution_engine import run_tool_in_session
    if background_tasks:
        background_tasks.add_task(run_tool_in_session, scan_id, tool_name, options)
    else:
        run_tool_in_session(scan_id, tool_name, options)
    return "background_tasks"


def _execute_full_scan_fallback(domain: str, scan_id: str, scan_profile: str = "comprehensive", resume: bool = False):
    """In-process execution of full scan with DB ingestion honoring true terminal status."""
    try:
        ctx = _load_scan_execution_context(scan_id)
        if not ctx["owner_is_active"]:
            _abort_task_for_disabled_owner(scan_id)
            return
        outcome = run_full_pipeline(domain, scan_id, scan_profile=scan_profile, resume=resume)
        cur_st = get_status(scan_id) or {}
        if cur_st.get("status") == "running" and not cur_st.get("is_completed"):
            return
        final_st = (outcome.get("status") if isinstance(outcome, dict) else None)
        try:
            with SessionLocal() as db:
                ingest_scan_from_directory(
                    db,
                    scan_id,
                    domain=domain,
                    override_final_status=final_st,
                    override_stage=final_st,
                )
        except Exception as db_err:
            print(f"[!] Database ingestion error for {scan_id}: {db_err}", flush=True)
    except Exception as e:
        print(f"[!] Error in scan background task for {scan_id}: {e}", flush=True)
        try:
            with SessionLocal() as db:
                complete_scan_session(db, scan_id, status="failed")
        except Exception:
            pass


def dispatch_template_update(background_tasks=None) -> Dict[str, str]:
    """Dispatches template update to Celery or FastAPI BackgroundTasks."""
    from core.template_updater import run_template_update_job
    if is_celery_broker_reachable():
        try:
            celery_update_nuclei_templates.apply_async(ignore_result=True)
            logger.info("[Celery Dispatcher] Template update dispatched to Celery worker.")
            return {"mode": "celery", "status": "started", "message": "تم إرسال مهمة تحديث القوالب إلى عامل سيليري في الخلفية."}
        except Exception as ex:
            logger.warning("[Celery Dispatcher] Failed to dispatch to Celery (%s), falling back.", ex)
    if background_tasks:
        background_tasks.add_task(run_template_update_job)
    else:
        import threading
        threading.Thread(target=run_template_update_job, daemon=True).start()
    return {"mode": "background_tasks", "status": "started", "message": "تم بدء تحديث القوالب في الخلفية."}


def dispatch_standalone_tool(
    tool_name: str,
    target: Any,
    options: Optional[Dict[str, Any]] = None,
    scan_id: Optional[str] = None,
    owner_id: Optional[int] = None,
    db=None,
) -> Dict[str, Any]:
    """
    Validates tool, inputs, and authenticated `owner_id`, registers the standalone
    scan session and ownership in PostgreSQL BEFORE scheduling (IAM.2.3), and
    dispatches ONLY `scan_id` to Celery (IAM.2.7). Strictly prohibits unowned
    scans and direct in-process tool execution.
    """
    tool_clean = str(tool_name or "").strip().lower()
    if tool_clean not in ALLOWED_STANDALONE_TOOLS:
        raise ValueError(
            f"الأداة غير معروفة: '{tool_name}'. الأدوات المسموحة هي: {', '.join(sorted(ALLOWED_STANDALONE_TOOLS))}"
        )

    # Validate target presence and security boundaries
    if not target or (isinstance(target, str) and not target.strip()) or (isinstance(target, list) and not target):
        raise ValueError("الهدف المطلوب فحصه غير صالح أو فارغ.")

    try:
        clean_target = _validate_standalone_with_lab(tool_clean, target)
    except TargetValidationError as ve:
        raise ValueError(str(ve))

    # Validate options whitelist: prevent arbitrary CLI/Docker injection
    opts = options or {}
    disallowed_keys = set(opts.keys()) - ALLOWED_STANDALONE_OPTIONS
    if disallowed_keys:
        raise ValueError(f"خيارات تشغيل غير مصرح بها: {', '.join(sorted(disallowed_keys))}")

    # IAM.2.3: Require a valid authenticated owner_id before creating/scheduling any scan
    if owner_id is None:
        raise ValueError("معرف المالك المصادق عليه (owner_id) مطلوب لتسجيل وتشغيل الفحص المستقل.")
    try:
        owner_id_int = int(owner_id)
    except (TypeError, ValueError) as exc:
        raise ValueError("معرف المالك (owner_id) غير صالح.") from exc
    if owner_id_int <= 0:
        raise ValueError("معرف المالك (owner_id) يجب أن يكون رقماً موجباً.")

    # Build server-signed/redacted target_spec when policy decision applies cleanly
    target_spec: Optional[Dict[str, Any]] = None
    try:
        first_item = clean_target[0] if isinstance(clean_target, list) and clean_target else str(clean_target)
        target_spec = evaluate_target_policy(
            str(first_item),
            check_dns=False,
            verify_lab_network=True,
        ).to_audit_dict()
    except Exception:
        target_spec = None

    # Create tracked disk session (task queuing remains enabled; concurrency is enforced atomically in worker)
    if not scan_id:
        scan_id = create_standalone_session(
            tool_clean,
            clean_target,
            opts,
            target_spec=target_spec,
            owner_id=owner_id_int,
        )

    # IAM.2.3: Register Target + ScanSession + _exec_spec in PostgreSQL BEFORE Celery dispatch
    db_domain = _extract_db_domain(clean_target)
    exec_spec = {
        "mode": "standalone",
        "tool": tool_clean,
        "target": clean_target,
        "options": opts,
    }
    if db is not None:
        create_target_and_session(
            db,
            db_domain,
            scan_id,
            owner_id=owner_id_int,
            initial_status="queued",
            current_stage=f"queued_{tool_clean}",
            stats_summary={"_exec_spec": exec_spec},
        )
    else:
        with SessionLocal() as own_db:
            create_target_and_session(
                own_db,
                db_domain,
                scan_id,
                owner_id=owner_id_int,
                initial_status="queued",
                current_stage=f"queued_{tool_clean}",
                stats_summary={"_exec_spec": exec_spec},
            )

    def _mark_db_scheduling_failed() -> None:
        try:
            if db is not None:
                complete_scan_session(db, scan_id, status="scheduling_failed", current_stage="scheduling_failed")
            else:
                with SessionLocal() as own_db:
                    complete_scan_session(own_db, scan_id, status="scheduling_failed", current_stage="scheduling_failed")
        except Exception:
            pass

    # Check broker reachability
    if not is_celery_broker_reachable():
        err_msg = "تعذر الاتصال بخادم الرسائل (Redis). لا يمكن جدولة الفحص المستقل حالياً."
        logger.error("[Celery Dispatcher] Broker unreachable for standalone %s (scan_id=%s)", tool_clean, scan_id)
        update_status(
            scan_id,
            status="scheduling_failed",
            stage="scheduling_failed",
            is_completed=True,
            has_error=True,
            error=err_msg,
            log_message="تعذر إرسال المهمة إلى وسيط الرسائل (Redis). تم إيقاف الفحص بأمان دون تشغيل محلي."
        )
        _mark_db_scheduling_failed()
        raise BrokerConnectionError(err_msg)

    # IAM.2.7: Dispatch ONLY scan_id to Celery (target/options loaded from PostgreSQL inside worker)
    try:
        task = celery_run_standalone_tool.apply_async(
            args=[scan_id],
            task_id=f"standalone_{scan_id}"
        )
        print(f"[+] Standalone tool {tool_clean} for {scan_id} dispatched to Celery worker (task_id={task.id}).", flush=True)
        return {
            "status": "scheduled",
            "scan_id": scan_id,
            "tool": tool_clean,
            "task_id": task.id,
            "target": target,
            "message": f"تمت جدولة فحص أداة {tool_clean} بنجاح عبر عامل Celery في الخلفية.",
            "status_endpoint": f"/api/tools/{scan_id}/status",
            "results_endpoint": f"/api/tools/{scan_id}/results"
        }
    except Exception as ex:
        err_msg = f"فشل إرسال المهمة إلى Celery: {str(ex)}"
        logger.error("[Celery Dispatcher] Failed to enqueue task %s: %s", scan_id, ex)
        update_status(
            scan_id,
            status="scheduling_failed",
            stage="scheduling_failed",
            is_completed=True,
            has_error=True,
            error=err_msg,
            log_message=f"فشل إرسال المهمة إلى Celery: {str(ex)}"
        )
        _mark_db_scheduling_failed()
        raise BrokerConnectionError(err_msg)


# ---------------------------------------------------------------------------
# Asynchronous Security Enrichment Tasks (NVD v2 + MITRE + EPSS + CISA KEV)
# ---------------------------------------------------------------------------

@celery_app.task(
    bind=True,
    name="yemenscan.tasks.enrich_cves",
    autoretry_for=(RuntimeError, ConnectionError, TimeoutError),
    retry_backoff=True,
    retry_backoff_max=300,
    max_retries=4,
    soft_time_limit=600,
    time_limit=900,
)
def celery_enrich_cves(
    self,
    cve_ids: list[str],
    scan_id: Optional[str] = None,
    force_refresh: bool = False,
) -> Dict[str, Any]:
    """
    Asynchronously enriches CVE records in PostgreSQL `vulnerability_catalog`
    from NIST NVD v2.0 (with MITRE CVE v5 fallback), FIRST.org EPSS batch API,
    MITRE CWE REST API, and local CISA KEV catalog, then recalibrates linked findings.
    """
    from core.enrichment_service import enrich_cve_batch

    logger.info("[Celery Enrichment] Starting CVE enrichment for %d CVEs (scan_id=%s)", len(cve_ids or []), scan_id)
    with SessionLocal() as db:
        result = enrich_cve_batch(db, cve_ids or [], force_refresh=force_refresh)
    logger.info("[Celery Enrichment] Completed: %s", result)
    return result


@celery_app.task(
    bind=True,
    name="yemenscan.tasks.sync_cisa_kev",
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_backoff_max=600,
    max_retries=3,
    soft_time_limit=180,
    time_limit=300,
)
def celery_sync_cisa_kev(self) -> Dict[str, Any]:
    """
    Daily atomic mirror synchronization of the official CISA Known Exploited
    Vulnerabilities JSON feed into PostgreSQL `cisa_kev_entries` (including
    withdrawn entry detection) and catalog propagation.
    """
    from core.enrichment_service import sync_cisa_kev_to_db, seed_cwe_definitions_to_db
    from core.threat_intel_client import _get_redis_client

    r_client = _get_redis_client()
    lock = None
    if r_client is not None:
        try:
            lock = r_client.lock("yemenscan:lock:sync_cisa_kev", timeout=240, blocking=False)
            if not lock.acquire(blocking=False):
                return {"status": "skipped", "reason": "locked_by_peer"}
        except Exception:
            lock = None

    try:
        with SessionLocal() as db:
            seed_cwe_definitions_to_db(db)
            res = sync_cisa_kev_to_db(db)
        logger.info("[Celery KEV Sync] Synced %s CISA KEV records (withdrawn=%s).", res.get("synced_entries"), res.get("withdrawn_entries"))
        return res
    finally:
        if lock is not None:
            try:
                lock.release()
            except Exception:
                pass


@celery_app.task(
    bind=True,
    name="yemenscan.tasks.sync_first_epss",
    autoretry_for=(RuntimeError, ConnectionError, TimeoutError),
    retry_backoff=True,
    retry_backoff_max=600,
    max_retries=4,
    soft_time_limit=300,
    time_limit=420,
)
def celery_sync_first_epss(self, cve_ids: Optional[list[str]] = None) -> Dict[str, Any]:
    """
    Independent daily synchronization of FIRST.org EPSS scores/percentiles
    for all active CVE entries in PostgreSQL `vulnerability_catalog`.
    """
    from core.enrichment_service import sync_epss_for_catalog
    from core.threat_intel_client import _get_redis_client

    r_client = _get_redis_client()
    lock = None
    if r_client is not None:
        try:
            lock = r_client.lock("yemenscan:lock:sync_first_epss", timeout=360, blocking=False)
            if not lock.acquire(blocking=False):
                return {"status": "skipped", "reason": "locked_by_peer"}
        except Exception:
            lock = None

    try:
        with SessionLocal() as db:
            res = sync_epss_for_catalog(db, cve_ids=cve_ids)
        logger.info("[Celery EPSS Sync] Updated %s EPSS records (unavailable=%s).", res.get("updated"), res.get("unavailable"))
        return res
    finally:
        if lock is not None:
            try:
                lock.release()
            except Exception:
                pass


@celery_app.task(
    bind=True,
    name="yemenscan.tasks.check_mitre_cwe_release",
    soft_time_limit=60,
    time_limit=120,
)
def celery_check_mitre_cwe_release(self) -> Dict[str, Any]:
    """Checks MITRE CWE REST API `/api/v1/cwe/version` for upstream release updates."""
    from core.enrichment_service import check_mitre_cwe_release_version

    with SessionLocal() as db:
        return check_mitre_cwe_release_version(db)


@celery_app.task(
    bind=True,
    name="yemenscan.tasks.sync_cwe_owasp",
    autoretry_for=(RuntimeError, ConnectionError, TimeoutError, RequestException),
    retry_backoff=True,
    retry_backoff_max=600,
    max_retries=2,
    soft_time_limit=900,
    time_limit=1200,
)
def celery_sync_cwe_owasp(self) -> Dict[str, Any]:
    """
    Safe atomic update of the official MITRE CWE & OWASP (2025/2021/API 2023)
    dataset and PostgreSQL `cwe_definitions` table, guarded by a Redis distributed lock.
    """
    from core.enrichment_service import sync_official_cwe_owasp_dataset
    from core.threat_intel_client import _get_redis_client

    r_client = _get_redis_client()
    lock = None
    if r_client is not None:
        try:
            lock = r_client.lock("yemenscan:lock:cwe_owasp_sync", timeout=1200, blocking=False)
            if not lock.acquire(blocking=False):
                return {"status": "skipped", "reason": "locked_by_peer"}
        except Exception:
            lock = None

    try:
        with SessionLocal() as db:
            res = sync_official_cwe_owasp_dataset(db)
        logger.info("[Celery CWE/OWASP Sync] Synced %s CWE definitions (version=%s).", res.get("weaknesses_synced"), res.get("cwe_version"))
        return res
    finally:
        if lock is not None:
            try:
                lock.release()
            except Exception:
                pass


@celery_app.task(
    bind=True,
    name="yemenscan.tasks.refresh_stale_cve_enrichment",
    soft_time_limit=900,
    time_limit=1200,
)
def celery_refresh_stale_cve_enrichment(self, limit: int = 100) -> Dict[str, Any]:
    """
    Refreshes NIST NVD / MITRE CVE official records respecting differentiated cadences:
    incomplete records (Received / Awaiting Analysis / Undergoing Analysis) retry faster
    than Analyzed records. Excludes QUARANTINED_TEST synthetic records.
    """
    from models import VulnerabilityCatalog
    from core.enrichment_service import find_cves_needing_enrichment, enrich_cve_batch

    with SessionLocal() as db:
        rows = (
            db.query(VulnerabilityCatalog.cve_id)
            .filter(
                VulnerabilityCatalog.cve_id.isnot(None),
                VulnerabilityCatalog.enrichment_status.notin_(("QUARANTINED_TEST",)),
            )
            .limit(max(1, limit * 2))
            .all()
        )
        all_cves = [r[0] for r in rows if r and r[0]]
        stale = find_cves_needing_enrichment(db, all_cves)[:limit]
        if not stale:
            return {"requested": 0, "enriched": 0, "skipped": len(all_cves)}
        return enrich_cve_batch(db, stale, force_refresh=False)


def dispatch_cve_enrichment(
    cve_ids: list[str],
    scan_id: Optional[str] = None,
    force_refresh: bool = False,
) -> str:
    """
    Dispatches CVE enrichment to Celery worker when Redis broker is reachable.
    Never blocks the caller; skips silent network calls when broker is offline.
    """
    clean = [str(c or "").strip().upper() for c in (cve_ids or []) if str(c or "").strip()]
    if not clean:
        return "noop"

    if is_celery_broker_reachable():
        try:
            celery_enrich_cves.apply_async(
                args=[clean, scan_id, force_refresh],
                ignore_result=True,
            )
            logger.info("[Celery Dispatcher] Enqueued %d CVEs for background enrichment (scan_id=%s).", len(clean), scan_id)
            return "celery"
        except Exception as ex:
            logger.warning("[Celery Dispatcher] Failed enqueueing CVE enrichment: %s", ex)

    return "deferred"


@celery_app.task(
    bind=True,
    name="yemenscan.tasks.reconcile_stranded_scans",
    soft_time_limit=120,
    time_limit=180,
)
def celery_reconcile_stranded_scans(self) -> Dict[str, Any]:
    """Periodic reaper for stranded scans and orphaned ephemeral containers."""
    from core.session import SCANS_DIR
    from core.scan_lifecycle import reconcile_all_stranded_scans

    summary = reconcile_all_stranded_scans(
        SCANS_DIR,
        db_session_factory=SessionLocal,
        ingest_fn=ingest_scan_from_directory,
    )
    if summary.get("reconciled") or summary.get("db_synced") or summary.get("cleaned_containers"):
        logger.warning(
            "[Celery Reaper] Reconciled=%d db_synced=%d cleaned_containers=%d",
            len(summary.get("reconciled") or []),
            len(summary.get("db_synced") or []),
            len(summary.get("cleaned_containers") or []),
        )
    return summary


def _register_worker_lifecycle_signals() -> None:
    try:
        from celery.signals import worker_process_shutdown, worker_ready
    except Exception:
        return

    @worker_ready.connect(weak=False)
    def _on_worker_ready(sender=None, **kwargs):
        if os.getenv("YEMENSCAN_DISABLE_STARTUP_RECONCILE", "").strip().lower() in ("1", "true", "yes"):
            return
        if os.getenv("PYTEST_CURRENT_TEST"):
            return

        import threading

        def _startup_reconcile():
            try:
                from core.session import SCANS_DIR
                from core.scan_lifecycle import reconcile_all_stranded_scans

                summary = reconcile_all_stranded_scans(
                    SCANS_DIR,
                    db_session_factory=SessionLocal,
                    ingest_fn=ingest_scan_from_directory,
                )
                logger.info(
                    "[Celery Startup Reconcile] checked=%d reconciled=%d db_synced=%d cleaned_containers=%d",
                    summary.get("checked", 0),
                    len(summary.get("reconciled") or []),
                    len(summary.get("db_synced") or []),
                    len(summary.get("cleaned_containers") or []),
                )
            except Exception as exc:
                logger.warning("[Celery Startup Reconcile] Failed: %s", exc)

        t = threading.Thread(target=_startup_reconcile, name="ys-startup-reconcile", daemon=True)
        t.start()

    @worker_process_shutdown.connect(weak=False)
    def _on_worker_process_shutdown(pid=None, exitcode=None, **kwargs):
        try:
            from core import runner as _runner_mod

            with _runner_mod._LOCK:
                scan_ids = set(_runner_mod._ACTIVE_PROCS.keys()) | set(_runner_mod._ACTIVE_CONTAINERS.keys())
            for sid in scan_ids:
                try:
                    _runner_mod.cleanup_scan_containers(sid)
                except Exception:
                    pass
        except Exception:
            pass


_register_worker_lifecycle_signals()
