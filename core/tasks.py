"""
Celery Distributed Tasks Definition & Dispatcher for YemenScan.

Defines asynchronous tasks for the full scanning pipeline, individual stages,
and tools, with a seamless fallback to in-process execution when Redis/Celery
is unavailable (e.g. during local tests).
"""

import os
import sys
import json
import logging
from typing import Optional, Dict, Any

from core.celery_app import celery_app, is_celery_broker_reachable
from core.session import (
    create_standalone_session,
    get_session_dir,
    get_status,
    update_status,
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

@celery_app.task(bind=True, name="yemenscan.tasks.full_scan_pipeline",
                 soft_time_limit=1800, time_limit=2400)
def celery_run_full_pipeline(
    self,
    domain: Optional[str] = None,
    scan_id: Optional[str] = None,
    scan_profile: str = "safe",
    resume: bool = False,
):
    """
    Executes the full sequential pipeline via Celery worker and ingests into PostgreSQL.
    IAM.2.7: Supports scan_id-only invocation (loading target domain and authoritative
    owner_id from PostgreSQL) so raw targets are not exposed in Celery broker args.
    """
    from core.pipeline import run_full_pipeline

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

    # IAM.5.5 / IAM.6.5: Atomically acquire a worker execution slot without disabling queuing.
    from core.platform_settings import try_acquire_worker_execution_slot
    slot = try_acquire_worker_execution_slot(
        resolved_scan_id,
        target_status=("resuming" if resume else "running"),
    )
    if not slot.acquired:
        logger.info(
            "[Celery Worker] Worker concurrency limit reached (%s/%s running); keeping scan %s queued for retry.",
            slot.active_running,
            slot.max_concurrency,
            resolved_scan_id,
        )
        raise self.retry(countdown=5, max_retries=None)

    owner_id = ctx["owner_id"]
    resolved_domain = ctx["domain"] or resolved_domain
    if not resolved_domain:
        raise ValueError(f"Could not resolve target domain for scan_id={resolved_scan_id!r}.")
    if not scan_profile and ctx["exec_spec"].get("scan_profile"):
        scan_profile = str(ctx["exec_spec"]["scan_profile"])

    logger.info(
        "[Celery Worker] Starting full scan (resume=%s, %s, Scan ID: %s, Profile: %s)",
        resume,
        redact_target_ref(resolved_domain),
        resolved_scan_id,
        scan_profile,
    )
    try:
        run_full_pipeline(resolved_domain, resolved_scan_id, scan_profile=scan_profile, resume=resume)
        cur_st = get_status(resolved_scan_id) or {}
        if cur_st.get("status") == "running" and not cur_st.get("is_completed"):
            return {"status": "superseded", "scan_id": resolved_scan_id, "scan_profile": scan_profile, "resume": resume}
        try:
            with SessionLocal() as db:
                ingest_scan_from_directory(db, resolved_scan_id, domain=resolved_domain, owner_id=owner_id)
        except Exception as db_err:
            logger.error("[Celery Worker] DB ingestion error for %s: %s", resolved_scan_id, db_err)
        return {"status": "success", "scan_id": resolved_scan_id, "scan_profile": scan_profile, "resume": resume}
    except Exception as e:
        logger.error("[Celery Worker] Error in full scan %s: %s", resolved_scan_id, e)
        try:
            with SessionLocal() as db:
                complete_scan_session(db, resolved_scan_id, status="failed")
        except Exception:
            pass
        raise e


@celery_app.task(bind=True, name="yemenscan.tasks.stage1_discovery")
def celery_run_stage1(self, scan_id: str, domain: Optional[str] = None):
    """Executes stage 1 (Discovery) via Celery worker, resolving domain from PostgreSQL."""
    from core.execution_engine import run_stage1_pipeline

    ctx = _load_scan_execution_context(scan_id)
    if not ctx["owner_is_active"]:
        return _abort_task_for_disabled_owner(scan_id)
    resolved_domain = ctx["domain"] or domain
    if not resolved_domain:
        raise ValueError(f"Could not resolve target domain for stage1 scan_id={scan_id!r}.")
    return run_stage1_pipeline(scan_id, resolved_domain)


@celery_app.task(bind=True, name="yemenscan.tasks.stage2_web_probing")
def celery_run_stage2(self, scan_id: str):
    """Executes stage 2 (Web Probing) via Celery worker."""
    from core.execution_engine import run_stage2_pipeline

    ctx = _load_scan_execution_context(scan_id)
    if not ctx["owner_is_active"]:
        return _abort_task_for_disabled_owner(scan_id)
    return run_stage2_pipeline(scan_id)


@celery_app.task(bind=True, name="yemenscan.tasks.stage3_vulnerabilities",
                 soft_time_limit=1800, time_limit=2400)
def celery_run_stage3(self, scan_id: str, scan_profile: str = "safe"):
    """Executes stage 3 (Vulnerabilities) via Celery worker.
    
    Args:
        scan_profile: One of 'safe', 'dast_light', 'deep'. Drives timeouts,
                      rate-limits, concurrency and DAST module selection.
                      Note: deep profile overrides soft_time_limit/time_limit
                      at dispatch time via apply_async(kwargs).
    """
    from core.execution_engine import run_stage3_pipeline

    ctx = _load_scan_execution_context(scan_id)
    if not ctx["owner_is_active"]:
        return _abort_task_for_disabled_owner(scan_id)
    return run_stage3_pipeline(scan_id, scan_profile=scan_profile)


@celery_app.task(bind=True, name="yemenscan.tasks.tool_in_session")
def celery_run_tool(self, scan_id: str, tool_name: str, options: Dict[str, Any]):
    """Executes an individual tool in a session via Celery worker."""
    from core.execution_engine import run_tool_in_session

    ctx = _load_scan_execution_context(scan_id)
    if not ctx["owner_is_active"]:
        return _abort_task_for_disabled_owner(scan_id, tool_name=tool_name)
    return run_tool_in_session(scan_id, tool_name, options)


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

    # Defense-in-depth: re-verify target safety inside Celery Worker before Docker execution
    from core.target_validator import validate_standalone_target, TargetValidationError
    try:
        clean_target = validate_standalone_target(tool_clean, resolved_target)
    except TargetValidationError as ve:
        err = f"فشل التحقق الأمني داخل عامل Celery للهدف: {str(ve)}"
        logger.error("[Celery Worker] %s", err)
        update_status(scan_id, status="failed", stage="failed", is_completed=True, has_error=True, error=err, log_message=err)
        raise ValueError(err)

    from core.runner import ScanCancelledException, is_scan_cancelled
    if is_scan_cancelled(scan_id):
        logger.info("[Celery Worker] Standalone tool %s for %s cancelled before start.", tool_clean, scan_id)
        update_status(
            scan_id,
            status="stopped",
            stage="stopped",
            tool=tool_clean,
            is_completed=True,
            has_error=False,
            tool_status={tool_clean: "stopped"},
            log_message=f"🛑 تم إيقاف تنفيذ أداة {tool_clean} قبل البدء بناءً على طلب المستخدم.",
        )
        try:
            with SessionLocal() as db:
                complete_scan_session(db, scan_id, status="stopped")
        except Exception:
            pass
        return {"tool": tool_clean, "status": "stopped", "scan_id": scan_id}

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
    opts = resolved_opts or {}
    logger.info(
        "[Celery Worker] Starting standalone tool %s for scan %s (%s)",
        tool_clean,
        scan_id,
        redact_target_ref(clean_target),
    )

    update_status(
        scan_id,
        status="running",
        stage=f"running_{tool_clean}",
        tool=tool_clean,
        progress=20,
        log_message=f"بدء تشغيل أداة {tool_clean} المستقلة في عامل Celery..."
    )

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

        # Persist results in session directory
        results_file = os.path.join(session_dir, "results.json")
        try:
            with open(results_file, "w", encoding="utf-8") as rf:
                json.dump(res, rf, ensure_ascii=False, indent=2)
        except Exception as fe:
            logger.warning("[Celery Worker] Could not write results.json for %s: %s", scan_id, fe)

        # Resolve honest completion status (supporting completed, partial, stopped, failed)
        res_status = str(res.get("status") or "failed").lower()
        if res_status == "success":
            final_status = "completed"
            final_stage = "completed"
            has_err = False
        elif res_status == "partial":
            final_status = "partial"
            final_stage = "partial"
            has_err = True
        elif res_status == "stopped":
            final_status = "stopped"
            final_stage = "stopped"
            has_err = False
        else:
            final_status = "failed"
            final_stage = "failed"
            has_err = True

        # Save results and 7-state template_lifecycle directly in status.json
        status_file = os.path.join(session_dir, "status.json")
        try:
            if os.path.exists(status_file):
                with open(status_file, "r", encoding="utf-8") as sf:
                    s_dict = json.load(sf)
                s_dict["results"] = res
                if isinstance(res.get("template_lifecycle"), dict):
                    s_dict["template_lifecycle"] = res["template_lifecycle"]
                with open(status_file, "w", encoding="utf-8") as sf:
                    json.dump(s_dict, sf, ensure_ascii=False, indent=2)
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

        status_msg_map = {
            "completed": f"اكتمل تنفيذ أداة {tool_clean} بنجاح.",
            "partial": f"انتهى تنفيذ أداة {tool_clean} بشكل جزئي مع حفظ النتائج المتاحة.",
            "stopped": f"تم إيقاف تنفيذ أداة {tool_clean} مع حفظ النتائج المتاحة.",
            "failed": res.get("error_message") or f"انتهى تنفيذ أداة {tool_clean} بحالة فشل.",
        }
        update_status(
            scan_id,
            status=final_status,
            stage=final_stage,
            tool=tool_clean,
            progress=100,
            is_completed=True,
            has_error=has_err,
            error=res.get("error_message") if has_err else None,
            tool_status={tool_clean: res_status},
            log_message=status_msg_map.get(final_status, ""),
        )
        # IAM.2.7: Return minimal non-sensitive status metadata to Celery result backend
        # (full scan findings/assets remain safely stored in server-side session storage + PostgreSQL).
        return {
            "status": res_status,
            "final_status": final_status,
            "scan_id": scan_id,
            "tool": tool_clean,
        }
    except ScanCancelledException:
        logger.info("[Celery Worker] Standalone tool %s for %s stopped by user.", tool_clean, scan_id)
        update_status(
            scan_id,
            status="stopped",
            stage="stopped",
            tool=tool_clean,
            is_completed=True,
            has_error=False,
            tool_status={tool_clean: "stopped"},
            log_message=f"🛑 تم إيقاف تنفيذ أداة {tool_clean} بواسطة المستخدم.",
        )
        try:
            with SessionLocal() as db:
                complete_scan_session(db, scan_id, status="stopped")
        except Exception:
            pass
        return {"tool": tool_clean, "status": "stopped", "scan_id": scan_id}
    except Exception as e:
        logger.error("[Celery Worker] Error executing standalone tool %s for %s: %s", tool_clean, scan_id, e)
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


# ---------------------------------------------------------------------------
# Smart Dispatcher (Celery with graceful BackgroundTasks fallback)
# ---------------------------------------------------------------------------

def _compute_dynamic_celery_limits(
    profile_cfg: Dict[str, Any],
    session_dir: Optional[str] = None,
) -> tuple[int, int]:
    """
    Computes adaptive Celery (soft_time_limit, time_limit) scaled proportionally
    to discovered or allowed origin counts while preserving matrix minimums.
    """
    base_soft = int(profile_cfg.get("celery_soft_time_limit", 2400))
    base_hard = int(profile_cfg.get("celery_time_limit", 3000))
    max_origins = int(profile_cfg.get("wapiti_max_origins", 10))
    per_origin_scan = int(profile_cfg.get("wapiti_max_scan_time", 240))

    origin_count = max_origins
    if session_dir:
        active_txt = os.path.join(session_dir, "active_urls.txt")
        if os.path.exists(active_txt):
            try:
                with open(active_txt, "r", encoding="utf-8", errors="replace") as af:
                    lines = [l.strip() for l in af if l.strip()]
                if lines:
                    from urllib.parse import urlparse
                    uniq = {f"{urlparse(u).scheme}://{urlparse(u).netloc}" for u in lines if "://" in u}
                    origin_count = min(max_origins, max(1, len(uniq)))
            except Exception:
                pass

    # Allocate headroom for Stage 1/2 + Nuclei + Wapiti per-origin budget (capped at 6 hours)
    scaled_soft = min(21600, max(base_soft, origin_count * per_origin_scan + 1800))
    scaled_hard = min(23400, max(base_hard, scaled_soft + 900))
    return scaled_soft, scaled_hard


def dispatch_scan_pipeline(domain: str, scan_id: str, scan_profile: str = "safe", background_tasks=None, resume: bool = False) -> str:
    """
    Dispatches full scan to Celery worker if Redis is reachable;
    otherwise gracefully falls back to FastAPI BackgroundTasks or in-process.
    Dynamically loads profile config to set Celery soft/hard time limits.
    Supports atomic resumption (resume=True).
    Returns: 'celery' or 'background_tasks'
    """
    _VALID_PROFILES = {"safe", "dast_light", "deep"}
    if scan_profile not in _VALID_PROFILES:
        scan_profile = "safe"

    from core.security_scan_planner import SecurityScanPlanner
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
            # IAM.2.7: Pass ONLY scan_id & non-sensitive profile/resume flags (NO raw target domain in Celery args)
            celery_run_full_pipeline.apply_async(
                kwargs={"scan_id": scan_id, "scan_profile": scan_profile, "resume": resume},
                soft_time_limit=soft_tl,
                time_limit=hard_tl,
                ignore_result=True
            )
            print(f"[+] Scan {scan_id} (resume={resume}) dispatched to Celery worker (profile={scan_profile}, soft_limit={soft_tl}s, hard_limit={hard_tl}s).", flush=True)
            return "celery"
        except Exception as ex:
            print(f"[!] Warning: Celery dispatch failed ({sanitize_log_text(ex)}), falling back to background tasks.", flush=True)

    # Fallback to local background tasks
    if background_tasks:
        background_tasks.add_task(_execute_full_scan_fallback, domain, scan_id, scan_profile, resume)
    else:
        _execute_full_scan_fallback(domain, scan_id, scan_profile, resume)
    return "background_tasks"


def dispatch_stage1(scan_id: str, domain: str, background_tasks=None) -> str:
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


def dispatch_stage3(scan_id: str, scan_profile: str = "safe", background_tasks=None) -> str:
    """Dispatches Stage 3 to Celery worker or BackgroundTasks fallback.
    
    Args:
        scan_profile: One of 'safe', 'dast_light', 'deep'. Passed to the
                      pipeline and all tool calls. Deep profile extends
                      Celery time limits automatically.
    """
    # Validate profile
    _VALID_PROFILES = {"safe", "dast_light", "deep"}
    if scan_profile not in _VALID_PROFILES:
        scan_profile = "safe"

    from core.security_scan_planner import SecurityScanPlanner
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


def _execute_full_scan_fallback(domain: str, scan_id: str, scan_profile: str = "safe", resume: bool = False):
    """In-process execution of full scan with DB ingestion."""
    try:
        ctx = _load_scan_execution_context(scan_id)
        if not ctx["owner_is_active"]:
            _abort_task_for_disabled_owner(scan_id)
            return
        from core.pipeline import run_full_pipeline
        run_full_pipeline(domain, scan_id, scan_profile=scan_profile, resume=resume)
        cur_st = get_status(scan_id) or {}
        if cur_st.get("status") == "running" and not cur_st.get("is_completed"):
            return
        try:
            with SessionLocal() as db:
                ingest_scan_from_directory(db, scan_id, domain=domain)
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

    from core.target_validator import validate_standalone_target, TargetValidationError
    try:
        clean_target = validate_standalone_target(tool_clean, target)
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

    # Create tracked disk session (task queuing remains enabled; concurrency is enforced atomically in worker)
    if not scan_id:
        scan_id = create_standalone_session(tool_clean, clean_target, opts, owner_id=owner_id_int)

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
    autoretry_for=(RuntimeError, ConnectionError, TimeoutError),
    retry_backoff=True,
    retry_backoff_max=600,
    max_retries=2,
    soft_time_limit=600,
    time_limit=900,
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
            lock = r_client.lock("yemenscan:lock:cwe_owasp_sync", timeout=900, blocking=False)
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



