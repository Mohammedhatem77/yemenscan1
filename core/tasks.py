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
from core.pipeline import run_full_pipeline
from core.execution_engine import (
    run_stage1_pipeline,
    run_stage2_pipeline,
    run_stage3_pipeline,
    run_tool_in_session,
    run_standalone_subfinder,
    run_standalone_naabu,
    run_standalone_httpx,
    run_standalone_kiterunner,
    run_standalone_nuclei,
    run_standalone_wapiti,
)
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
from core.db_service import ingest_scan_from_directory, complete_scan_session
from database import SessionLocal

logger = logging.getLogger("yemenscan.tasks")


class BrokerConnectionError(Exception):
    """Raised when task scheduling fails due to broker unreachability or Celery errors."""
    pass


ALLOWED_STANDALONE_TOOLS = {"subfinder", "naabu", "httpx", "kiterunner", "nuclei", "wapiti"}
ALLOWED_STANDALONE_OPTIONS = {"ports", "severity", "category", "tags", "modules", "profile", "targets"}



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


@celery_app.task(bind=True, name="yemenscan.tasks.full_scan_pipeline",
                 soft_time_limit=1800, time_limit=2400)
def celery_run_full_pipeline(self, domain: str, scan_id: str, scan_profile: str = "comprehensive", resume: bool = False):
    """Executes the full pipeline via Celery worker and ingests into DB."""
    from core.security_scan_planner import normalize_sequential_scan_policy
    scan_profile = normalize_sequential_scan_policy(scan_profile)
    logger.info("[Celery Worker] Starting full scan (resume=%s) for %s (Scan ID: %s, Policy: %s)", resume, domain, scan_id, scan_profile)
    try:
        _verify_worker_session_target(scan_id, domain)
        run_full_pipeline(domain, scan_id, scan_profile=scan_profile, resume=resume)
        try:
            with SessionLocal() as db:
                ingest_scan_from_directory(db, scan_id, domain=domain)
        except Exception as db_err:
            logger.error("[Celery Worker] DB ingestion error for %s: %s", scan_id, db_err)
        return {"status": "success", "scan_id": scan_id, "domain": domain, "scan_profile": scan_profile, "resume": resume}
    except Exception as e:
        logger.error("[Celery Worker] Error in full scan %s: %s", scan_id, e)
        try:
            with SessionLocal() as db:
                complete_scan_session(db, scan_id, status="failed")
        except Exception:
            pass
        raise e


@celery_app.task(bind=True, name="yemenscan.tasks.stage1_discovery")
def celery_run_stage1(self, scan_id: str, domain: str):
    """Executes stage 1 (Discovery) via Celery worker."""
    _verify_worker_session_target(scan_id, domain)
    return run_stage1_pipeline(scan_id, domain)


@celery_app.task(bind=True, name="yemenscan.tasks.stage2_web_probing")
def celery_run_stage2(self, scan_id: str):
    """Executes stage 2 (Web Probing) via Celery worker."""
    _verify_worker_session_target(scan_id)
    return run_stage2_pipeline(scan_id)


@celery_app.task(bind=True, name="yemenscan.tasks.stage3_vulnerabilities",
                 soft_time_limit=1800, time_limit=2400)
def celery_run_stage3(self, scan_id: str, scan_profile: str = "comprehensive"):
    """Executes stage 3 (Vulnerabilities) via Celery worker under unified comprehensive policy."""
    from core.security_scan_planner import normalize_sequential_scan_policy
    scan_profile = normalize_sequential_scan_policy(scan_profile)
    _verify_worker_session_target(scan_id)
    return run_stage3_pipeline(scan_id, scan_profile=scan_profile)


@celery_app.task(bind=True, name="yemenscan.tasks.tool_in_session")
def celery_run_tool(self, scan_id: str, tool_name: str, options: Dict[str, Any]):
    """Executes an individual tool in a session via Celery worker."""
    _verify_worker_session_target(scan_id)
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
    tool_name: str,
    target: Any,
    options: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Executes an independent security tool (Subfinder, Naabu, HTTPX, Kiterunner, Nuclei, Wapiti)
    asynchronously inside a Celery worker, updating status and persisting results.
    """
    tool_clean = str(tool_name or "").strip().lower()
    if tool_clean not in ALLOWED_STANDALONE_TOOLS:
        err = f"Tool '{tool_clean}' is not in allowed standalone tools list."
        logger.error("[Celery Worker] %s", err)
        update_status(scan_id, status="failed", stage="failed", is_completed=True, has_error=True, error=err)
        raise ValueError(err)

    # Defense-in-depth: re-verify target safety & lab posture inside Celery Worker before Docker execution
    session_dir = get_session_dir(scan_id)
    try:
        clean_target = _validate_standalone_with_lab(tool_clean, target)
        if os.path.isfile(os.path.join(session_dir, "status.json")):
            get_session_execution_context(session_dir)
    except TargetValidationError as ve:
        err = f"فشل التحقق الأمني داخل عامل Celery للهدف: {str(ve)}"
        logger.error("[Celery Worker] %s", err)
        update_status(scan_id, status="failed", stage="failed", is_completed=True, has_error=True, error=err, log_message=err)
        raise ValueError(err)

    session_dir = get_session_dir(scan_id)
    opts = options or {}
    logger.info("[Celery Worker] Starting standalone tool %s for scan %s (target=%s)", tool_clean, scan_id, redact_target_string(clean_target))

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
            res = run_standalone_subfinder(domain=str(clean_target), session_dir=session_dir, scan_id=scan_id)
        elif tool_clean == "naabu":
            ports = opts.get("ports")
            res = run_standalone_naabu(target=str(clean_target), ports=ports, session_dir=session_dir, scan_id=scan_id)
        elif tool_clean == "httpx":
            targets = clean_target if isinstance(clean_target, list) else [str(clean_target)]
            res = run_standalone_httpx(targets=targets, session_dir=session_dir, scan_id=scan_id)
        elif tool_clean == "kiterunner":
            res = run_standalone_kiterunner(target_url=str(clean_target), session_dir=session_dir, scan_id=scan_id)
        elif tool_clean == "nuclei":
            if opts.get("profile") == "independent_catalog":
                res = run_standalone_nuclei(
                    target_url=str(clean_target),
                    session_dir=session_dir,
                    scan_id=scan_id,
                    options=opts,
                )
            else:
                res = run_standalone_nuclei(
                    target_url=str(clean_target),
                    severity=opts.get("severity"),
                    category=opts.get("category"),
                    tags=opts.get("tags"),
                    session_dir=session_dir,
                    scan_id=scan_id,
                )
        elif tool_clean == "wapiti":
            res = run_standalone_wapiti(
                target_url=str(clean_target),
                modules=opts.get("modules"),
                profile=opts.get("profile", "safe"),
                session_dir=session_dir,
                scan_id=scan_id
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

        # Resolve honest completion status preserving both catalog lifecycle states & unified target guard states
        raw_status = str(res.get("status") or "failed").strip().lower()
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

        # Persist findings and final session state in PostgreSQL for catalog-driven Nuclei scans
        if tool_clean == "nuclei" and opts.get("profile") == "independent_catalog":
            try:
                from core.db_service import ingest_vulnerabilities
                with SessionLocal() as db:
                    findings_list = res.get("findings") or []
                    if findings_list:
                        ingest_vulnerabilities(db, scan_id, findings_list)
                    complete_scan_session(db, scan_id, status=final_status)
            except Exception as db_err:
                logger.warning("[Celery Worker] DB ingestion warning for standalone nuclei %s: %s", scan_id, db_err)

        # Persist findings of independent Wapiti / legacy-profile Nuclei into PostgreSQL under the
        # authenticated owner so they flow through the same reference-only normalization/enrichment.
        if (
            (tool_clean == "wapiti" or (tool_clean == "nuclei" and opts.get("profile") != "independent_catalog"))
            and isinstance(res.get("findings"), list)
        ):
            try:
                from core.db_service import create_target_and_session, ingest_vulnerabilities
                from urllib.parse import urlparse as _urlparse

                owner_raw = None
                if os.path.exists(status_file):
                    with open(status_file, "r", encoding="utf-8") as _sf:
                        owner_raw = json.load(_sf).get("owner_id")
                owner_val = int(owner_raw) if owner_raw is not None else None
                host_part = _urlparse(str(clean_target)).netloc or str(clean_target)
                host_part = host_part.split(":")[0].rstrip(".") or "standalone-target"
                with SessionLocal() as db:
                    create_target_and_session(db, host_part, scan_id, owner_id=owner_val)
                    if res["findings"]:
                        ingest_vulnerabilities(db, scan_id, res["findings"])
                    complete_scan_session(db, scan_id, status=final_status)
            except Exception as db_err:
                logger.warning("[Celery Worker] DB ingestion warning for standalone %s %s: %s", tool_clean, scan_id, db_err)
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
        return res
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
    nuc_budget = int(profile_cfg.get("nuclei_total_timeout", 0) or 0)
    wap_budget = int(profile_cfg.get("container_timeout_wapiti", 0) or 0)
    stage_sum_budget = (nuc_budget + wap_budget + 1800) if nuc_budget > 0 else 0
    scaled_soft = min(21600, max(base_soft, origin_count * per_origin_scan + 1800, stage_sum_budget))
    scaled_hard = min(23400, max(base_hard, scaled_soft + 1800))
    return scaled_soft, scaled_hard


def dispatch_scan_pipeline(domain: str, scan_id: str, scan_profile: str = "comprehensive", background_tasks=None, resume: bool = False) -> str:
    """
    Dispatches full scan to Celery worker if Redis is reachable;
    otherwise gracefully falls back to FastAPI BackgroundTasks or in-process.
    Enforces the unified comprehensive sequential policy regardless of any
    legacy safe/deep hint and configures dynamic Celery timeouts.
    """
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
            celery_run_full_pipeline.apply_async(
                args=[domain, scan_id, scan_profile, resume],
                soft_time_limit=soft_tl,
                time_limit=hard_tl,
                ignore_result=True
            )
            print(f"[+] Scan {scan_id} (resume={resume}) dispatched to Celery worker (profile={scan_profile}, soft_limit={soft_tl}s, hard_limit={hard_tl}s).", flush=True)
            return "celery"
        except Exception as ex:
            print(f"[!] Warning: Celery dispatch failed ({ex}), falling back to background tasks.", flush=True)

    # Fallback to local background tasks
    if background_tasks:
        background_tasks.add_task(_execute_full_scan_fallback, domain, scan_id, scan_profile, resume)
    else:
        _execute_full_scan_fallback(domain, scan_id, scan_profile, resume)
    return "background_tasks"


def dispatch_stage1(scan_id: str, domain: str, background_tasks=None) -> str:
    _verify_worker_session_target(scan_id, domain)
    if is_celery_broker_reachable():
        try:
            celery_run_stage1.apply_async(args=[scan_id, domain], ignore_result=True)
            print(f"[+] Stage 1 for {scan_id} dispatched to Celery worker.", flush=True)
            return "celery"
        except Exception:
            pass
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
    if background_tasks:
        background_tasks.add_task(run_tool_in_session, scan_id, tool_name, options)
    else:
        run_tool_in_session(scan_id, tool_name, options)
    return "background_tasks"


def _execute_full_scan_fallback(domain: str, scan_id: str, scan_profile: str = "comprehensive", resume: bool = False):
    """In-process execution of full scan with DB ingestion."""
    try:
        run_full_pipeline(domain, scan_id, scan_profile=scan_profile, resume=resume)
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
) -> Dict[str, Any]:
    """
    Validates tool and inputs, registers a standalone scan session, and dispatches
    the task strictly to Celery. If Redis broker is unreachable, records failure and
    raises BrokerConnectionError. Strictly prohibits direct in-process tool execution.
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

    # Create tracked session
    if not scan_id:
        scan_id = create_standalone_session(
            tool_clean,
            clean_target,
            opts,
            target_spec=target_spec,
            owner_id=owner_id,
        )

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
        raise BrokerConnectionError(err_msg)

    # Dispatch to Celery with deterministic task ID to avoid duplicate submission
    try:
        task = celery_run_standalone_tool.apply_async(
            args=[scan_id, tool_clean, clean_target, opts],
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



