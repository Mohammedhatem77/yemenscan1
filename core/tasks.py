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
from core.fs_utils import atomic_write_json
from core.session import (
    create_standalone_session,
    get_session_dir,
    get_status,
    update_status,
)
from core.db_service import ingest_scan_from_directory, complete_scan_session
from database import SessionLocal

logger = logging.getLogger("yemenscan.tasks")


class BrokerConnectionError(Exception):
    """Raised when task scheduling fails due to broker unreachability or Celery errors."""
    pass


ALLOWED_STANDALONE_TOOLS = {"subfinder", "naabu", "httpx", "kiterunner", "nuclei", "wapiti", "origin"}
ALLOWED_STANDALONE_OPTIONS = {"ports", "severity", "category", "tags", "modules", "profile", "targets"}



# ---------------------------------------------------------------------------
# Celery Asynchronous Tasks
# ---------------------------------------------------------------------------

@celery_app.task(bind=True, name="yemenscan.tasks.full_scan_pipeline",
                 soft_time_limit=1800, time_limit=2400)
def celery_run_full_pipeline(self, domain: str, scan_id: str, scan_profile: str = "safe", resume: bool = False):
    """Executes the full pipeline via Celery worker and ingests into DB."""
    from core.pipeline import run_full_pipeline
    logger.info("[Celery Worker] Starting full scan (resume=%s) for %s (Scan ID: %s, Profile: %s)", resume, domain, scan_id, scan_profile)
    try:
        run_full_pipeline(domain, scan_id, scan_profile=scan_profile, resume=resume)
        cur_st = get_status(scan_id) or {}
        if cur_st.get("status") == "running" and not cur_st.get("is_completed"):
            return {"status": "superseded", "scan_id": scan_id, "domain": domain, "scan_profile": scan_profile, "resume": resume}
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
    from core.execution_engine import run_stage1_pipeline
    return run_stage1_pipeline(scan_id, domain)


@celery_app.task(bind=True, name="yemenscan.tasks.stage2_web_probing")
def celery_run_stage2(self, scan_id: str):
    """Executes stage 2 (Web Probing) via Celery worker."""
    from core.execution_engine import run_stage2_pipeline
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
    return run_stage3_pipeline(scan_id, scan_profile=scan_profile)


@celery_app.task(bind=True, name="yemenscan.tasks.tool_in_session")
def celery_run_tool(self, scan_id: str, tool_name: str, options: Dict[str, Any]):
    """Executes an individual tool in a session via Celery worker."""
    from core.execution_engine import run_tool_in_session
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

    # Defense-in-depth: re-verify target safety inside Celery Worker before Docker execution
    from core.target_validator import validate_standalone_target, TargetValidationError
    try:
        clean_target = validate_standalone_target(tool_clean, target)
    except TargetValidationError as ve:
        err = f"فشل التحقق الأمني داخل عامل Celery للهدف: {str(ve)}"
        logger.error("[Celery Worker] %s", err)
        update_status(scan_id, status="failed", stage="failed", is_completed=True, has_error=True, error=err, log_message=err)
        raise ValueError(err)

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

    logger.info("[Celery Worker] Starting standalone tool %s for scan %s (target=%s)", tool_clean, scan_id, clean_target)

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

        # Resolve honest completion status (supporting completed, partial, stopped, failed)
        # Never overwrite a user-issued cross-container stop with completed/failed
        res_status = str(res.get("status") or "failed").lower()
        if is_scan_cancelled(scan_id) and res_status != "stopped":
            res_status = "stopped"
            if isinstance(res, dict):
                res["status"] = "stopped"
                res.setdefault("error_message", "تم إيقاف الفحص بواسطة المستخدم.")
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

        # Persist audit asset, findings, and final session state in PostgreSQL for catalog-driven Nuclei scans
        if tool_clean == "nuclei" and opts.get("profile") == "independent_catalog":
            try:
                from urllib.parse import urlparse as _nuc_urlparse
                from core.db_service import ingest_vulnerabilities, save_discovered_assets

                raw_cat_findings = [f for f in (res.get("findings") or []) if isinstance(f, dict)]
                max_cat_findings = 500
                cat_findings_capped = len(raw_cat_findings) > max_cat_findings
                capped_cat_findings = raw_cat_findings[:max_cat_findings]
                lc_dict = res.get("template_lifecycle") if isinstance(res.get("template_lifecycle"), dict) else {}
                up_ver = str(res.get("upstream_version") or "").strip()
                diag_st = str(res.get("diagnosis_status") or ("findings_found" if capped_cat_findings else "clean_no_findings"))
                tgt_str = str(res.get("target") or clean_target or "").strip()
                parsed_tgt = _nuc_urlparse(tgt_str if "://" in tgt_str else f"https://{tgt_str}")
                dom_lbl = (parsed_tgt.hostname or tgt_str or "standalone-target").strip().rstrip(".").lower()
                fmt_dom = f"[{dom_lbl}]" if ":" in dom_lbl and not dom_lbl.startswith("[") else dom_lbl
                audit_url = tgt_str if tgt_str.lower().startswith(("http://", "https://")) else f"https://{fmt_dom}"
                exec_cnt = lc_dict.get("executed", 0)
                sel_cnt = lc_dict.get("selected", 0)
                nuclei_audit_asset = [{
                    "url": audit_url,
                    "title": f"Nuclei Audit: {dom_lbl} ({up_ver or 'catalog'} / {diag_st})",
                    "webserver": "ProjectDiscovery Nuclei",
                    "tech": [t for t in ["Nuclei", up_ver or None, diag_st, f"exec:{exec_cnt}/{sel_cnt}" if sel_cnt else None] if t],
                    "provider": "Vulnerability Template Scanner (Nuclei)",
                    "hosting_type": "nuclei_audit",
                    "scope_badge": str(res.get("summary") or f"{len(capped_cat_findings)} findings ({exec_cnt}/{sel_cnt} templates)"),
                }]

                catalog_stats = {
                    "tool": "nuclei",
                    "mode": "standalone",
                    "profile": "independent_catalog",
                    "repository_version_id": res.get("repository_version_id"),
                    "upstream_version": up_ver or None,
                    "policy_version": res.get("policy_version"),
                    "template_lifecycle": lc_dict,
                    "severity_counts": res.get("severity_counts") if isinstance(res.get("severity_counts"), dict) else {},
                    "diagnosis_status": diag_st,
                    "dns_unresolved": bool(res.get("dns_unresolved", False)),
                    "execution_duration_seconds": res.get("execution_duration_seconds"),
                    "raw_counts": res.get("raw_counts") if isinstance(res.get("raw_counts"), dict) else {},
                    "total_assets": 1,
                    "in_scope_assets": 1,
                    "third_party_assets": 0,
                    "total_vulnerabilities": len(capped_cat_findings),
                    "vulnerability_count": len(capped_cat_findings),
                    "reported_findings_count": len(raw_cat_findings),
                    "findings_capped": cat_findings_capped,
                }
                with SessionLocal() as db:
                    try:
                        with db.begin_nested():
                            save_discovered_assets(db, scan_id, nuclei_audit_asset, [])
                    except Exception as asset_err:
                        logger.warning(
                            "[Celery Worker] Audit asset warning for catalog nuclei %s: %s",
                            scan_id,
                            asset_err,
                        )
                        catalog_stats["total_assets"] = 0
                        catalog_stats["in_scope_assets"] = 0
                    if capped_cat_findings:
                        try:
                            with db.begin_nested():
                                ingest_vulnerabilities(db, scan_id, capped_cat_findings)
                        except Exception as ingest_err:
                            logger.warning(
                                "[Celery Worker] Nested vuln ingestion warning for catalog nuclei %s: %s",
                                scan_id,
                                ingest_err,
                            )
                            catalog_stats["total_vulnerabilities"] = 0
                            catalog_stats["vulnerability_count"] = 0
                            catalog_stats["vuln_ingest_warning"] = str(ingest_err)[:240]
                    complete_scan_session(db, scan_id, status=final_status, stats_summary=catalog_stats)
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
                parsed_t = _urlparse(str(clean_target))
                host_part = (parsed_t.hostname or parsed_t.netloc or str(clean_target)).strip().rstrip(".").lower()[:253] or "standalone-target"
                raw_findings_list = [f for f in (res.get("findings") or []) if isinstance(f, dict)]
                max_auto_findings = 500
                findings_capped = len(raw_findings_list) > max_auto_findings
                capped_findings = raw_findings_list[:max_auto_findings]
                auto_stats = {
                    "tool": tool_clean,
                    "mode": "standalone",
                    "total_vulnerabilities": len(capped_findings),
                    "vulnerability_count": len(capped_findings),
                    "reported_findings_count": len(raw_findings_list),
                    "findings_capped": findings_capped,
                    "profile": res.get("profile"),
                    "diagnosis_status": res.get("diagnosis_status"),
                    "crawled_pages": res.get("crawled_pages"),
                    "severity_counts": res.get("severity_counts") if isinstance(res.get("severity_counts"), dict) else {},
                }
                with SessionLocal() as db:
                    create_target_and_session(db, host_part, scan_id, owner_id=owner_val)
                    if capped_findings:
                        try:
                            with db.begin_nested():
                                ingest_vulnerabilities(db, scan_id, capped_findings)
                        except Exception as ingest_err:
                            logger.warning(
                                "[Celery Worker] Nested vuln ingestion warning for standalone %s %s: %s",
                                tool_clean,
                                scan_id,
                                ingest_err,
                            )
                            auto_stats["total_vulnerabilities"] = 0
                            auto_stats["vulnerability_count"] = 0
                            auto_stats["vuln_ingest_warning"] = str(ingest_err)[:240]
                    complete_scan_session(db, scan_id, status=final_status, stats_summary=auto_stats)
            except Exception as db_err:
                logger.warning("[Celery Worker] DB ingestion warning for standalone %s %s: %s", tool_clean, scan_id, db_err)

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
        return res
    except ScanCancelledException:
        logger.info("[Celery Worker] Standalone tool %s for %s stopped by user.", tool_clean, scan_id)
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
    if is_celery_broker_reachable():
        try:
            celery_run_stage1.apply_async(args=[scan_id, domain], ignore_result=True)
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

    # Create tracked session
    if not scan_id:
        scan_id = create_standalone_session(tool_clean, clean_target, opts, owner_id=owner_id)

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



