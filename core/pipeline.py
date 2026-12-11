import os
import time
import json
import shutil
import inspect
from typing import Dict, Any, List, Optional, Tuple
from core.session import get_session_dir, update_status
from core.fs_utils import atomic_write_json
from core.runner import (
    is_scan_cancelled,
    clear_scan_cancelled,
    ScanCancelledException,
    cleanup_scan_containers,
    set_active_execution_context,
    clear_active_execution_context,
)
from core.stage1_discovery import run_subfinder, run_naabu
from core.stage2_web_probing import run_httpx, run_kiterunner_or_api_probing
from core.stage3_vulnerabilities import (
    prepare_nuclei_targets,
    run_nuclei,
    run_optimized_nuclei,
    run_wapiti_dast,
    unify_and_save_vulnerabilities
)
from core.scope_classifier import load_scoped_urls

def _archive_raw_evidence(session_dir: str) -> None:
    """Moves raw tool outputs into raw_evidence/ and cleans temporary wapiti_raw_*.json."""
    evidence_dir = os.path.join(session_dir, "raw_evidence")
    raw_evidence_files = [
        "subfinder_raw.jsonl",
        "naabu_raw.jsonl",
        "httpx_raw.jsonl",
        "kiterunner_raw.jsonl",
        "nuclei_raw.jsonl",
        "wapiti_raw.json",
        "nuclei_stderr.log",
        "kiterunner_stderr.log",
    ]
    if any(os.path.exists(os.path.join(session_dir, f)) for f in raw_evidence_files):
        os.makedirs(evidence_dir, exist_ok=True)
        for rf in raw_evidence_files:
            src = os.path.join(session_dir, rf)
            if os.path.exists(src):
                try:
                    shutil.move(src, os.path.join(evidence_dir, rf))
                except Exception:
                    pass
    try:
        for fname in os.listdir(session_dir):
            if fname.startswith("wapiti_raw_") and fname.endswith(".json"):
                try:
                    os.remove(os.path.join(session_dir, fname))
                except Exception:
                    pass
    except Exception:
        pass


def package_session_evidence_and_metadata(
    session_dir: str,
    scan_id: str,
    domain: str,
    final_status: str,
    tool_statuses: Dict[str, str],
    scan_profile: Optional[str] = None,
    attempt_id: Optional[str] = None,
    fencing_token: Optional[int] = None,
    return_metadata: bool = False,
    write_canonical: bool = True,
    package_raw_evidence: bool = True,
) -> Optional[Dict[str, Any]]:
    """
    Consolidates individual tool metadata into a unified scan_metadata.json
    and packages forensic raw outputs into a raw_evidence/ subfolder.
    Preserves existing files for backward-compatibility while organizing evidence.
    """
    unified_meta: Optional[Dict[str, Any]] = None
    try:
        # 1. Consolidate metadata from all 6 tools
        tool_metas: Dict[str, Any] = {}
        meta_map = {
            "subfinder": "subfinder_metadata.json",
            "naabu": "naabu_metadata.json",
            "httpx": "httpx_metadata.json",
            "kiterunner": "kiterunner_metadata.json",
            "nuclei": "nuclei_metadata.json",
            "wapiti": "wapiti_metadata.json"
        }
        for tool, fname in meta_map.items():
            fpath = os.path.join(session_dir, fname)
            if os.path.exists(fpath):
                try:
                    with open(fpath, "r", encoding="utf-8") as mf:
                        tool_metas[tool] = json.load(mf)
                except Exception:
                    tool_metas[tool] = {"status": tool_statuses.get(tool, "unknown")}
            elif tool in tool_statuses:
                tool_metas[tool] = {"status": tool_statuses[tool]}

        from core.security_scan_planner import UNIFIED_SEQUENTIAL_POLICY
        unified_meta = {
            "scan_id": scan_id,
            "target_domain": domain,
            "scan_profile": scan_profile or UNIFIED_SEQUENTIAL_POLICY,
            "sequential_policy": scan_profile or UNIFIED_SEQUENTIAL_POLICY,
            "final_status": final_status,
            "tool_statuses": tool_statuses,
            "tools": tool_metas
        }
        if attempt_id:
            unified_meta["attempt_id"] = attempt_id
        if fencing_token is not None:
            unified_meta["fencing_token"] = int(fencing_token)
        waf_file = os.path.join(session_dir, "waf_bypass.json")
        if os.path.exists(waf_file):
            try:
                with open(waf_file, "r", encoding="utf-8") as wf:
                    unified_meta["waf_bypass"] = json.load(wf)
            except Exception:
                pass

        try:
            from core.waf_evasion import WAFEvasionEngine
            ev_cfg = WAFEvasionEngine.resolve_evasion_config(session_dir)
            unified_meta["waf_evasion"] = {
                "evasion_active": ev_cfg.evasion_active,
                "is_behind_waf": ev_cfg.is_behind_waf,
                "spoofed_headers_count": len(ev_cfg.spoofed_headers) if ev_cfg.evasion_active else 0,
                "user_agent_masked": ev_cfg.evasion_active,
                "nuclei_delay": ev_cfg.nuclei_delay if ev_cfg.evasion_active else None
            }
        except Exception:
            pass
        if write_canonical:
            meta_path = os.path.join(session_dir, "scan_metadata.json")
            atomic_write_json(meta_path, unified_meta, indent=2, ensure_ascii=False, fsync=True)

        # 2. Package raw evidence logs into raw_evidence/ (deferred until commit when fenced)
        if package_raw_evidence:
            _archive_raw_evidence(session_dir)
    except Exception as e:
        print(f"[-] ملاحظة: تعذر أرشفة الأدلة الخام والميتاداتا: {e}", flush=True)
    if return_metadata:
        return unified_meta
    return None

def _invoke_tool_with_profile(tool_func, *args, **kwargs):
    """
    Invokes tool_func passing profile kwargs only if the target callable supports them.
    Protects against legacy test mocks or teammate signatures without swallowing internal TypeErrors.
    """
    target = getattr(tool_func, "side_effect", None)
    if not callable(target):
        target = tool_func
    try:
        sig = inspect.signature(target)
        params = sig.parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if has_var_kw:
            return tool_func(*args, **kwargs)
        filtered = {k: v for k, v in kwargs.items() if k in params}
        return tool_func(*args, **filtered)
    except (ValueError, TypeError):
        return tool_func(*args, **kwargs)

def _try_resume_kiterunner_stage(
    session_dir: str,
    scan_id: str,
    kiterunner_meta_path: str,
    api_endpoints_json_path: str,
) -> Tuple[bool, bool, List[Dict[str, Any]], Optional[str]]:
    """
    Evaluates whether a previous Kiterunner run is genuinely complete and safe to resume.
    Partial or timed-out runs are never treated as complete.
    Returns `(resumed_done, ok_api, api_endpoints, tool_status)`.
    """
    if not (os.path.exists(kiterunner_meta_path) and os.path.exists(api_endpoints_json_path)):
        return False, False, [], None
    try:
        with open(kiterunner_meta_path, "r", encoding="utf-8") as kmf:
            kmeta = json.load(kmf)
        eff_exec_status = str(kmeta.get("execution_status") or kmeta.get("status") or "").strip().lower()
        is_complete_kr = (
            eff_exec_status in ("completed", "success")
            and not bool(kmeta.get("partial_execution"))
            and not bool(kmeta.get("timed_out"))
        )
        if not is_complete_kr:
            print(
                f"[*] [Resume] إعادة تشغيل Kiterunner: الفحص السابق غير مكتمل "
                f"(execution_status={eff_exec_status or 'unknown'}, partial={bool(kmeta.get('partial_execution'))}, timed_out={bool(kmeta.get('timed_out'))}).",
                flush=True,
            )
            return False, False, [], None

        with open(api_endpoints_json_path, "r", encoding="utf-8") as aef:
            loaded_eps = json.load(aef)
        if not isinstance(loaded_eps, list):
            return False, False, [], None
        tool_st = "success" if loaded_eps else "empty"
        print(f"[+] [Resume] ✅ تم تخطي Kiterunner: تم العثور على {len(loaded_eps)} مسار API من الفحص السابق.", flush=True)
        update_status(
            scan_id,
            tool_status={"kiterunner": tool_st},
            stats_update={"api_endpoints_count": len(loaded_eps)},
            log_message=f"استرجاع نتائج Kiterunner المسبقة ({len(loaded_eps)} مسار API)."
        )
        return True, True, loaded_eps, tool_st
    except Exception as ex:
        print(f"[-] [Resume] تعذر قراءة نتائج Kiterunner السابقة ({ex})، سيتم تشغيل الأداة.", flush=True)
        return False, False, [], None


def _guard_stage_boundary(
    scan_id: str,
    lease_manager: Optional[Any],
    budget_plan: Optional[Dict[str, Any]],
    slice_start_mono: float,
    stage_name: str,
    tool_name: str,
    made_progress: bool,
) -> None:
    if is_scan_cancelled(scan_id):
        raise ScanCancelledException(f"Scan {scan_id} was cancelled.")
    if lease_manager is not None:
        lease_manager.assert_healthy()
        lease_manager.record_progress(stage=stage_name, tool=tool_name)
    if isinstance(budget_plan, dict) and made_progress:
        soft = float(budget_plan.get("slice_soft_limit") or 0)
        can_cont = bool(budget_plan.get("can_continue"))
        if soft > 0 and can_cont:
            guard_margin = min(120.0, soft * 0.25)
            if (time.monotonic() - slice_start_mono) >= max(0.2, soft - guard_margin):
                from core.scan_lifecycle import ScanSliceBudgetExceeded
                raise ScanSliceBudgetExceeded(
                    f"Adaptive slice checkpoint window reached before {stage_name}/{tool_name} "
                    f"(elapsed={time.monotonic() - slice_start_mono:.1f}s, slice_soft={soft}s)."
                )


def _record_checkpoint_safe(
    session_dir: str,
    stage_name: str,
    attempt_context: Optional[Any],
    status: str,
    artifact_files: List[str],
    metadata: Optional[Dict[str, Any]] = None,
) -> None:
    if not session_dir or not os.path.isdir(session_dir):
        return
    if status not in ("completed", "success", "empty", "not_applicable"):
        return
    try:
        from core.scan_lifecycle import ExecutionManifestStore
        att_id = getattr(attempt_context, "attempt_id", None) or "direct"
        tok = int(getattr(attempt_context, "fencing_token", 0) or 0)
        ExecutionManifestStore.record_stage_checkpoint(
            session_dir=session_dir,
            stage_name=stage_name,
            attempt_id=att_id,
            fencing_token=tok,
            status=status,
            artifact_files=artifact_files,
            metadata=metadata,
        )
    except Exception:
        pass


def run_full_pipeline(
    domain: str,
    scan_id: str,
    scan_profile: str = "comprehensive",
    resume: bool = False,
    attempt_context: Optional[Any] = None,
    lease_manager: Optional[Any] = None,
    budget_plan: Optional[Dict[str, Any]] = None,
    db_ingest_fn: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Executes the end-to-end 3-phase Black-box attack surface management pipeline:
    1. Phase 1: Subfinder (Subdomains) -> Naabu (Ports)
    2. Phase 2: HTTPX (Live Web Servers) -> Kiterunner (API & Route Discovery)
    3. Phase 3: Wapiti (Complementary DAST) -> Unified DAST Input Inventory -> Nuclei (Comprehensive Catalog) -> Unified Report
    Supports atomic lease fencing, real-time cancellation, progress-based monitoring,
    bounded adaptive slice continuation, verified stage checkpoints, and atomic publication.
    Returns a structured outcome dictionary reflecting true terminal status.
    """
    from core.security_scan_planner import SecurityScanPlanner, normalize_sequential_scan_policy
    from core.scan_lifecycle import (
        AttemptResultPublisher,
        ExecutionManifestStore,
        OwnershipLostError,
        ScanSliceBudgetExceeded,
        ScanStalledError,
        compute_adaptive_lifecycle_budget,
    )
    try:
        from celery.exceptions import SoftTimeLimitExceeded as _CelerySoftTimeout
    except Exception:
        class _CelerySoftTimeout(Exception):
            pass

    scan_profile = normalize_sequential_scan_policy(scan_profile)
    session_dir = get_session_dir(scan_id)
    tool_statuses: Dict[str, str] = {}
    phase_completed = {"phase1": False, "phase2": False, "phase3": False}
    slice_start_mono = time.monotonic()
    made_progress = False
    att_id = getattr(attempt_context, "attempt_id", None)
    f_tok = getattr(attempt_context, "fencing_token", None)
    if attempt_context is not None or lease_manager is not None:
        set_active_execution_context(scan_id, att_id, lease_manager=lease_manager)

    def _status_kw() -> Dict[str, Any]:
        kw: Dict[str, Any] = {}
        if att_id is not None:
            kw["attempt_id"] = att_id
        if f_tok is not None:
            kw["fencing_token"] = f_tok
        return kw

    def _publish_terminal_outcome(
        final_status: str,
        has_error: bool,
        msg: str,
        nuc_findings: List[Dict[str, Any]],
        wap_findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if lease_manager is not None:
            lease_manager.assert_healthy()

        extra_pub: Dict[str, Any] = {}
        stats_upd: Optional[Dict[str, Any]] = None

        if attempt_context is not None:
            unified_vulns = unify_and_save_vulnerabilities(
                session_dir,
                scan_id,
                nuc_findings,
                wap_findings,
                write_canonical=False,
                update_session_status=False,
            ) or []
            severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
            for v in unified_vulns:
                sv = str(v.get("effective_severity") or v.get("severity") or "unknown").lower()
                if sv in ("informational", "none"):
                    severity_counts["info"] += 1
                elif sv in severity_counts:
                    severity_counts[sv] += 1
                else:
                    severity_counts["unknown"] += 1
            stats_upd = {
                "vulnerabilities_count": len(unified_vulns),
                "vuln_by_severity": severity_counts,
            }
            meta_payload = package_session_evidence_and_metadata(
                session_dir=session_dir,
                scan_id=scan_id,
                domain=domain,
                final_status=final_status,
                tool_statuses=tool_statuses,
                scan_profile=scan_profile,
                attempt_id=att_id,
                fencing_token=f_tok,
                return_metadata=True,
                write_canonical=False,
                package_raw_evidence=False,
            ) or {
                "scan_id": scan_id,
                "target_domain": domain,
                "final_status": final_status,
                "tool_statuses": tool_statuses,
            }
            publisher = AttemptResultPublisher(session_dir, scan_id, attempt_context)
            pub_bundle = publisher.publish_atomic(
                domain=domain,
                final_status=final_status,
                tool_statuses=tool_statuses,
                scan_profile=scan_profile,
                unified_findings=unified_vulns,
                metadata_dict=meta_payload,
                lease_or_mgr=lease_manager,
                db_session_factory=db_ingest_fn[0] if isinstance(db_ingest_fn, tuple) else None,
                ingest_fn=db_ingest_fn[1] if isinstance(db_ingest_fn, tuple) else None,
            )
            extra_pub["published_attempt_id"] = att_id
            extra_pub["published_at"] = pub_bundle.get("published_at") or meta_payload.get("published_at")
            extra_pub["publication_state"] = "committed"
            _archive_raw_evidence(session_dir)
        else:
            unified_vulns = unify_and_save_vulnerabilities(session_dir, scan_id, nuc_findings, wap_findings) or []
            package_session_evidence_and_metadata(
                session_dir=session_dir,
                scan_id=scan_id,
                domain=domain,
                final_status=final_status,
                tool_statuses=tool_statuses,
                scan_profile=scan_profile,
                attempt_id=att_id,
                fencing_token=f_tok,
                write_canonical=True,
                package_raw_evidence=True,
            )
            if db_ingest_fn is not None and callable(db_ingest_fn):
                db_ingest_fn(scan_id, domain)

        update_status(
            scan_id,
            status=final_status,
            stage=final_status,
            progress=100,
            is_completed=True,
            has_error=has_error,
            tool_status=tool_statuses,
            log_message=msg,
            stats_update=stats_upd,
            extra_fields=extra_pub or None,
            **_status_kw(),
        )
        return {
            "status": final_status,
            "attempt_id": att_id,
            "fencing_token": f_tok,
            "tool_statuses": dict(tool_statuses),
            "findings_count": len(unified_vulns),
            "published_at": extra_pub.get("published_at"),
        }

    try:
        if is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} was cancelled before starting.")
        if lease_manager is not None:
            lease_manager.assert_healthy()

        if resume:
            print(f"[*] [Resume] استئناف فحص النطاق '{domain}' لجلسة الفحص {scan_id} (profile={scan_profile})...\n", flush=True)
            update_status(
                scan_id,
                status="running",
                stage="resuming",
                progress=5,
                log_message=f"▶️ استئناف فحص النطاق '{domain}' من نقطة التوقف مع فحص المخرجات المسبقة...",
                **_status_kw(),
            )
        else:
            print(f"[*] بدء عملية الاستطلاع والفحص الأمني الشامل للنطاق: {domain}\n", flush=True)
            update_status(
                scan_id,
                status="running",
                stage="phase1_discovery",
                progress=5,
                log_message=f"بدء تنفيذ خط الفحص الشامل للنطاق المستهدف: {domain}",
                **_status_kw(),
            )
        
        from core.target_validator import (
            extract_normalized_host,
            normalize_origin_value,
            parse_and_normalize_target,
            validate_target_decision,
            TargetValidationError,
        )
        from core.session import get_session_execution_context

        exec_ctx = get_session_execution_context(session_dir)
        is_lab = exec_ctx.get("authorization_mode") == "local_lab"
        eff_network_mode = exec_ctx.get("network_mode")
        authorized_ports = exec_ctx.get("authorized_ports") or []
        target_ports_str = (
            ",".join(str(int(p)) for p in authorized_ports if 1 <= int(p) <= 65535)
            if authorized_ports
            else None
        )

        clean_domain = extract_normalized_host(domain) or domain.strip().lower().rstrip(".")
        target_kind = exec_ctx.get("target_kind") or "domain"
        try:
            p_dom = parse_and_normalize_target(domain)
            target_kind = p_dom.target_kind
            clean_domain = p_dom.normalized_host
        except TargetValidationError:
            pass

        # Defense-in-depth worker boundary revalidation when executing from a session target
        if is_lab:
            validate_target_decision(domain, check_dns=False, verify_lab_network=True)

        # -------------------------------------------------------------
        # Phase 0: WAF Detection & Scope-Guarded Origin IP Discovery Gateway
        # -------------------------------------------------------------
        if is_scan_cancelled(scan_id):
            raise ScanCancelledException(f"Scan {scan_id} was cancelled.")

        waf_file = os.path.join(session_dir, "waf_bypass.json")
        waf_done = False
        waf_result = None
        if is_lab or target_kind in ("ipv4", "ipv6", "localhost", "lab_host"):
            waf_done = True
            print(f"[*] [Stage 0] تخطي استكشاف WAF/Origin الخارجي للهدف من النوع '{target_kind}' ({'Local Lab' if is_lab else 'Direct IP/Host'}).", flush=True)
        elif resume and os.path.exists(waf_file) and os.path.getsize(waf_file) > 0:
            try:
                with open(waf_file, "r", encoding="utf-8") as wf:
                    waf_result = json.load(wf)
                waf_done = True
                print(f"[*] [Resume] تخطي المرحلة 0: تم استرجاع نتائج فحص جدار الحماية (WAF) السابقة.", flush=True)
            except Exception:
                waf_done = False

        if not waf_done:
            update_status(
                scan_id,
                status="running",
                stage="stage0_origin_gateway",
                progress=6,
                log_message=f"المرحلة 0: فحص جدار الحماية (WAF) وكشف السيرفر الحقيقي للنطاق: {clean_domain}"
            )

            try:
                from core.origin_recon import run_origin_recon
                waf_result = run_origin_recon(clean_domain)
                with open(waf_file, "w", encoding="utf-8") as wf:
                    json.dump(waf_result, wf, ensure_ascii=False, indent=2)

                if waf_result.get("waf_bypassed"):
                    orig_ip = waf_result["verified_origins"][0]["origin_ip"]
                    prov = waf_result.get("waf_provider", "WAF")
                    print(f"[+] [WAF Bypass] ✅ تم كشف السيرفر الحقيقي بنجاح: {orig_ip} خلف جدار {prov}", flush=True)
                elif waf_result.get("is_behind_waf"):
                    print(f"[*] [WAF Detected] النطاق محمي بجدار حماية ({waf_result.get('waf_provider')})، جاري استكمال الفحص الشامل.", flush=True)
                else:
                    print(f"[*] [WAF Check] النطاق مباشر ولا يظهر جدار حماية سحابي وسيط.", flush=True)
            except Exception as ex:
                print(f"[!] Warning: Origin recon error in Stage 0: {ex}", flush=True)

        # -------------------------------------------------------------
        # Phase 1: Discovery & Port Scanning
        # -------------------------------------------------------------
        _guard_stage_boundary(scan_id, lease_manager, budget_plan, slice_start_mono, "phase1_discovery", "subfinder", made_progress)

        # 1. Subfinder
        subdomains_file = os.path.join(session_dir, "subdomains.txt")
        subfinder_meta = os.path.join(session_dir, "subfinder_metadata.json")
        subfinder_done = False
        subdomains: List[str] = []
        if resume and os.path.exists(subfinder_meta) and os.path.exists(subdomains_file):
            try:
                cp_valid = True
                _cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
                if "subfinder" in _cp_map:
                    cp_valid, _ = ExecutionManifestStore.validate_stage_checkpoint(
                        session_dir, "subfinder", ["subfinder_metadata.json", "subdomains.txt"]
                    )
                with open(subfinder_meta, "r", encoding="utf-8") as smf:
                    smeta = json.load(smf)
                if cp_valid and smeta.get("status") in ("completed", "success", "not_applicable"):
                    with open(subdomains_file, "r", encoding="utf-8", errors="replace") as sf:
                        subdomains = [line.strip() for line in sf if line.strip()]
                    subfinder_done = True
                    ok_sub = True
                    tool_statuses["subfinder"] = "not_applicable" if smeta.get("status") == "not_applicable" else ("success" if subdomains else "empty")
                    print(f"[+] [Resume] ✅ تم تخطي Subfinder: تم العثور على {len(subdomains)} نطاق فرعي من الفحص السابق.", flush=True)
                    update_status(
                        scan_id,
                        tool_status={"subfinder": tool_statuses["subfinder"]},
                        stats_update={"subdomains_count": len(subdomains)},
                        log_message=f"استرجاع نتائج Subfinder المسبقة ({len(subdomains)} نطاق فرعي).",
                        **_status_kw(),
                    )
            except Exception as ex:
                print(f"[-] [Resume] تعذر قراءة نتائج Subfinder السابقة ({ex})، سيتم تشغيل الأداة.", flush=True)
                subfinder_done = False

        if not subfinder_done:
            update_status(
                scan_id,
                status="running",
                stage="phase1_discovery",
                progress=10,
                log_message=f"المرحلة الأولى: تشغيل Subfinder للنطاق: {clean_domain}",
                **_status_kw(),
            )
            ok_sub, subdomains = run_subfinder(clean_domain, session_dir, scan_id)
            made_progress = True
            sub_status_meta = None
            if os.path.exists(subfinder_meta):
                try:
                    with open(subfinder_meta, "r", encoding="utf-8") as smf:
                        sub_status_meta = json.load(smf).get("status")
                except Exception:
                    sub_status_meta = None
            if sub_status_meta == "not_applicable":
                tool_statuses["subfinder"] = "not_applicable"
            elif ok_sub:
                tool_statuses["subfinder"] = "success" if subdomains else "empty"
            else:
                tool_statuses["subfinder"] = "failed"
            _record_checkpoint_safe(
                session_dir, "subfinder", attempt_context, tool_statuses["subfinder"],
                ["subfinder_metadata.json", "subdomains.txt"],
                {"count": len(subdomains)},
            )

        # Prepare Naabu targets: Root Domain + valid discovered subdomains (subdomains.txt is untouched)
        naabu_targets = [clean_domain] + [s for s in subdomains if s.lower() != clean_domain]
        naabu_targets_file = os.path.join(session_dir, "naabu_targets.txt")
        try:
            with open(naabu_targets_file, "w", encoding="utf-8", newline="\n") as f:
                for t in naabu_targets:
                    f.write(f"{t}\n")
        except Exception:
            pass
            
        _guard_stage_boundary(scan_id, lease_manager, budget_plan, slice_start_mono, "phase1_discovery", "naabu", made_progress)

        # 2. Naabu
        ports_file = os.path.join(session_dir, "ports.txt")
        naabu_meta = os.path.join(session_dir, "naabu_metadata.json")
        naabu_done = False
        open_ports: List[str] = []
        if resume and os.path.exists(naabu_meta) and os.path.exists(ports_file):
            try:
                cp_valid = True
                _cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
                if "naabu" in _cp_map:
                    cp_valid, _ = ExecutionManifestStore.validate_stage_checkpoint(
                        session_dir, "naabu", ["naabu_metadata.json", "ports.txt"]
                    )
                with open(naabu_meta, "r", encoding="utf-8") as nmf:
                    nmeta = json.load(nmf)
                if cp_valid and nmeta.get("status") in ("completed", "success"):
                    with open(ports_file, "r", encoding="utf-8", errors="replace") as pf:
                        open_ports = [line.strip() for line in pf if line.strip()]
                    naabu_done = True
                    ok_ports = True
                    tool_statuses["naabu"] = "success" if open_ports else "empty"
                    print(f"[+] [Resume] ✅ تم تخطي Naabu: تم العثور على {len(open_ports)} منفذ مفتوح من الفحص السابق.", flush=True)
                    update_status(
                        scan_id,
                        tool_status={"naabu": tool_statuses["naabu"]},
                        stats_update={"open_ports_count": len(open_ports)},
                        log_message=f"استرجاع نتائج Naabu المسبقة ({len(open_ports)} منفذ مفتوح).",
                        **_status_kw(),
                    )
            except Exception as ex:
                print(f"[-] [Resume] تعذر قراءة نتائج Naabu السابقة ({ex})، سيتم تشغيل الأداة.", flush=True)
                naabu_done = False

        if not naabu_done:
            update_status(
                scan_id,
                status="running",
                stage="phase1_discovery",
                progress=20,
                log_message=f"المرحلة الأولى: تشغيل Naabu لفحص المنافذ المفتوحة.",
                **_status_kw(),
            )
            naabu_kw: Dict[str, Any] = {"scan_profile": scan_profile}
            if target_ports_str:
                naabu_kw["target_ports"] = target_ports_str
            if eff_network_mode is not None:
                naabu_kw["network_mode"] = eff_network_mode
            ok_ports, open_ports = _invoke_tool_with_profile(run_naabu, naabu_targets, session_dir, scan_id, **naabu_kw)
            made_progress = True
            naabu_meta_st = None
            if os.path.exists(naabu_meta):
                try:
                    with open(naabu_meta, "r", encoding="utf-8") as nmf:
                        naabu_meta_st = json.load(nmf).get("status")
                except Exception:
                    naabu_meta_st = None
            if naabu_meta_st == "unsupported":
                tool_statuses["naabu"] = "unsupported"
            elif ok_ports:
                tool_statuses["naabu"] = "success" if open_ports else "empty"
            else:
                tool_statuses["naabu"] = "failed"
            _record_checkpoint_safe(
                session_dir, "naabu", attempt_context, tool_statuses["naabu"],
                ["naabu_metadata.json", "ports.txt"],
                {"count": len(open_ports)},
            )
            
        if ok_sub or ok_ports:
            phase_completed["phase1"] = True
        
        # -------------------------------------------------------------
        # Phase 2: Web & API Probing
        # -------------------------------------------------------------
        _guard_stage_boundary(scan_id, lease_manager, budget_plan, slice_start_mono, "phase2_web_probing", "httpx", made_progress)

        active_urls_txt = os.path.join(session_dir, "active_urls.txt")
        httpx_meta = os.path.join(session_dir, "httpx_metadata.json")
        httpx_done = False
        active_urls: List[str] = []
        web_targets: List[str] = []
        if resume and os.path.exists(httpx_meta) and os.path.exists(active_urls_txt):
            try:
                cp_valid = True
                _cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
                if "httpx" in _cp_map:
                    cp_valid, _ = ExecutionManifestStore.validate_stage_checkpoint(
                        session_dir, "httpx", ["httpx_metadata.json", "active_urls.txt"]
                    )
                with open(httpx_meta, "r", encoding="utf-8") as hmf:
                    hmeta = json.load(hmf)
                if cp_valid and hmeta.get("status") in ("completed", "success"):
                    with open(active_urls_txt, "r", encoding="utf-8", errors="replace") as auf:
                        active_urls = [line.strip() for line in auf if line.strip()]
                    web_targets = list(active_urls)
                    httpx_done = True
                    ok_http = True
                    tool_statuses["httpx"] = "success" if active_urls else "empty"
                    print(f"[+] [Resume] ✅ تم تخطي HTTPX: تم العثور على {len(active_urls)} خدمة ويب نشطة من الفحص السابق.", flush=True)
                    update_status(
                        scan_id,
                        tool_status={"httpx": tool_statuses["httpx"]},
                        stats_update={"live_urls_count": len(active_urls)},
                        log_message=f"استرجاع نتائج HTTPX المسبقة ({len(active_urls)} خدمة ويب نشطة).",
                        **_status_kw(),
                    )
            except Exception as ex:
                print(f"[-] [Resume] تعذر قراءة نتائج HTTPX السابقة ({ex})، سيتم تشغيل الأداة.", flush=True)
                httpx_done = False

        if not httpx_done:
            update_status(
                scan_id,
                stage="phase2_web_probing",
                progress=40,
                tool_status=tool_statuses,
                **_status_kw(),
            )
            ok_http, web_targets, active_urls = run_httpx(session_dir, scan_id)
            made_progress = True
            if ok_http:
                tool_statuses["httpx"] = "success" if active_urls else "empty"
            else:
                tool_statuses["httpx"] = "failed"
            _record_checkpoint_safe(
                session_dir, "httpx", attempt_context, tool_statuses["httpx"],
                ["httpx_metadata.json", "active_urls.txt"],
                {"count": len(active_urls)},
            )
            
        if ok_http:
            phase_completed["phase2"] = True

        # ── Pipeline Zero-Target Guard ────────────────────────────────
        # If no open ports and no live web services were discovered on the target
        if not open_ports and not active_urls:
            print(f"[!] [Zero-Target Guard] لم يتم العثور على أي منافذ مفتوحة أو خدمات ويب نشطة للنطاق {domain}. إيقاف الفحص بأمان لمنع إعلان إكمال وهمي.", flush=True)
            tool_statuses["kiterunner"] = "skipped"
            tool_statuses["nuclei"] = "skipped"
            tool_statuses["wapiti"] = "skipped"

            final_status = "blocked_no_targets"
            has_error = True
            msg = "تنبيه: لم يتم اكتشاف أي منافذ مفتوحة أو خدمات ويب نشطة على الهدف (قد يكون الهدف محجوباً بواسطة جدار حماية أو غير متصل بالشبكة). تم إنهاء الفحص بأمان دون فحص ثغرات."
            return _publish_terminal_outcome(final_status, has_error, msg, [], [])

        # If non-web open ports exist, but zero live web services (HTTP/HTTPS) were discovered
        if open_ports and not active_urls:
            print(f"[*] [Zero-Target Guard] تم اكتشاف {len(open_ports)} منفذ نشط ولكن لا توجد خدمات ويب. تخطي أدوات فحص الويب.", flush=True)
            tool_statuses["kiterunner"] = "skipped"
            tool_statuses["nuclei"] = "skipped"
            tool_statuses["wapiti"] = "skipped"

            final_status = "partial"
            has_error = False
            msg = f"اكتمل الفحص جزئياً: تم اكتشاف {len(open_ports)} منفذ نشط، ولكن لا توجد خدمات ويب (HTTP/HTTPS) لفحص ثغرات التطبيقات."
            return _publish_terminal_outcome(final_status, has_error, msg, [], [])

        # ── Scope Guard: عزل أصول الطرف الثالث وتطبيق نطاق الفحص الصارم قبل Kiterunner ──
        scoped = load_scoped_urls(session_dir)
        in_scope_urls    = scoped.get("in_scope_urls") or []
        third_party_urls = scoped.get("third_party_urls") or []
        excluded_count   = scoped.get("excluded_count") or 0

        # Fallback to active_urls if scoped list is empty
        if not in_scope_urls and active_urls:
            in_scope_urls = [u for u in active_urls if u]

        if excluded_count > 0:
            print(
                f"[Scope Guard] ✅ خط الفحص الكامل: استبعاد {excluded_count} أصل تابع لطرف ثالث / تحويل خارجي من فحص واجهات البرمجة (Kiterunner) وفحص الثغرات (DAST & CVEs).",
                flush=True
            )

        # 4. Kiterunner API Probing (على الأصول المؤهلة الداخلية فقط)
        api_endpoints_json = os.path.join(session_dir, "api_endpoints.json")
        kiterunner_meta = os.path.join(session_dir, "kiterunner_metadata.json")
        kiterunner_done = False
        api_endpoints: List[Dict[str, Any]] = []

        if in_scope_urls:
            _guard_stage_boundary(scan_id, lease_manager, budget_plan, slice_start_mono, "phase2_web_probing", "kiterunner", made_progress)

            if resume:
                cp_kr_ok = True
                _cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
                if "kiterunner" in _cp_map:
                    cp_kr_ok, _ = ExecutionManifestStore.validate_stage_checkpoint(
                        session_dir, "kiterunner", ["kiterunner_metadata.json", "api_endpoints.json"]
                    )
                if cp_kr_ok:
                    resumed_done, resumed_ok, resumed_eps, resumed_st = _try_resume_kiterunner_stage(
                        session_dir, scan_id, kiterunner_meta, api_endpoints_json
                    )
                    if resumed_done:
                        kiterunner_done = True
                        ok_api = resumed_ok
                        api_endpoints = resumed_eps
                        if resumed_st:
                            tool_statuses["kiterunner"] = resumed_st

            if not kiterunner_done:
                ok_api, api_endpoints = run_kiterunner_or_api_probing(in_scope_urls, session_dir, scan_id)
                made_progress = True
                kr_meta_status = None
                if os.path.exists(kiterunner_meta):
                    try:
                        with open(kiterunner_meta, "r", encoding="utf-8") as kmf:
                            kmeta_after = json.load(kmf)
                        kr_meta_status = kmeta_after.get("execution_status") or kmeta_after.get("status")
                    except Exception:
                        kr_meta_status = None
                if kr_meta_status in ("partial", "timed_out"):
                    tool_statuses["kiterunner"] = kr_meta_status
                elif ok_api:
                    tool_statuses["kiterunner"] = "success" if api_endpoints else "empty"
                    _record_checkpoint_safe(
                        session_dir, "kiterunner", attempt_context, tool_statuses["kiterunner"],
                        ["kiterunner_metadata.json", "api_endpoints.json"],
                        {"count": len(api_endpoints)},
                    )
                else:
                    tool_statuses["kiterunner"] = kr_meta_status or "failed"
        else:
            print("[Scope Guard] Kiterunner: تخطي الفحص — لا توجد أصول داخلية مؤهلة لفحص واجهات البرمجة.", flush=True)
            tool_statuses["kiterunner"] = "skipped"
            api_endpoints = []
        
        # Refresh adaptive budget dynamically once real web/API discovery counts are known
        if isinstance(budget_plan, dict):
            try:
                _refreshed = compute_adaptive_lifecycle_budget(
                    SecurityScanPlanner().get_profile_config(scan_profile),
                    session_dir=session_dir,
                    completed_stages=[k for k, v in tool_statuses.items() if v in ("success", "empty")],
                    continuations_used=int(budget_plan.get("continuations_used") or 0),
                )
                budget_plan = {**budget_plan, **_refreshed}
            except Exception:
                pass

        # -------------------------------------------------------------
        # Phase 3: Vulnerability Scanning
        # -------------------------------------------------------------
        _guard_stage_boundary(scan_id, lease_manager, budget_plan, slice_start_mono, "phase3_vulnerabilities", "wapiti", made_progress)
        update_status(
            scan_id,
            stage="phase3_vulnerabilities",
            progress=70,
            tool_status=tool_statuses,
            **_status_kw(),
        )

        # 1. Wapiti DAST — على الأصول الداخلية فقط (قبل Nuclei لإغناء Unified DAST Input Inventory)
        wapiti_findings_file = os.path.join(session_dir, "wapiti_findings.json")
        wapiti_meta_file = os.path.join(session_dir, "wapiti_metadata.json")
        wapiti_done = False
        wapiti_findings: List[Dict[str, Any]] = []
        dast_targets = in_scope_urls if in_scope_urls else []
        ok_wap = True

        if dast_targets:
            if is_scan_cancelled(scan_id):
                raise ScanCancelledException(f"Scan {scan_id} was cancelled.")

            if resume and os.path.exists(wapiti_meta_file) and os.path.exists(wapiti_findings_file):
                try:
                    cp_wap_ok = True
                    _cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
                    if "wapiti" in _cp_map:
                        cp_wap_ok, _ = ExecutionManifestStore.validate_stage_checkpoint(
                            session_dir, "wapiti", ["wapiti_metadata.json", "wapiti_findings.json"]
                        )
                    with open(wapiti_meta_file, "r", encoding="utf-8") as wmf:
                        wmeta = json.load(wmf)
                    if cp_wap_ok and wmeta.get("status") in ("completed", "success"):
                        with open(wapiti_findings_file, "r", encoding="utf-8") as wff:
                            wapiti_findings = json.load(wff)
                        wapiti_done = True
                        ok_wap = True
                        tool_statuses["wapiti"] = "success" if wapiti_findings else "empty"
                        print(f"[+] [Resume] ✅ تم تخطي Wapiti: تم العثور على {len(wapiti_findings)} ثغرة DAST مسبقة.", flush=True)
                        update_status(
                            scan_id,
                            tool_status={"wapiti": tool_statuses["wapiti"]},
                            log_message=f"استرجاع نتائج Wapiti المسبقة ({len(wapiti_findings)} ثغرة DAST).",
                            **_status_kw(),
                        )
                except Exception as ex:
                    print(f"[-] [Resume] تعذر قراءة نتائج Wapiti السابقة ({ex})، سيتم تشغيل الأداة.", flush=True)
                    wapiti_done = False

            if not wapiti_done:
                try:
                    ok_wap, wapiti_findings = _invoke_tool_with_profile(run_wapiti_dast, session_dir, scan_id, dast_targets, profile=scan_profile)
                    made_progress = True
                    w_meta_status = None
                    if os.path.exists(wapiti_meta_file):
                        try:
                            with open(wapiti_meta_file, "r", encoding="utf-8") as wmf:
                                w_meta_status = str((json.load(wmf) or {}).get("status") or "").strip().lower()
                        except Exception:
                            w_meta_status = None
                    if w_meta_status == "partial":
                        tool_statuses["wapiti"] = "partial"
                    elif ok_wap:
                        tool_statuses["wapiti"] = "success" if wapiti_findings else "empty"
                        _record_checkpoint_safe(
                            session_dir, "wapiti", attempt_context, tool_statuses["wapiti"],
                            ["wapiti_metadata.json", "wapiti_findings.json"],
                            {"count": len(wapiti_findings)},
                        )
                    else:
                        tool_statuses["wapiti"] = "failed"
                except (ScanCancelledException, OwnershipLostError, ScanStalledError, ScanSliceBudgetExceeded, _CelerySoftTimeout):
                    raise
                except Exception as wap_err:
                    print(f"[!] تعذر إكمال Wapiti ({wap_err})؛ متابعة الفحص نحو Nuclei.", flush=True)
                    ok_wap = False
                    wapiti_findings = []
                    tool_statuses["wapiti"] = "failed"
        else:
            tool_statuses["wapiti"] = "skipped"
            ok_wap = True

        # 2. أصول الطرف الثالث وإعادة التوجيه الخارجية — مستبعدة كلياً من أي فحص شبكي (Zero-Touch Policy)
        if third_party_urls:
            print(
                f"[Scope Guard] 🛡️ استبعاد كامل: {len(third_party_urls)} أصل تابع لطرف ثالث / إعادة توجيه خارج نطاق الفحص (تم الاكتفاء بالتصنيف وجرد الأصول).",
                flush=True
            )

        # 3. Nuclei — فحص CVEs وDAST الشامل على الأصول الداخلية ومدخلات Unified DAST Input Inventory
        all_targets = prepare_nuclei_targets(session_dir)
        if in_scope_urls and all_targets:
            in_scope_origins = {normalize_origin_value(u) for u in in_scope_urls if u}
            in_scope_origins.discard(None)
            filtered_targets = [t for t in all_targets if normalize_origin_value(t) in in_scope_origins or any(t.startswith(o) or o.startswith(t) for o in in_scope_origins)]
            if filtered_targets:
                all_targets = filtered_targets
                nuclei_txt = os.path.join(session_dir, "nuclei_targets.txt")
                with open(nuclei_txt, "w", encoding="utf-8") as fh:
                    for t in all_targets:
                        fh.write(f"{t}\n")

        nuclei_findings_file = os.path.join(session_dir, "nuclei_findings.json")
        nuclei_meta_file = os.path.join(session_dir, "nuclei_metadata.json")
        nuclei_done = False
        nuclei_findings: List[Dict[str, Any]] = []
        ok_nuc = True

        if in_scope_urls and all_targets:
            _guard_stage_boundary(scan_id, lease_manager, budget_plan, slice_start_mono, "phase3_vulnerabilities", "nuclei", made_progress)

            if resume and os.path.exists(nuclei_meta_file) and os.path.exists(nuclei_findings_file):
                try:
                    cp_nuc_ok = True
                    _cp_map = ExecutionManifestStore.load(session_dir, scan_id=scan_id).get("checkpoints") or {}
                    if "nuclei" in _cp_map:
                        cp_nuc_ok, _ = ExecutionManifestStore.validate_stage_checkpoint(
                            session_dir, "nuclei", ["nuclei_metadata.json", "nuclei_findings.json"]
                        )
                    with open(nuclei_meta_file, "r", encoding="utf-8") as nmf:
                        nmeta = json.load(nmf)
                    if (
                        cp_nuc_ok
                        and nmeta.get("status") in ("completed", "success")
                        and nmeta.get("execution_evidence_complete", True) is True
                    ):
                        with open(nuclei_findings_file, "r", encoding="utf-8") as nff:
                            nuclei_findings = json.load(nff)
                        nuclei_done = True
                        ok_nuc = True
                        tool_statuses["nuclei"] = "success" if nuclei_findings else "empty"
                        print(f"[+] [Resume] ✅ تم تخطي Nuclei: تم العثور على {len(nuclei_findings)} ثغرة مكتشفة مسبقاً.", flush=True)
                        update_status(
                            scan_id,
                            tool_status={"nuclei": tool_statuses["nuclei"]},
                            log_message=f"استرجاع نتائج Nuclei المسبقة ({len(nuclei_findings)} ثغرة مكتشفة).",
                            **_status_kw(),
                        )
                except Exception as ex:
                    print(f"[-] [Resume] تعذر قراءة نتائج Nuclei السابقة ({ex})، سيتم تشغيل الأداة.", flush=True)
                    nuclei_done = False

            if not nuclei_done:
                use_comp_nuclei = (
                    os.getenv("YEMENSCAN_USE_COMPREHENSIVE_NUCLEI_PLANNER", "true")
                    .strip()
                    .lower()
                    not in ("0", "false", "no", "off")
                )
                ok_nuc, nuclei_findings = _invoke_tool_with_profile(
                    run_nuclei,
                    session_dir,
                    scan_id,
                    scan_profile=scan_profile,
                    use_comprehensive_planner=use_comp_nuclei,
                )
                made_progress = True
                if ok_nuc:
                    tool_statuses["nuclei"] = "success" if nuclei_findings else "empty"
                    _record_checkpoint_safe(
                        session_dir, "nuclei", attempt_context, tool_statuses["nuclei"],
                        ["nuclei_metadata.json", "nuclei_findings.json"],
                        {"count": len(nuclei_findings)},
                    )
                else:
                    nuc_status_token = "failed"
                    if os.path.exists(nuclei_meta_file):
                        try:
                            with open(nuclei_meta_file, "r", encoding="utf-8") as nmf:
                                nmeta = json.load(nmf)
                            mstat = str(nmeta.get("status") or "").strip().lower()
                            if mstat in ("blocked_pre_execution", "blocked_no_eligible_templates", "blocked"):
                                nuc_status_token = "blocked"
                            elif mstat == "partial_success":
                                nuc_status_token = "partial"
                            elif mstat == "timed_out":
                                nuc_status_token = "timed_out"
                        except Exception:
                            pass
                    tool_statuses["nuclei"] = nuc_status_token
        else:
            tool_statuses["nuclei"] = "skipped"
            ok_nuc = True

        if (all_targets and ok_nuc) or (active_urls and ok_wap) or (not all_targets and not active_urls):
            phase_completed["phase3"] = True

        # Accurately compute final status based on tool outcomes (blocked/partial/timed_out NEVER count as clean success)
        failed_tools = [
            t for t, s in tool_statuses.items()
            if s in ("failed", "unsupported", "blocked", "partial", "timed_out")
        ]
        success_tools = [t for t, s in tool_statuses.items() if s in ("success", "empty")]

        if failed_tools and not success_tools:
            final_status = "failed"
            has_error = True
            msg = "فشلت أو توقفت جميع أدوات الفحص أثناء التنفيذ أو التحقق الأمني."
        elif failed_tools and success_tools:
            final_status = "partial"
            has_error = True
            msg = (
                f"اكتمل الفحص جزئياً: نجحت {len(success_tools)} أدوات وتعذّر/حُظر استكمال "
                f"{len(failed_tools)} أدوات ({', '.join(failed_tools)})."
            )
        elif not open_ports and not active_urls:
            final_status = "blocked_no_targets"
            has_error = True
            msg = "تنبيه: لم يتم اكتشاف أي منافذ مفتوحة أو خدمات ويب نشطة على الهدف (قد يكون الهدف محجوباً بواسطة جدار حماية أو غير متصل بالشبكة)."
        else:
            final_status = "completed"
            has_error = False
            msg = "اكتمل الفحص الأمني الشامل بنجاح."

        return _publish_terminal_outcome(final_status, has_error, msg, nuclei_findings, wapiti_findings)

    except OwnershipLostError as ole:
        # Stale/superseded attempt MUST NOT alter canonical status.json or overwrite outputs!
        print(f"[!] [OwnershipLost] إيقاف المحاولة القديمة {att_id or ''} للفحص {scan_id} دون الكتابة على النتائج المعتمدة: {ole}", flush=True)
        cleanup_scan_containers(scan_id, attempt_id=att_id)
        raise

    except ScanSliceBudgetExceeded:
        # Clean checkpointed slice handover; preserve partial artifacts and do not mark failed
        print(f"[*] [AdaptiveSlice] التوقف عند نقطة حفظ مرحلية للجلسة {scan_id} لاستكمال الفحص في شريحة زمنية جديدة.", flush=True)
        cleanup_scan_containers(scan_id, attempt_id=att_id)
        if lease_manager is None or lease_manager.has_ownership():
            update_status(
                scan_id,
                status="running",
                stage="checkpoint_handoff",
                tool="none",
                tool_status=tool_statuses,
                log_message="⏸️ تم حفظ التقدم عند نقطة حفظ مرحلية وجدولة شريحة تنفيذية تالية لاستكمال الفحص التكيفي.",
                **_status_kw(),
            )
        raise

    except ScanCancelledException:
        print(f"[*] [STOPPED] تم إيقاف عملية الفحص للنطاق: {domain} بناءً على طلب المستخدم.\n", flush=True)
        cleanup_scan_containers(scan_id, attempt_id=att_id)
        tool_statuses["cancellation"] = "cancelled"
        if lease_manager is None or lease_manager.has_ownership():
            update_status(
                scan_id,
                status="stopped",
                stage="stopped",
                tool="none",
                progress=100,
                is_completed=True,
                tool_status=tool_statuses,
                log_message="🛑 تم إيقاف عملية الفحص بنجاح بناءً على طلب المستخدم.",
                extra_fields={"cancellation_reason": "user_requested"},
                **_status_kw(),
            )
        return {
            "status": "stopped",
            "cancelled": True,
            "attempt_id": att_id,
            "fencing_token": f_tok,
            "tool_statuses": dict(tool_statuses),
        }

    except (ScanStalledError, _CelerySoftTimeout) as timeout_exc:
        cleanup_scan_containers(scan_id, attempt_id=att_id)
        is_stall = isinstance(timeout_exc, ScanStalledError)
        # On Celery SoftTimeLimitExceeded, convert to bounded slice continuation if eligible & healthy
        if (
            not is_stall
            and isinstance(budget_plan, dict)
            and bool(budget_plan.get("can_continue"))
            and made_progress
            and not is_scan_cancelled(scan_id)
            and (lease_manager is None or lease_manager.has_ownership())
        ):
            print(f"[*] [SoftTimeoutHandoff] انتهاء زمن الشريحة الناعم للجلسة {scan_id}؛ حفظ التقدم وإرسال شريحة استكمال.", flush=True)
            update_status(
                scan_id,
                status="running",
                stage="checkpoint_handoff",
                tool="none",
                tool_status=tool_statuses,
                log_message="⏸️ انتهى الحد الزمني الناعم للشريحة؛ تم حفظ نقاط الحفظ لاستكمال الفحص.",
                **_status_kw(),
            )
            raise ScanSliceBudgetExceeded(f"soft_time_limit_checkpoint_handoff: {timeout_exc}")

        reason_code = "stall_detected" if is_stall else "soft_time_limit_exceeded"
        print(f"[!] [TimedOut:{reason_code}] توقف الفحص {scan_id}: {timeout_exc}", flush=True)
        tool_statuses["timeout"] = reason_code
        if lease_manager is None or lease_manager.has_ownership():
            package_session_evidence_and_metadata(
                session_dir=session_dir,
                scan_id=scan_id,
                domain=domain,
                final_status="timed_out",
                tool_statuses=tool_statuses,
                scan_profile=scan_profile,
                attempt_id=att_id,
                fencing_token=f_tok,
                write_canonical=(attempt_context is None),
                package_raw_evidence=False,
            )
            update_status(
                scan_id,
                status="timed_out",
                stage="timed_out",
                tool="none",
                progress=100,
                is_completed=True,
                has_error=True,
                error=str(timeout_exc),
                tool_status=tool_statuses,
                extra_fields={"timeout_reason": reason_code},
                **_status_kw(),
            )
        raise

    except Exception as e:
        cleanup_scan_containers(scan_id, attempt_id=att_id)
        tool_statuses["pipeline_error"] = "failed"
        has_prior = any(phase_completed.values()) or any(
            v in ("success", "empty") for v in tool_statuses.values()
        )
        terminal_status = "partial" if has_prior else "failed"
        if lease_manager is None or lease_manager.has_ownership():
            package_session_evidence_and_metadata(
                session_dir=session_dir,
                scan_id=scan_id,
                domain=domain,
                final_status=terminal_status,
                tool_statuses=tool_statuses,
                scan_profile=scan_profile,
                attempt_id=att_id,
                fencing_token=f_tok,
                write_canonical=(attempt_context is None),
                package_raw_evidence=False,
            )
            update_status(
                scan_id,
                status=terminal_status,
                stage=terminal_status,
                progress=100,
                is_completed=True,
                has_error=True,
                error=f"حدث استثناء غير متوقع أثناء تشغيل خط الفحص: {str(e)}",
                tool_status=tool_statuses,
                **_status_kw(),
            )
        return {
            "status": terminal_status,
            "error": str(e),
            "attempt_id": att_id,
            "fencing_token": f_tok,
            "tool_statuses": dict(tool_statuses),
        }
    finally:
        if attempt_context is not None or lease_manager is not None:
            clear_active_execution_context()
