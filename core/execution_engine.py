import os
import json
import time
import uuid
import inspect
from datetime import datetime
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlparse

from core.session import get_session_dir, get_status, update_status, get_session_execution_context
from core.target_validator import (
    TargetErrorCode,
    TargetValidationError,
    evaluate_target_policy,
    normalize_origin_value,
    parse_and_normalize_target,
    redact_target_string,
    validate_target_decision,
)
from core.runner import ScanCancelledException, cleanup_scan_containers, run_docker_tool
from core.stage1_discovery import run_subfinder, run_naabu
from core.stage2_web_probing import run_httpx, run_kiterunner_or_api_probing, _resolve_kiterunner_docker_image
from core.stage3_vulnerabilities import (
    prepare_nuclei_targets,
    run_nuclei,
    run_wapiti_dast,
    unify_and_save_vulnerabilities,
)
from core.scope_classifier import load_scoped_urls
from database import SessionLocal
from core.db_service import ingest_scan_from_directory, complete_scan_session

# ---------------------------------------------------------------------------
# Scope Guard — Nuclei Takeover Helper
# ---------------------------------------------------------------------------
_NUCLEI_TAKEOVER_IMAGE = (
    "projectdiscovery/nuclei:v3.11.1"
    "@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
)

def _run_nuclei_takeover_check(
    session_dir: str,
    scan_id: Optional[str],
    third_party_urls: List[str]
) -> Tuple[bool, List[Dict[str, Any]]]:
    """
    Lightweight Nuclei Takeover-only check for third-party / external-redirect assets.
    Uses passive single-GET takeover templates via isolated Docker (DooD) through
    `run_docker_tool` with proper volume translation and matching host/container filenames.
    Keeps zero dependency on stage3_vulnerabilities internals (safe from teammate conflict).
    """
    if not third_party_urls:
        return True, []

    targets_filename = "nuclei_takeover_targets.txt"
    findings_filename = "nuclei_takeover_findings.jsonl"
    takeover_txt = os.path.join(session_dir, targets_filename)
    out_file = os.path.join(session_dir, findings_filename)

    # Remove any stale findings file from a previous run
    if os.path.exists(out_file):
        try:
            os.remove(out_file)
        except Exception:
            pass

    with open(takeover_txt, "w", encoding="utf-8") as fh:
        for u in third_party_urls:
            fh.write(f"{u}\n")

    container_input = f"/data/{targets_filename}"
    container_output = f"/data/{findings_filename}"

    # Resolve local takeover templates directory (prefer official if present, else runtime bundle)
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    official_tpl_dir = os.path.join(base_dir, "nuclei_templates_official")
    runtime_tpl_dir = os.path.join(base_dir, "nuclei_runtime_templates")

    extra_vols: Optional[List[Tuple[str, str]]] = None
    nuclei_args: List[str] = [
        "-l", container_input,
    ]

    if os.path.isdir(os.path.join(official_tpl_dir, "http", "takeovers")):
        extra_vols = [(official_tpl_dir, "/opt/nuclei-templates")]
        nuclei_args.extend(["-t", "/opt/nuclei-templates/http/takeovers", "-dut"])
    elif os.path.isdir(os.path.join(runtime_tpl_dir, "http", "takeovers")):
        extra_vols = [(runtime_tpl_dir, "/opt/nuclei-templates")]
        nuclei_args.extend(["-t", "/opt/nuclei-templates/http/takeovers", "-dut"])
    else:
        nuclei_args.extend(["-tags", "takeover"])

    nuclei_args.extend([
        "-severity", "critical,high,medium",
        "-jsonl",
        "-o", container_output,
        "-timeout", "5",
        "-retries", "0",
        "-duc",
        "-silent",
        "-nc",
    ])

    findings: List[Dict[str, Any]] = []
    try:
        ok, output = run_docker_tool(
            image=_NUCLEI_TAKEOVER_IMAGE,
            args=nuclei_args,
            volume_dir=session_dir,
            timeout=300,
            container_mount="/data",
            extra_volumes=extra_vols,
            scan_id=scan_id,
        )
        if os.path.exists(out_file):
            with open(out_file, "r", encoding="utf-8", errors="replace") as rf:
                for line in rf:
                    line = line.strip()
                    if line:
                        try:
                            rec = json.loads(line)
                            info = rec.get("info") if isinstance(rec.get("info"), dict) else {}
                            tid = rec.get("template-id") or rec.get("id") or "nuclei-takeover"
                            title = info.get("name") or rec.get("title") or tid
                            sev = str(info.get("severity") or rec.get("severity") or "HIGH").upper()
                            matched_url = rec.get("matched-at") or rec.get("host") or rec.get("url") or ""
                            normalized_rec = {
                                "id": tid,
                                "template_id": tid,
                                "title": title,
                                "severity": sev,
                                "url": matched_url,
                                "description": info.get("description") or rec.get("description") or f"Potential subdomain takeover detected ({title}).",
                                "remediation": info.get("remediation") or rec.get("remediation") or "Remove dangling DNS CNAME/A records pointing to unclaimed third-party services.",
                                "category": "Subdomain Takeover",
                                "coverage_family": "subdomain_takeover",
                                "source": "Nuclei Engine (Takeover)",
                                "sources": ["nuclei"],
                                "tags": info.get("tags") or ["takeover"],
                                "evidence": [matched_url] if matched_url else [],
                            }
                            findings.append(normalized_rec)
                        except Exception:
                            pass
        if not ok and output:
            print(f"[Scope Guard] [!] Nuclei Takeover execution warning: {output.strip()[:200]}", flush=True)
        print(
            f"[Scope Guard] [+] Nuclei Takeover: found {len(findings)} potential finding(s) on external assets.",
            flush=True
        )
        return ok, findings
    except Exception as exc:
        print(f"[Scope Guard] [!] Nuclei Takeover failed: {exc}", flush=True)
        return False, []

# ---------------------------------------------------------------------------
# 1. Pipeline Stages Execution (المراحل الثلاث لخط الفحص)
# ---------------------------------------------------------------------------

def _invoke_with_supported_kwargs(func, *args, **kwargs):
    """Invoke `func(*args, ...)` passing only kwargs accepted by its signature (safe for test mocks)."""
    try:
        sig = inspect.signature(func)
        params = sig.parameters
        accepts_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        filtered = {
            k: v for k, v in kwargs.items()
            if (accepts_varkw or k in params) and v is not None
        }
    except Exception:
        filtered = {}
    return func(*args, **filtered)


def _assert_session_target_binding(session_dir: str, stat: Dict[str, Any], supplied_target: Optional[str]) -> Tuple[str, Any, Dict[str, Any]]:
    """
    Verify target binding against session `status.json` and enforce central target policy
    plus server-side lab isolation context at execution time.
    """
    bound_target = stat.get("target_domain")
    if supplied_target and bound_target:
        p_sup = parse_and_normalize_target(supplied_target)
        p_bnd = parse_and_normalize_target(bound_target)
        same_host = p_sup.normalized_host == p_bnd.normalized_host
        same_port = (p_sup.explicit_port is None) or (p_bnd.explicit_port is None) or (p_sup.explicit_port == p_bnd.explicit_port)
        if not (same_host and same_port):
            raise TargetValidationError(
                f"تم رفض تبديل الهدف داخل الجلسة: الهدف المطلوب '{redact_target_string(supplied_target)}' لا يطابق هدف الجلسة المعتمد '{redact_target_string(bound_target)}'.",
                status_code=403,
                code=TargetErrorCode.TARGET_OUT_OF_SCOPE,
                stage="session_target_binding",
            )

    effective_raw = bound_target or supplied_target
    if not effective_raw:
        raise ValueError("Target domain for scan session not found.")

    decision = validate_target_decision(
        effective_raw,
        check_dns=False,
        verify_lab_network=True,
    )
    exec_ctx = get_session_execution_context(session_dir)
    if decision.authorization.authorization_mode == "local_lab" and not exec_ctx.get("network_mode"):
        # Re-hydrate network_mode from freshly validated server policy if status.json pre-dated target_spec
        exec_ctx["authorization_mode"] = "local_lab"
        exec_ctx["network_mode"] = decision.lab_network_name
        exec_ctx["authorized_ports"] = list(decision.authorization.authorized_ports)
        exec_ctx["authorized_hosts"] = list(decision.authorization.authorized_hosts)
    return effective_raw, decision, exec_ctx


def run_stage1_pipeline(scan_id: str, domain: Optional[str] = None) -> Dict[str, Any]:
    """
    Executes Stage 1 (Discovery & Port Scanning): Subfinder -> Naabu.
    Reads/writes from session directory and ingests findings to Database.
    """
    session_dir = get_session_dir(scan_id)
    stat = get_status(scan_id) or {}
    if not (domain or stat.get("target_domain")):
        raise ValueError(f"Target domain for scan_id '{scan_id}' not found.")

    target_domain, decision, exec_ctx = _assert_session_target_binding(session_dir, stat, domain)
    clean_domain = decision.effective_host
    is_local_lab = decision.authorization.authorization_mode == "local_lab"

    update_status(
        scan_id,
        status="running",
        stage="phase1_discovery",
        progress=10,
        log_message=f"تشغيل المرحلة الأولى (Subfinder + Naabu) للنطاق: {clean_domain}"
    )

    # 1. Subfinder
    sub_input = target_domain if (is_local_lab or decision.parsed.target_kind != "domain") else clean_domain
    ok_sub, subdomains = run_subfinder(sub_input, session_dir, scan_id)

    # ── Post-Subfinder Passive WAF/CDN Detection & Origin Exposure Discovery ──────────
    waf_file = os.path.join(session_dir, "waf_bypass.json")
    waf_result: Optional[Dict[str, Any]] = None
    if (not is_local_lab) and decision.parsed.target_kind == "domain":
        if os.path.exists(waf_file):
            try:
                with open(waf_file, "r", encoding="utf-8") as wf:
                    waf_result = json.load(wf)
            except Exception:
                waf_result = None
        else:
            try:
                from core.origin_recon import run_origin_recon
                waf_result = _invoke_with_supported_kwargs(
                    run_origin_recon,
                    clean_domain,
                    additional_subdomains=subdomains,
                )
                with open(waf_file, "w", encoding="utf-8") as wf:
                    json.dump(waf_result, wf, ensure_ascii=False, indent=2)
            except Exception as ex:
                print(f"[!] Warning: Origin recon error after Subfinder: {ex}", flush=True)

    # 2. Naabu (root + Subfinder subdomains + newly uncovered direct in-scope subdomains)
    naabu_targets: List[str] = [clean_domain]
    seen_naabu = {clean_domain.lower()}
    for s in subdomains:
        s_low = str(s).strip().lower()
        if s_low and s_low not in seen_naabu:
            seen_naabu.add(s_low)
            naabu_targets.append(s)

    if isinstance(waf_result, dict) and isinstance(waf_result.get("discovered_direct_subdomains"), list):
        from core.stage1_discovery import normalize_and_validate_subdomain
        for cand_sub in waf_result["discovered_direct_subdomains"]:
            if not isinstance(cand_sub, str):
                continue
            norm_sub = normalize_and_validate_subdomain(cand_sub, clean_domain)
            if norm_sub and norm_sub.lower() not in seen_naabu:
                seen_naabu.add(norm_sub.lower())
                naabu_targets.append(norm_sub)
    target_ports_list: Optional[List[int]] = None
    if decision.effective_port:
        target_ports_list = [int(decision.effective_port)]
    elif exec_ctx.get("authorized_ports"):
        target_ports_list = [int(p) for p in exec_ctx["authorized_ports"]]
    target_ports_str = ",".join(str(p) for p in target_ports_list) if target_ports_list else None

    ok_ports, open_ports = _invoke_with_supported_kwargs(
        run_naabu,
        naabu_targets,
        session_dir,
        scan_id,
        scan_profile="comprehensive",
        target_ports=target_ports_str,
        network_mode=exec_ctx.get("network_mode"),
    )

    # Ingest to DB
    try:
        with SessionLocal() as db:
            ingest_scan_from_directory(db, scan_id, domain=target_domain)
    except Exception as e:
        print(f"[!] Warning: DB ingestion error after stage 1: {e}", flush=True)

    update_status(
        scan_id,
        status="running",
        stage="phase1_completed",
        progress=35,
        log_message=f"اكتملت المرحلة الأولى: {len(subdomains)} نطاق فرعي، و {len(open_ports)} منفذ مفتوح."
    )

    return {
        "status": "success",
        "scan_id": scan_id,
        "stage": "stage1_discovery",
        "target_domain": target_domain,
        "subdomains_count": len(subdomains),
        "subdomains": subdomains,
        "open_ports_count": len(open_ports),
        "open_ports": open_ports
    }


def run_stage2_pipeline(scan_id: str) -> Dict[str, Any]:
    """
    Executes Stage 2 (Web & API Probing): HTTPX -> Kiterunner.
    Uses discovered ports/hosts from session directory.
    """
    session_dir = get_session_dir(scan_id)
    stat = get_status(scan_id) or {}
    target_domain = stat.get("target_domain", "unknown")
    get_session_execution_context(session_dir)
    if target_domain and target_domain != "unknown":
        validate_target_decision(target_domain, check_dns=False, verify_lab_network=True)
    get_session_execution_context(session_dir)
    if target_domain and target_domain != "unknown":
        validate_target_decision(target_domain, check_dns=False, verify_lab_network=True)

    update_status(
        scan_id,
        status="running",
        stage="phase2_web_probing",
        progress=40,
        log_message="تشغيل المرحلة الثانية (HTTPX + Kiterunner) لفحص خدمات الويب وواجهات برمجة التطبيقات..."
    )

    # 1. HTTPX
    ok_http, web_targets, active_urls = run_httpx(session_dir, scan_id)

    # 2. Kiterunner
    api_endpoints = []
    if active_urls:
        ok_api, api_endpoints = run_kiterunner_or_api_probing(active_urls, session_dir, scan_id)

    # Ingest to DB
    try:
        with SessionLocal() as db:
            ingest_scan_from_directory(db, scan_id, domain=target_domain)
    except Exception as e:
        print(f"[!] Warning: DB ingestion error after stage 2: {e}", flush=True)

    update_status(
        scan_id,
        status="running",
        stage="phase2_completed",
        progress=65,
        log_message=f"اكتملت المرحلة الثانية: {len(active_urls)} خدمة ويب نشطة، و {len(api_endpoints)} مسار API."
    )

    return {
        "status": "success",
        "scan_id": scan_id,
        "stage": "stage2_web_probing",
        "active_urls_count": len(active_urls),
        "active_urls": active_urls,
        "api_endpoints_count": len(api_endpoints),
        "api_endpoints": api_endpoints
    }


def run_stage3_pipeline(scan_id: str, scan_profile: str = "comprehensive") -> Dict[str, Any]:
    """
    Executes Stage 3 (Vulnerability Assessment): Comprehensive Nuclei + Complementary Wapiti (DAST).
    Applies Scope Guard: third-party assets are excluded from all security scanning.
    Unifies findings and updates database under the unified comprehensive sequential policy.
    """
    from core.security_scan_planner import normalize_sequential_scan_policy
    scan_profile = normalize_sequential_scan_policy(scan_profile)
    session_dir = get_session_dir(scan_id)
    stat = get_status(scan_id) or {}
    target_domain = stat.get("target_domain", "unknown")
    get_session_execution_context(session_dir)
    if target_domain and target_domain != "unknown":
        validate_target_decision(target_domain, check_dns=False, verify_lab_network=True)

    update_status(
        scan_id,
        status="running",
        stage="phase3_vulnerabilities",
        progress=70,
        log_message="تشغيل المرحلة الثالثة (Wapiti DAST -> Unified DAST Input Inventory -> Nuclei) لفحص الثغرات الأمنية..."
    )

    # ── Scope Guard: تقسيم الأصول حسب نطاق الفحص ───────────────────────────
    scoped = load_scoped_urls(session_dir)
    in_scope_urls    = scoped["in_scope_urls"]
    third_party_urls = scoped["third_party_urls"]
    excluded_count   = scoped["excluded_count"]

    if excluded_count > 0:
        print(
            f"[Scope Guard] Excluded {excluded_count} third-party asset(s) from all security checks (Zero-Touch policy).",
            flush=True
        )

    # ── 1. Wapiti DAST — على الأصول الداخلية فقط (قبل Nuclei لإغناء Unified DAST Input Inventory) ──
    wapiti_findings: List[Dict[str, Any]] = []
    ok_wap = True

    if in_scope_urls:
        try:
            try:
                ok_wap, wapiti_findings = run_wapiti_dast(session_dir, scan_id, in_scope_urls, profile=scan_profile)
            except TypeError:
                ok_wap, wapiti_findings = run_wapiti_dast(session_dir, scan_id, in_scope_urls)
        except ScanCancelledException:
            cleanup_scan_containers(scan_id)
            raise
        except Exception as wap_err:
            print(f"[!] Could not complete Wapiti DAST ({wap_err}); continuing to Unified DAST Input Inventory and Nuclei.", flush=True)
            ok_wap = False
            wapiti_findings = []
            w_meta_fallback = os.path.join(session_dir, "wapiti_metadata.json")
            if not os.path.isfile(w_meta_fallback):
                try:
                    with open(w_meta_fallback, "w", encoding="utf-8") as wmf:
                        json.dump({"tool": "wapiti", "status": "failed", "error": str(wap_err)[:240]}, wmf, ensure_ascii=False, indent=2)
                except Exception:
                    pass
    else:
        print("[Scope Guard] [!] No in-scope assets found - skipping Wapiti DAST.", flush=True)

    # ── 2. أصول الطرف الثالث — مستبعدة كلياً من أي فحص شبكي (Zero-Touch Policy) ─────
    takeover_findings: List[Dict[str, Any]] = []

    if third_party_urls:
        print(
            f"[Scope Guard] Excluded {len(third_party_urls)} third-party asset(s) from security scanning (classification and inventory only).",
            flush=True
        )

    # ── 3. Nuclei — فحص CVE/OWASP/DAST الشامل على الأصول الداخلية ومدخلات Unified DAST Inventory ──
    nuclei_findings: List[Dict[str, Any]] = []
    ok_nuc = True

    if in_scope_urls:
        all_targets = prepare_nuclei_targets(session_dir)
        in_scope_origins = set()
        for u in in_scope_urls:
            origin = normalize_origin_value(u, default_scheme="https")
            if origin:
                in_scope_origins.add(origin.rstrip("/"))
        filtered_targets = [t for t in all_targets if any(t.startswith(o) or o.startswith(t) for o in in_scope_origins)]
        if not filtered_targets:
            filtered_targets = all_targets
        nuclei_txt = os.path.join(session_dir, "nuclei_targets.txt")
        with open(nuclei_txt, "w", encoding="utf-8") as fh:
            for t in filtered_targets:
                fh.write(f"{t}\n")
        if filtered_targets:
            use_comp_nuclei = (
                os.getenv("YEMENSCAN_USE_COMPREHENSIVE_NUCLEI_PLANNER", "true")
                .strip()
                .lower()
                not in ("0", "false", "no", "off")
            )
            try:
                ok_nuc, nuclei_findings = run_nuclei(
                    session_dir,
                    scan_id,
                    scan_profile=scan_profile,
                    use_comprehensive_planner=use_comp_nuclei,
                )
            except TypeError:
                ok_nuc, nuclei_findings = run_nuclei(session_dir, scan_id)
            except ScanCancelledException:
                cleanup_scan_containers(scan_id)
                raise
    else:
        print("[Scope Guard] [!] No in-scope assets found - skipping Nuclei CVE scan.", flush=True)

    # ── 4. توحيد النتائج وحفظها ──────────────────────────────────────────────
    unify_and_save_vulnerabilities(session_dir, scan_id, nuclei_findings, wapiti_findings)

    stage3_status = "completed"
    if in_scope_urls:
        if not ok_wap and not ok_nuc:
            stage3_status = "failed"
        elif not ok_wap or not ok_nuc:
            stage3_status = "partial"

    # Ingest to DB
    try:
        with SessionLocal() as db:
            ingest_scan_from_directory(db, scan_id, domain=target_domain, replace_existing_findings=True)
            complete_scan_session(db, scan_id, status=stage3_status)
    except Exception as e:
        print(f"[!] Warning: DB ingestion error after stage 3: {e}", flush=True)

    total_vulns = len(nuclei_findings) + len(wapiti_findings)
    update_status(
        scan_id,
        status=stage3_status,
        stage=stage3_status,
        progress=100,
        is_completed=True,
        has_error=(stage3_status != "completed"),
        log_message=(
            f"انتهت المرحلة الثالثة ({stage3_status}): {len(nuclei_findings)} ثغرة عبر Nuclei "
            f"و {len(wapiti_findings)} ثغرة عبر Wapiti. "
            f"تم استبعاد {excluded_count} أصل تابع لطرف ثالث من كافة الفحوصات."
        )
    )

    return {
        "status": "success" if stage3_status == "completed" else stage3_status,
        "scan_id": scan_id,
        "stage": "stage3_vulnerabilities",
        "nuclei_findings_count": len(nuclei_findings),
        "nuclei_takeover_count": len(takeover_findings),
        "wapiti_findings_count": len(wapiti_findings),
        "total_vulnerabilities": total_vulns,
        "scope_guard": {
            "in_scope_count": scoped["in_scope_count"],
            "third_party_count": scoped["third_party_count"],
            "excluded_from_dast": excluded_count,
        }
    }


# ---------------------------------------------------------------------------
# 2. Pipeline In-Session Tool Execution (تشغيل أداة محددة داخل جلسة الفحص)
# ---------------------------------------------------------------------------

def _validate_session_override_items(
    items: List[Any],
    session_dir: str,
    bound_domain: Optional[str],
    exec_ctx: Dict[str, Any],
) -> List[str]:
    """
    Validate user/caller-supplied `targets` or `urls` overrides passed to `run_tool_in_session`
    against central target policy AND the scan session's bound domain / discovered subdomains.
    """
    allowed_hosts: set[str] = set()
    if bound_domain:
        try:
            allowed_hosts.add(parse_and_normalize_target(bound_domain).normalized_host)
        except Exception:
            pass
    for ah in exec_ctx.get("authorized_hosts") or []:
        if ah:
            allowed_hosts.add(str(ah).strip().lower().rstrip("."))
    sub_file = os.path.join(session_dir, "subdomains.txt")
    if os.path.isfile(sub_file):
        try:
            with open(sub_file, "r", encoding="utf-8", errors="replace") as sf:
                for line in sf:
                    s = line.strip().lower().rstrip(".")
                    if s:
                        allowed_hosts.add(s)
        except Exception:
            pass

    allowed_ports = {int(p) for p in (exec_ctx.get("authorized_ports") or []) if p}
    validated: List[str] = []
    for raw in items:
        s = str(raw or "").strip()
        if not s:
            continue
        decision = evaluate_target_policy(s, check_dns=False, verify_lab_network=True)
        host = decision.parsed.normalized_host
        host_ok = (host in allowed_hosts) or any(host.endswith("." + ah) for ah in allowed_hosts if ah)
        if allowed_hosts and not host_ok:
            raise TargetValidationError(
                f"العنصر '{redact_target_string(s)}' خارج نطاق هدف الجلسة المعتمد.",
                status_code=403,
                code=TargetErrorCode.TARGET_OUT_OF_SCOPE,
                stage="session_tool_override",
            )
        if allowed_ports and decision.effective_port and decision.effective_port not in allowed_ports:
            raise TargetValidationError(
                f"المنفذ '{decision.effective_port}' في '{redact_target_string(s)}' غير مصرح به في الجلسة.",
                status_code=403,
                code=TargetErrorCode.LABORATORY_PORT_NOT_AUTHORIZED,
                stage="session_tool_override",
            )
        validated.append(s)
    return validated


def _resolve_kiterunner_task_status(ok: bool, meta: Dict[str, Any]) -> str:
    """Propagates Kiterunner partial/cancelled/failed states cleanly without masking partial runs as success."""
    kr_exec_st = str((meta or {}).get("execution_status") or "").strip().lower()
    if not ok or kr_exec_st in ("failed", "timed_out"):
        return "failed"
    if kr_exec_st in ("partial", "cancelled"):
        return kr_exec_st
    return "success"


def run_tool_in_session(scan_id: str, tool_name: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Runs a single tool inside an active or existing scan session directory.
    Tool choices: 'subfinder', 'naabu', 'httpx', 'kiterunner', 'nuclei', 'wapiti'.
    """
    tool_lower = tool_name.strip().lower()
    session_dir = get_session_dir(scan_id)
    stat = get_status(scan_id) or {}
    domain = stat.get("target_domain")

    if not os.path.exists(session_dir):
        raise FileNotFoundError(f"Session directory for scan_id '{scan_id}' not found.")

    exec_ctx = get_session_execution_context(session_dir)
    if domain:
        decision_bound = validate_target_decision(domain, check_dns=False, verify_lab_network=True)
        if decision_bound.authorization.authorization_mode == "local_lab" and not exec_ctx.get("network_mode"):
            exec_ctx["network_mode"] = decision_bound.lab_network_name
            exec_ctx["authorized_ports"] = list(decision_bound.authorization.authorized_ports)
            exec_ctx["authorized_hosts"] = list(decision_bound.authorization.authorized_hosts)

    options = options or {}

    if tool_lower == "subfinder":
        if not domain:
            raise ValueError("Target domain is required for subfinder.")
        ok, subdomains = run_subfinder(domain, session_dir, scan_id)
        return {"tool": "subfinder", "status": "success" if ok else "failed", "subdomains": subdomains, "count": len(subdomains)}

    elif tool_lower == "naabu":
        targets = options.get("targets")
        if targets:
            targets = _validate_session_override_items(list(targets), session_dir, domain, exec_ctx)
        if not targets:
            sub_file = os.path.join(session_dir, "subdomains.txt")
            if os.path.exists(sub_file):
                with open(sub_file, "r", encoding="utf-8") as f:
                    targets = [line.strip() for line in f if line.strip()]
            if not targets and domain:
                targets = [parse_and_normalize_target(domain).normalized_host]
        target_ports_list: Optional[List[int]] = None
        if exec_ctx.get("explicit_port"):
            target_ports_list = [int(exec_ctx["explicit_port"])]
        elif exec_ctx.get("authorized_ports"):
            target_ports_list = [int(p) for p in exec_ctx["authorized_ports"]]
        target_ports_str = ",".join(str(p) for p in target_ports_list) if target_ports_list else None
        ok, open_ports = _invoke_with_supported_kwargs(
            run_naabu,
            targets or ([parse_and_normalize_target(domain).normalized_host] if domain else []),
            session_dir,
            scan_id,
            scan_profile="comprehensive",
            target_ports=target_ports_str,
            network_mode=exec_ctx.get("network_mode"),
        )
        return {"tool": "naabu", "status": "success" if ok else "failed", "open_ports": open_ports, "count": len(open_ports)}

    elif tool_lower == "httpx":
        ok, web_targets, active_urls = run_httpx(session_dir, scan_id)
        return {"tool": "httpx", "status": "success" if ok else "failed", "active_urls": active_urls, "count": len(active_urls)}

    elif tool_lower == "kiterunner":
        active_urls = options.get("urls")
        if active_urls:
            active_urls = _validate_session_override_items(list(active_urls), session_dir, domain, exec_ctx)
        if not active_urls:
            # ── Scope Guard: استخدم الأصول الداخلية فقط ──
            scoped = load_scoped_urls(session_dir)
            active_urls = scoped["in_scope_urls"]
            if scoped["excluded_count"] > 0:
                print(
                    f"[Scope Guard] Kiterunner: excluded {scoped['excluded_count']} "
                    f"third-party asset(s) - scanning {scoped['in_scope_count']} in-scope asset(s) only.",
                    flush=True
                )
        if not active_urls:
            return {"tool": "kiterunner", "status": "skipped", "message": "No active URLs found to probe APIs.", "count": 0}
        ok, api_endpoints = run_kiterunner_or_api_probing(active_urls, session_dir, scan_id)
        kr_meta = {}
        kr_meta_file = os.path.join(session_dir, "kiterunner_metadata.json")
        if os.path.exists(kr_meta_file):
            try:
                with open(kr_meta_file, "r", encoding="utf-8") as mf:
                    kr_meta = json.load(mf)
            except Exception:
                pass
        kr_status = _resolve_kiterunner_task_status(ok, kr_meta)
        return {
            "tool": "kiterunner",
            "status": kr_status,
            "partial_execution": bool(kr_meta.get("partial_execution")),
            "execution_status": kr_meta.get("execution_status"),
            "coverage_complete": kr_meta.get("coverage_complete", False),
            "asset_coverage_status": kr_meta.get("asset_coverage_status"),
            "verification_status": kr_meta.get("verification_status"),
            "docker_image": kr_meta.get("docker_image") or _resolve_kiterunner_docker_image(),
            "build_verification_status": kr_meta.get("build_verification_status"),
            "verified_image_patches": kr_meta.get("verified_image_patches", []),
            "request_accounting": kr_meta.get("request_accounting", {}),
            "execution_accounting": kr_meta.get("execution_accounting", {}),
            "strategy_mode": kr_meta.get("strategy_mode"),
            "base_coverage_complete": kr_meta.get("base_coverage_complete"),
            "extended_coverage_complete": kr_meta.get("extended_coverage_complete"),
            "coverage_extension": kr_meta.get("coverage_extension"),
            "budget_summary": kr_meta.get("budget_summary"),
            "batch_execution": kr_meta.get("batch_execution"),
            "pass_summary": kr_meta.get("pass_summary"),
            "api_endpoints": api_endpoints,
            "count": len(api_endpoints),
        }

    elif tool_lower == "nuclei":
        # ── Scope Guard: فحص الأصول الداخلية فقط واستبعاد أصول الأطراف الثالثة كلياً ──
        scoped = load_scoped_urls(session_dir)
        in_scope_urls    = scoped["in_scope_urls"]
        third_party_urls = scoped["third_party_urls"]
        if scoped["excluded_count"] > 0:
            print(
                f"[Scope Guard] Nuclei: excluded {scoped['excluded_count']} third-party asset(s) from scan (Zero-Touch policy).",
                flush=True
            )

        all_findings: List[Dict[str, Any]] = []
        ok_nuc = True
        # فحص CVE/OWASP على الأصول الداخلية فقط
        if in_scope_urls:
            prepare_nuclei_targets(session_dir)
            ok_nuc, cve_findings = run_nuclei(session_dir, scan_id)
            all_findings.extend(cve_findings)

        return {
            "tool": "nuclei",
            "status": "success" if ok_nuc else "failed",
            "findings": all_findings,
            "count": len(all_findings),
            "scope_guard": {
                "in_scope_count": scoped["in_scope_count"],
                "third_party_count": scoped["third_party_count"],
                "excluded_count": scoped["excluded_count"],
            }
        }

    elif tool_lower == "wapiti":
        active_urls = options.get("urls")
        if active_urls:
            active_urls = _validate_session_override_items(list(active_urls), session_dir, domain, exec_ctx)
        if not active_urls:
            # ── Scope Guard: استخدم الأصول الداخلية فقط ──
            scoped = load_scoped_urls(session_dir)
            active_urls = scoped["in_scope_urls"]
            if scoped["excluded_count"] > 0:
                print(
                    f"[Scope Guard] Wapiti: excluded {scoped['excluded_count']} "
                    f"third-party asset(s) - DAST on {scoped['in_scope_count']} in-scope asset(s) only.",
                    flush=True
                )
        if not active_urls:
            return {"tool": "wapiti", "status": "skipped", "message": "No active URLs found for Wapiti DAST.", "count": 0}
        try:
            ok, findings = run_wapiti_dast(session_dir, scan_id, active_urls, profile="comprehensive")
        except TypeError:
            ok, findings = run_wapiti_dast(session_dir, scan_id, active_urls)
        return {"tool": "wapiti", "status": "success" if ok else "failed", "findings": findings, "count": len(findings)}

    else:
        raise ValueError(f"Unknown tool name: {tool_name}. Choose from: subfinder, naabu, httpx, kiterunner, nuclei, wapiti")
