import os
import json
import time
import uuid
import inspect
from datetime import datetime
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlparse

from core.session import get_session_dir, get_status, update_status, get_session_execution_context, SCANS_DIR
from core.target_validator import (
    TargetErrorCode,
    TargetValidationError,
    evaluate_target_policy,
    normalize_origin_value,
    parse_and_normalize_target,
    redact_target_string,
    validate_target_decision,
)
from core.runner import ScanCancelledException, cleanup_scan_containers, is_docker_available, run_docker_tool, run_local_tool
from core.stage1_discovery import run_subfinder, run_naabu
from core.stage2_web_probing import run_httpx, run_kiterunner_or_api_probing, _resolve_kiterunner_docker_image
from core.nuclei_standalone import run_standalone_nuclei as _run_standalone_nuclei_backend
from core.stage3_vulnerabilities import (
    prepare_nuclei_targets,
    run_nuclei,
    run_wapiti_dast,
    unify_and_save_vulnerabilities,
    NUCLEI_DOCKER_IMAGE,
    WAPITI_DOCKER_IMAGE
)
from core.scope_classifier import load_scoped_urls
from database import SessionLocal
from core.db_service import ingest_scan_from_directory, complete_scan_session

STANDALONE_DIR = os.path.join(SCANS_DIR, "_standalone")
os.makedirs(STANDALONE_DIR, exist_ok=True)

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
            print(f"[Scope Guard] ⚠️ Nuclei Takeover تنبيه تشغيل: {output.strip()[:200]}", flush=True)
        print(
            f"[Scope Guard] ✅ Nuclei Takeover: وجد {len(findings)} ثغرة محتملة في الأصول الخارجية.",
            flush=True
        )
        return ok, findings
    except Exception as exc:
        print(f"[Scope Guard] ⚠️ Nuclei Takeover فشل: {exc}", flush=True)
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
                f"تم رفض تبديل الهدف داخل الجلسة: الهدف المطلوب '{supplied_target}' لا يطابق هدف الجلسة المعتمد '{bound_target}'.",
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

    # ── Stage 0: WAF Detection & Scope-Guarded Origin IP Discovery ──────────
    waf_file = os.path.join(session_dir, "waf_bypass.json")
    if (not is_local_lab) and decision.parsed.target_kind == "domain" and (not os.path.exists(waf_file)):
        try:
            from core.origin_recon import run_origin_recon
            waf_result = run_origin_recon(clean_domain)
            with open(waf_file, "w", encoding="utf-8") as wf:
                json.dump(waf_result, wf, ensure_ascii=False, indent=2)
        except Exception as ex:
            print(f"[!] Warning: Origin recon error in Stage 0: {ex}", flush=True)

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

    # 2. Naabu
    naabu_targets = [clean_domain] + [s for s in subdomains if s.lower() != clean_domain.lower()]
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
            f"[Scope Guard] 🛡️ استبعاد كامل: تم استبعاد {excluded_count} أصل تابع لطرف ثالث من كافة الفحوصات الأمنية (سياسة Zero-Touch).",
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
            print(f"[!] تعذر إكمال Wapiti DAST ({wap_err})؛ المتابعة نحو Unified DAST Input Inventory وNuclei دون توقف.", flush=True)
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
        print("[Scope Guard] ⚠️ لا توجد أصول داخلية — تخطي فحص Wapiti DAST.", flush=True)

    # ── 2. أصول الطرف الثالث — مستبعدة كلياً من أي فحص شبكي (Zero-Touch Policy) ─────
    takeover_findings: List[Dict[str, Any]] = []

    if third_party_urls:
        print(
            f"[Scope Guard] 🛡️ استبعاد كامل: تم استبعاد {len(third_party_urls)} أصل تابع لطرف ثالث من الفحص الأمني (اكتفاء بالتصنيف وجرد الأصول).",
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
        print("[Scope Guard] ⚠️ لا توجد أصول داخلية — تخطي فحص Nuclei CVE.", flush=True)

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
                f"العنصر '{s}' خارج نطاق هدف الجلسة المعتمد.",
                status_code=403,
                code=TargetErrorCode.TARGET_OUT_OF_SCOPE,
                stage="session_tool_override",
            )
        if allowed_ports and decision.effective_port and decision.effective_port not in allowed_ports:
            raise TargetValidationError(
                f"المنفذ '{decision.effective_port}' في '{s}' غير مصرح به في الجلسة.",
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
                    f"[Scope Guard] Kiterunner: استبعاد {scoped['excluded_count']} "
                    f"أصل تابع لطرف ثالث — الفحص على {scoped['in_scope_count']} أصل داخلي فقط.",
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
                f"[Scope Guard] Nuclei: استبعاد {scoped['excluded_count']} أصل تابع لطرف ثالث من الفحص (سياسة Zero-Touch).",
                flush=True
            )

        all_findings: List[Dict[str, Any]] = []
        # فحص CVE/OWASP على الأصول الداخلية فقط
        if in_scope_urls:
            prepare_nuclei_targets(session_dir)
            ok_nuc, cve_findings = run_nuclei(session_dir, scan_id)
            all_findings.extend(cve_findings)

        return {
            "tool": "nuclei",
            "status": "success",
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
                    f"[Scope Guard] Wapiti: استبعاد {scoped['excluded_count']} "
                    f"أصل تابع لطرف ثالث — DAST على {scoped['in_scope_count']} أصل داخلي فقط.",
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


# ---------------------------------------------------------------------------
# 3. Independent Standalone Tool Execution (الفحص المستقل للأدوات)
# ---------------------------------------------------------------------------

def _parse_naabu_ports_option(ports_opt: Any, default_port: Optional[int] = None) -> Optional[List[int]]:
    """Parse standalone/pipeline `ports` option safely into validated integer ports."""
    parsed_ports: List[int] = []
    if ports_opt is not None:
        raw_items = ports_opt if isinstance(ports_opt, (list, tuple, set)) else str(ports_opt).split(",")
        for item in raw_items:
            s = str(item or "").strip()
            if not s:
                continue
            if "-" in s:
                parts = s.split("-", 1)
                if len(parts) == 2 and parts[0].strip().isdigit() and parts[1].strip().isdigit():
                    start_p, end_p = int(parts[0].strip()), int(parts[1].strip())
                    if start_p <= end_p and (end_p - start_p) <= 1024:
                        for p in range(start_p, end_p + 1):
                            if 1 <= p <= 65535 and p not in parsed_ports:
                                parsed_ports.append(p)
                        continue
            if not s.isdigit():
                raise ValueError(f"صيغة المنفذ غير صالحة لـ Naabu: '{s}'")
            p = int(s)
            if p < 1 or p > 65535:
                raise ValueError(f"رقم المنفذ خارج النطاق الصالح (1-65535): {p}")
            if p not in parsed_ports:
                parsed_ports.append(p)
    if default_port is not None and 1 <= int(default_port) <= 65535 and int(default_port) not in parsed_ports:
        parsed_ports.insert(0, int(default_port))
    return parsed_ports or None


def _status_from_validation_error(ve: TargetValidationError) -> str:
    """Classify validation/compatibility failure cleanly into `unsupported` vs `blocked`."""
    if ve.code in (
        TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
        TargetErrorCode.UNSUPPORTED_TARGET_SCHEME,
        TargetErrorCode.UNSUPPORTED_TARGET_TYPE,
    ):
        return "unsupported"
    return "blocked"


def run_standalone_subfinder(
    domain: str,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None
) -> Dict[str, Any]:
    """Runs Subfinder independently on a domain, returning discovered subdomains."""
    run_id = scan_id or f"subfinder_{uuid.uuid4().hex[:8]}"
    work_dir = session_dir or os.path.join(STANDALONE_DIR, run_id)
    os.makedirs(work_dir, exist_ok=True)
    safe_target = redact_target_string(domain)
    try:
        exec_ctx = get_session_execution_context(work_dir)
        parsed_t = parse_and_normalize_target(domain)
    except TargetValidationError as ve:
        return {
            "tool": "subfinder",
            "status": _status_from_validation_error(ve),
            "error_code": ve.code,
            "reason": ve.message,
            "scan_id": run_id,
            "target_domain": safe_target,
            "subdomains_count": 0,
            "subdomains": [],
        }

    if parsed_t.target_kind in ("ipv4", "ipv6", "localhost", "lab_host") or exec_ctx.get("authorization_mode") == "local_lab":
        return {
            "tool": "subfinder",
            "status": "not_applicable",
            "error_code": TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
            "reason": f"Subfinder applies only to public domain names (got target_kind={parsed_t.target_kind}).",
            "scan_id": run_id,
            "target_domain": safe_target,
            "subdomains_count": 0,
            "subdomains": [],
        }

    ok, subdomains = run_subfinder(domain, work_dir, run_id)
    return {
        "tool": "subfinder",
        "status": "success" if ok else "failed",
        "scan_id": run_id,
        "target_domain": safe_target,
        "subdomains_count": len(subdomains),
        "subdomains": subdomains
    }


def run_standalone_naabu(
    target: str,
    ports: Optional[str] = None,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None
) -> Dict[str, Any]:
    """Runs Naabu independently on a host or IP, returning open ports."""
    run_id = scan_id or f"naabu_{uuid.uuid4().hex[:8]}"
    work_dir = session_dir or os.path.join(STANDALONE_DIR, run_id)
    os.makedirs(work_dir, exist_ok=True)
    safe_target = redact_target_string(target)

    try:
        exec_ctx = get_session_execution_context(work_dir)
        parsed_t = parse_and_normalize_target(target)
        if parsed_t.target_kind == "ipv6":
            return {
                "tool": "naabu",
                "status": "unsupported",
                "error_code": TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
                "reason": f"أداة Naabu مقيدة حالياً بـ IPv4 (-iv 4) ولا تدعم IPv6 ({parsed_t.normalized_host}).",
                "scan_id": run_id,
                "target": safe_target,
                "open_ports_count": 0,
                "open_ports": [],
            }
        target_ports = _parse_naabu_ports_option(ports, default_port=parsed_t.explicit_port)
        if exec_ctx.get("authorized_ports"):
            allowed = [int(p) for p in exec_ctx["authorized_ports"]]
            target_ports = [p for p in target_ports if p in allowed] if target_ports else allowed
            if ports and not target_ports:
                raise TargetValidationError(
                    "المنافذ المطلوبة خارج منافذ الهدف المختبري المصرح بها.",
                    status_code=403,
                    code=TargetErrorCode.LABORATORY_PORT_NOT_AUTHORIZED,
                    stage="tool_adaptation",
                )
    except TargetValidationError as ve:
        return {
            "tool": "naabu",
            "status": _status_from_validation_error(ve),
            "error_code": ve.code,
            "reason": ve.message,
            "scan_id": run_id,
            "target": safe_target,
            "open_ports_count": 0,
            "open_ports": [],
        }

    target_ports_str = ",".join(str(int(p)) for p in target_ports) if target_ports else None
    ok, open_ports = _invoke_with_supported_kwargs(
        run_naabu,
        [parsed_t.normalized_host],
        work_dir,
        run_id,
        target_ports=target_ports_str,
        network_mode=exec_ctx.get("network_mode"),
    )
    return {
        "tool": "naabu",
        "status": "success" if ok else "failed",
        "scan_id": run_id,
        "target": safe_target,
        "open_ports_count": len(open_ports),
        "open_ports": open_ports
    }


def run_standalone_httpx(
    targets: List[str],
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None
) -> Dict[str, Any]:
    """Runs HTTPX independently on a list of URLs or hosts."""
    run_id = scan_id or f"httpx_{uuid.uuid4().hex[:8]}"
    work_dir = session_dir or os.path.join(STANDALONE_DIR, run_id)
    os.makedirs(work_dir, exist_ok=True)
    try:
        get_session_execution_context(work_dir)
    except TargetValidationError as ve:
        return {
            "tool": "httpx",
            "status": _status_from_validation_error(ve),
            "error_code": ve.code,
            "reason": ve.message,
            "scan_id": run_id,
            "total_active_urls": 0,
            "active_urls": [],
            "web_targets": [],
        }

    # Write normalized inputs to ports.txt (supporting host, host:port, and explicit scheme://host:port)
    ports_file = os.path.join(work_dir, "ports.txt")
    saw_ipv6_only = True
    written_count = 0
    with open(ports_file, "w", encoding="utf-8", newline="\n") as f:
        for t in targets:
            clean = str(t or "").strip()
            if not clean:
                continue
            try:
                p = parse_and_normalize_target(clean)
                if p.target_kind == "ipv6":
                    continue
                saw_ipv6_only = False
                written_count += 1
                if p.origin:
                    f.write(f"{p.origin}\n")
                elif p.explicit_port:
                    f.write(f"{p.url_host}:{p.explicit_port}\n")
                else:
                    f.write(f"{p.url_host}:80\n{p.url_host}:443\n")
            except Exception:
                saw_ipv6_only = False
                written_count += 1
                f.write(f"{clean}\n")

    if written_count == 0 and saw_ipv6_only and any(str(t or "").strip() for t in targets):
        return {
            "tool": "httpx",
            "status": "unsupported",
            "error_code": TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
            "reason": "HTTPX container execution does not currently support unverified IPv6 targets.",
            "scan_id": run_id,
            "total_active_urls": 0,
            "active_urls": [],
            "web_targets": [],
        }

    ok, web_targets, active_urls = run_httpx(work_dir, run_id)
    return {
        "tool": "httpx",
        "status": "success" if ok else "failed",
        "scan_id": run_id,
        "total_active_urls": len(active_urls),
        "active_urls": active_urls,
        "web_targets": web_targets
    }


def run_standalone_kiterunner(
    target_url: str,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None
) -> Dict[str, Any]:
    """Runs Kiterunner independently to discover API routes."""
    run_id = scan_id or f"kiterunner_{uuid.uuid4().hex[:8]}"
    work_dir = session_dir or os.path.join(STANDALONE_DIR, run_id)
    os.makedirs(work_dir, exist_ok=True)
    safe_target = redact_target_string(target_url)

    try:
        get_session_execution_context(work_dir)
        p = parse_and_normalize_target(target_url)
        if p.target_kind == "ipv6":
            return {
                "tool": "kiterunner",
                "status": "unsupported",
                "error_code": TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
                "reason": f"Kiterunner does not support IPv6 targets ({p.normalized_host}).",
                "scan_id": run_id,
                "target_url": safe_target,
                "total_api_endpoints": 0,
                "api_endpoints": [],
            }
    except TargetValidationError as ve:
        return {
            "tool": "kiterunner",
            "status": _status_from_validation_error(ve),
            "error_code": ve.code,
            "reason": ve.message,
            "scan_id": run_id,
            "target_url": safe_target,
            "total_api_endpoints": 0,
            "api_endpoints": [],
        }

    cleaned = p.origin or (f"https://{p.url_host}:{p.explicit_port}" if p.explicit_port else f"https://{p.url_host}")

    ok, api_endpoints = run_kiterunner_or_api_probing([cleaned], work_dir, run_id)

    meta_file = os.path.join(work_dir, "kiterunner_metadata.json")
    meta = {}
    if os.path.exists(meta_file):
        try:
            with open(meta_file, "r", encoding="utf-8") as f:
                meta = json.load(f)
        except Exception:
            pass

    kr_status = _resolve_kiterunner_task_status(ok, meta)

    return {
        "tool": "kiterunner",
        "status": kr_status,
        "partial_execution": bool(meta.get("partial_execution")),
        "execution_status": meta.get("execution_status"),
        "coverage_complete": meta.get("coverage_complete", False),
        "asset_coverage_status": meta.get("asset_coverage_status"),
        "verification_status": meta.get("verification_status"),
        "docker_image": meta.get("docker_image") or _resolve_kiterunner_docker_image(),
        "build_verification_status": meta.get("build_verification_status"),
        "verified_image_patches": meta.get("verified_image_patches", []),
        "request_accounting": meta.get("request_accounting", {}),
        "execution_accounting": meta.get("execution_accounting", {}),
        "strategy_mode": meta.get("strategy_mode"),
        "base_coverage_complete": meta.get("base_coverage_complete"),
        "extended_coverage_complete": meta.get("extended_coverage_complete"),
        "coverage_extension": meta.get("coverage_extension"),
        "budget_summary": meta.get("budget_summary"),
        "batch_execution": meta.get("batch_execution"),
        "pass_summary": meta.get("pass_summary"),
        "scan_id": run_id,
        "target_url": safe_target,
        "total_api_endpoints": len(api_endpoints),
        "api_endpoints": api_endpoints,
        "diagnostic_reason": meta.get("diagnostic_reason"),
        "raw_event_count": meta.get("raw_event_count", 0),
        "filter_stats": meta.get("filter_stats", {})
    }


def run_standalone_nuclei(
    target_url: str,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    tags: Optional[str] = None,
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None,
    options: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Runs Nuclei independently via frozen catalog bundle or legacy signature cleanly."""
    run_id = scan_id or f"nuclei_{uuid.uuid4().hex[:8]}"
    safe_target = redact_target_string(target_url)
    network_mode: Optional[str] = None

    try:
        if session_dir:
            exec_ctx = get_session_execution_context(session_dir)
            network_mode = exec_ctx.get("network_mode")
        parsed_t = parse_and_normalize_target(target_url)
        if parsed_t.target_kind == "ipv6":
            return {
                "tool": "nuclei",
                "status": "unsupported",
                "error_code": TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
                "reason": f"أداة Nuclei مقيدة حالياً بعناوين IPv4/النطاقات (-iv 4) ولا تدعم IPv6 ({parsed_t.normalized_host}).",
                "scan_id": run_id,
                "target_url": safe_target,
                "total_findings": 0,
                "findings": [],
            }
    except TargetValidationError as ve:
        return {
            "tool": "nuclei",
            "status": _status_from_validation_error(ve),
            "error_code": ve.code,
            "reason": ve.message,
            "scan_id": run_id,
            "target_url": safe_target,
            "total_findings": 0,
            "findings": [],
        }

    if (options or {}).get("profile") == "independent_catalog" and session_dir:
        from core.nuclei_standalone import run_catalog_nuclei_scan
        return run_catalog_nuclei_scan(session_dir=session_dir, scan_id=run_id)

    backend_status: Dict[str, Any] = {}
    try:
        findings = _invoke_with_supported_kwargs(
            _run_standalone_nuclei_backend,
            target_url=target_url,
            category=category,
            severity=severity,
            tags=tags,
            network_mode=network_mode,
            execution_status_out=backend_status,
        )
    except TargetValidationError as ve:
        return {
            "tool": "nuclei",
            "status": _status_from_validation_error(ve),
            "error_code": ve.code,
            "reason": ve.message,
            "scan_id": run_id,
            "target_url": safe_target,
            "total_findings": 0,
            "findings": [],
        }

    status_str = backend_status.get("status") or "success"
    resp: Dict[str, Any] = {
        "tool": "nuclei",
        "status": status_str,
        "scan_id": run_id,
        "target_url": safe_target,
        "total_findings": len(findings),
        "findings": findings,
    }
    if backend_status.get("error"):
        resp["reason"] = backend_status["error"]
    return resp


def run_standalone_wapiti(
    target_url: str,
    modules: Optional[str] = None,
    profile: str = "safe",
    session_dir: Optional[str] = None,
    scan_id: Optional[str] = None
) -> Dict[str, Any]:
    """Runs Wapiti DAST independently against a target URL."""
    run_id = scan_id or f"wapiti_{uuid.uuid4().hex[:8]}"
    work_dir = session_dir or os.path.join(STANDALONE_DIR, run_id)
    os.makedirs(work_dir, exist_ok=True)
    safe_target = redact_target_string(target_url)

    try:
        get_session_execution_context(work_dir)
        p = parse_and_normalize_target(target_url)
        if p.target_kind == "ipv6":
            return {
                "tool": "wapiti",
                "status": "unsupported",
                "error_code": TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED,
                "reason": f"Wapiti DAST does not support unverified IPv6 targets ({p.normalized_host}).",
                "scan_id": run_id,
                "target_url": safe_target,
                "profile": profile,
                "total_findings": 0,
                "findings": [],
            }
    except TargetValidationError as ve:
        return {
            "tool": "wapiti",
            "status": _status_from_validation_error(ve),
            "error_code": ve.code,
            "reason": ve.message,
            "scan_id": run_id,
            "target_url": safe_target,
            "profile": profile,
            "total_findings": 0,
            "findings": [],
        }

    exec_seed, _ = p.execution_url()
    wapiti_seed = exec_seed or p.origin or safe_target
    ok, findings = run_wapiti_dast(work_dir, run_id, [wapiti_seed], profile=profile, modules=modules)
    return {
        "tool": "wapiti",
        "status": "success" if ok else "failed",
        "scan_id": run_id,
        "target_url": safe_target,
        "profile": profile,
        "total_findings": len(findings),
        "findings": findings
    }


# ---------------------------------------------------------------------------
# 4. Tools Health & Readiness Check (فحص جاهزية وحالة الحاويات الست)
# ---------------------------------------------------------------------------

def get_tools_readiness_status() -> Dict[str, Any]:
    """
    Checks Docker availability and verified readiness of all 6 security tools:
    Subfinder, Naabu, HTTPX, Kiterunner, Nuclei, Wapiti.
    """
    docker_ready = is_docker_available()
    tools = {
        "subfinder": {
            "name": "ProjectDiscovery Subfinder",
            "type": "Passive Subdomain Enumeration",
            "docker_image": "projectdiscovery/subfinder:v2.17.0",
            "ready": docker_ready
        },
        "naabu": {
            "name": "ProjectDiscovery Naabu",
            "type": "High-Speed Port Scanner",
            "docker_image": "projectdiscovery/naabu:v2.6.1",
            "ready": docker_ready
        },
        "httpx": {
            "name": "ProjectDiscovery HTTPX",
            "type": "Web Service & Tech Stack Probing",
            "docker_image": "projectdiscovery/httpx:v1.12.0",
            "ready": docker_ready
        },
        "kiterunner": {
            "name": "Assetnote Kiterunner",
            "type": "Content-Aware API Route Discovery",
            "docker_image": _resolve_kiterunner_docker_image(),
            "ready": docker_ready
        },
        "nuclei": {
            "name": "ProjectDiscovery Nuclei",
            "type": "Vulnerability Scanner (CVEs & OWASP)",
            "docker_image": NUCLEI_DOCKER_IMAGE,
            "ready": docker_ready
        },
        "wapiti": {
            "name": "Wapiti DAST Scanner",
            "type": "Dynamic Application Security Testing",
            "docker_image": WAPITI_DOCKER_IMAGE,
            "ready": docker_ready
        }
    }

    return {
        "status": "healthy" if docker_ready else "degraded",
        "docker_available": docker_ready,
        "tools_count": len(tools),
        "tools": tools,
        "engine": "Docker Engine (yemenscan_prod)" if docker_ready else "Host Process Fallback"
    }
