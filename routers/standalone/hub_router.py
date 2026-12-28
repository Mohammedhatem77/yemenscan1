"""
Shared Standalone Security Tools Hub API Router:
- GET  /api/tools/status              (real Docker image readiness for all 6 tools)
- GET  /api/tools/{scan_id}/status    (owner-authorized Celery progress polling)
- GET  /api/tools/{scan_id}/results   (owner-authorized finalized results retrieval)
- POST /api/tools/save-to-db          (owner-scoped standalone persistence)
- POST /api/tools/nuclei              (backward-compatible standalone Nuclei dispatch)
"""

import json
import os
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from core.db_service import (
    complete_scan_session,
    create_target_and_session,
    ingest_vulnerabilities,
    save_discovered_assets,
)
from core.dependencies import RoleChecker, get_current_user
from core.scan_access import authorize_scan_access
from core.session import get_session_dir, get_status
from core.standalone_tools.common import get_tools_readiness_status
from core.target_validator import TargetValidationError, validate_standalone_target
from core.tasks import BrokerConnectionError, dispatch_standalone_tool
from database import get_db
from models.user import User
from routers.standalone.schemas import (
    SaveStandaloneReq,
    StandaloneNucleiReq,
    TAG_STANDALONE,
)

router = APIRouter()
_analyst_or_admin = RoleChecker(["admin", "analyst"])


@router.post("/api/tools/nuclei", tags=[TAG_STANDALONE])
def run_standalone_nuclei_endpoint(
    req: StandaloneNucleiReq,
    current_user: User = Depends(_analyst_or_admin),
):
    """تشغيل Nuclei المستقل لفحص الثغرات وفق قوالب محددة ودرجات الخطورة عبر Celery."""
    if not req.target_url:
        raise HTTPException(status_code=400, detail="يرجى إدخال رابط ويب أو نطاق صالح للفحص.")
    try:
        clean_target = validate_standalone_target("nuclei", req.target_url)
    except TargetValidationError as ve:
        raise HTTPException(status_code=400, detail=str(ve))

    from core.nuclei_standalone import sanitize_legacy_nuclei_options
    try:
        clean_sev, clean_cat, clean_tags = sanitize_legacy_nuclei_options(
            severity=req.severity,
            category=req.category,
            tags=req.tags,
        )
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))

    opts = {}
    if clean_sev:
        opts["severity"] = clean_sev
    if clean_cat:
        opts["category"] = clean_cat
    if clean_tags:
        opts["tags"] = clean_tags
    try:
        return dispatch_standalone_tool(
            "nuclei",
            clean_target,
            options=opts,
            owner_id=current_user.id,
        )
    except BrokerConnectionError as bce:
        raise HTTPException(status_code=503, detail=str(bce))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.get("/api/tools/status", tags=[TAG_STANDALONE])
def get_tools_status_endpoint():
    """التحقق من جاهزية وحالة الحاويات الست والأدوات في النظام."""
    return get_tools_readiness_status()


@router.get("/api/tools/{scan_id}/status", tags=[TAG_STANDALONE])
def get_standalone_tool_status_endpoint(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """الاستعلام عن حالة تقدم وتنفيذ فحص الأداة المستقلة في الخلفية (للمالك فقط)."""
    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail=f"جلسة الفحص المستقل '{scan_id}' غير موجودة.")
    return {
        "status": status.get("status"),
        "scan_id": scan_id,
        "tool": status.get("tool"),
        "target": status.get("target"),
        "current_stage": status.get("current_stage"),
        "progress_percentage": status.get("progress_percentage", 0),
        "is_completed": status.get("is_completed", False),
        "has_error": status.get("has_error", False),
        "error_message": status.get("error_message"),
        "logs": status.get("logs", []),
    }


@router.get("/api/tools/{scan_id}/results", tags=[TAG_STANDALONE])
def get_standalone_tool_results_endpoint(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """استرجاع نتائج فحص الأداة المستقلة بعد اكتمال تنفيذها عبر Celery (للمالك فقط)."""
    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail=f"جلسة الفحص المستقل '{scan_id}' غير موجودة.")

    if not status.get("is_completed"):
        return {
            "status": status.get("status", "running"),
            "scan_id": scan_id,
            "tool": status.get("tool"),
            "is_completed": False,
            "message": "عملية الفحص ما زالت قيد التنفيذ في الخلفية.",
        }

    results = status.get("results")
    if not results:
        session_dir = get_session_dir(scan_id)
        results_file = os.path.join(session_dir, "results.json")
        if os.path.exists(results_file):
            try:
                with open(results_file, "r", encoding="utf-8") as rf:
                    results = json.load(rf)
            except Exception:
                pass

    if not results:
        if status.get("has_error"):
            raise HTTPException(
                status_code=500,
                detail=status.get("error_message") or "فشل تشغيل الأداة في الخلفية.",
            )
        results = {"tool": status.get("tool"), "status": "completed", "findings": []}

    return results


@router.post("/api/tools/save-to-db", tags=[TAG_STANDALONE])
def save_standalone_to_db_endpoint(
    req: SaveStandaloneReq,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """حفظ نتائج الفحص المستقل كجلسة موثقة في قاعدة البيانات."""
    try:
        raw_target_str = req.target.strip()
        first_token = next(
            (tok.strip() for tok in re.split(r"[\r\n,،;\s]+", raw_target_str) if tok.strip()),
            raw_target_str,
        )
        clean_target = first_token
        if "://" in clean_target:
            parsed_t = urlparse(clean_target)
            domain_part = (parsed_t.hostname or parsed_t.netloc or clean_target).strip()
        else:
            domain_part = re.split(r"[/?#]", clean_target, maxsplit=1)[0].strip()
            if domain_part.startswith("[") and "]" in domain_part:
                domain_part = domain_part[1:domain_part.index("]")]
            elif domain_part.count(":") == 1:
                domain_part = domain_part.split(":", 1)[0]
        domain_part = domain_part.rstrip(".").lower()[:253]
        if not domain_part:
            domain_part = "standalone-target"

        tool_lower = req.tool.lower().strip()
        reused_existing_session = False
        reused_existing_nuclei = False
        reused_existing_status = "completed"
        source_scan_id = str(req.results.get("scan_id") or "").strip()
        valid_source_scan_id = (
            bool(source_scan_id)
            and source_scan_id.startswith(f"standalone_{tool_lower}_")
            and bool(re.match(r"^standalone_[a-z0-9_-]{2,30}_[A-Za-z0-9._-]{4,140}$", source_scan_id))
            and ".." not in source_scan_id
        )
        scan_id = ""
        if valid_source_scan_id:
            from models.scan import ScanSessions
            existing_sess = (
                db.query(ScanSessions)
                .filter(ScanSessions.scan_id == source_scan_id)
                .first()
            )
            if existing_sess is not None and getattr(existing_sess, "scan_id", None) == source_scan_id:
                sess_owner_id = getattr(existing_sess, "owner_id", None)
                if sess_owner_id is not None and int(sess_owner_id) != int(current_user.id):
                    raise HTTPException(
                        status_code=403,
                        detail="غير مصرح لك بالوصول إلى جلسة فحص لمستخدم آخر.",
                    )
                scan_id = source_scan_id
                reused_existing_session = True
                reused_existing_nuclei = tool_lower == "nuclei"
                reused_existing_status = str(getattr(existing_sess, "status", None) or "completed")
            else:
                disk_st = get_status(source_scan_id)
                if isinstance(disk_st, dict) and disk_st.get("owner_id") is not None:
                    if int(disk_st["owner_id"]) != int(current_user.id):
                        raise HTTPException(
                            status_code=403,
                            detail="غير مصرح لك بالوصول إلى جلسة فحص لمستخدم آخر.",
                        )
                scan_id = source_scan_id
                create_target_and_session(db, domain_part, scan_id, owner_id=current_user.id)
        else:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            rand_id = uuid.uuid4().hex[:6]
            scan_id = f"standalone_{req.tool}_{timestamp}_{rand_id}"
            create_target_and_session(db, domain_part, scan_id, owner_id=current_user.id)

        saved_assets_count = 0
        saved_vulns_count = 0
        extra_stats = {}

        if tool_lower == "subfinder":
            subdomain_details = req.results.get("subdomain_details") or []
            subdomains = req.results.get("subdomains") or []
            sources_summary = req.results.get("sources_summary") or {}
            diagnosis = req.results.get("diagnosis_status") or (
                "subdomains_found" if (subdomain_details or subdomains) else "no_subdomains_found"
            )
            summary_txt = req.results.get("summary") or ""

            subfinder_assets = []
            if isinstance(subdomain_details, list) and subdomain_details:
                for entry in subdomain_details:
                    if not isinstance(entry, dict):
                        continue
                    host_val = str(entry.get("host") or "").strip()
                    if not host_val:
                        continue
                    cat_key = str(entry.get("category") or "web")
                    cat_lbl = str(entry.get("category_label") or cat_key)
                    prio = str(entry.get("priority") or "normal")
                    dns_st = str(entry.get("dns_status") or "unknown")
                    srcs = [str(s) for s in (entry.get("sources") or [])[:4]]
                    ips = [str(ip) for ip in (entry.get("resolved_ips") or [])[:2]]
                    is_int = bool(entry.get("is_internal_ip", False))
                    badge_txt = (
                        f"Internal DNS Leak ({', '.join(ips)})"
                        if is_int
                        else (f"Live DNS ({', '.join(ips)})" if dns_st == "live" else f"DNS: {dns_st}")
                    )
                    subfinder_assets.append({
                        "url": f"https://{host_val}",
                        "title": f"Subdomain: {host_val} ({cat_lbl})",
                        "tech": ["Subfinder", cat_key, f"priority:{prio}", f"dns:{dns_st}", *srcs, *ips],
                        "provider": "Internal DNS Leak" if is_int else "Passive Subdomain Discovery",
                        "hosting_type": "live_subdomain" if dns_st == "live" else "passive_subdomain",
                        "scope_badge": badge_txt,
                    })
            elif isinstance(subdomains, list) and subdomains:
                for host_raw in subdomains:
                    host_val = str(host_raw or "").strip()
                    if not host_val:
                        continue
                    subfinder_assets.append({
                        "url": f"https://{host_val}",
                        "title": f"Subdomain: {host_val}",
                        "tech": ["Subfinder"],
                        "provider": "Passive Subdomain Discovery",
                        "hosting_type": "passive_subdomain",
                    })

            if not subfinder_assets:
                subfinder_assets.append({
                    "url": f"https://{domain_part}",
                    "title": f"Subfinder Audit: {domain_part} ({diagnosis})",
                    "tech": ["Subfinder-Audit", diagnosis],
                    "provider": "Passive Subdomain Discovery",
                    "hosting_type": "subfinder_audit",
                    "scope_badge": summary_txt or "0 subdomains discovered",
                })

            save_discovered_assets(db, scan_id, subfinder_assets, [])
            saved_assets_count = len(subfinder_assets)
            extra_stats = {
                "diagnosis_status": diagnosis,
                "raw_count": int(req.results.get("raw_count") or len(subdomains)),
                "valid_count": int(req.results.get("subdomains_count") or len(subdomains)),
                "live_count": int(req.results.get("live_count") or 0),
                "unresolved_count": int(req.results.get("unresolved_count") or 0),
                "high_priority_count": int(req.results.get("high_priority_count") or 0),
                "sources_count": len(sources_summary) if isinstance(sources_summary, dict) else 0,
            }
        elif tool_lower == "naabu":
            from core.standalone_tools.naabu_standalone import classify_port

            port_details = req.results.get("port_details") or []
            open_ports = req.results.get("open_ports") or []
            ports_mode = str(req.results.get("ports_mode") or "curated-34")
            ports_scanned = str(req.results.get("ports_scanned") or "")
            resolved_ips = req.results.get("resolved_ips") or []
            if not isinstance(resolved_ips, list):
                resolved_ips = []
            diagnosis = str(
                req.results.get("diagnosis_status")
                or ("ports_found" if (port_details or open_ports) else "no_open_ports")
            )
            summary_txt = str(req.results.get("summary") or "")

            naabu_assets = []
            if isinstance(port_details, list) and port_details:
                for entry in port_details:
                    if not isinstance(entry, dict):
                        continue
                    host_val = str(entry.get("host") or domain_part).strip()
                    port_raw = entry.get("port")
                    try:
                        port_int = int(port_raw)
                        if not (1 <= port_int <= 65535):
                            continue
                    except (ValueError, TypeError):
                        continue
                    port_str = str(port_int)
                    proto = str(entry.get("protocol") or "tcp").strip().lower() or "tcp"
                    service = str(entry.get("service") or f"TCP/{port_str}")
                    category = str(entry.get("category") or "network")
                    risk = str(entry.get("risk_level") or "low")
                    ip_val = str(entry.get("ip") or "").strip()
                    web_url = str(entry.get("web_url") or "").strip()
                    note = str(entry.get("exposure_note") or "").strip()
                    safe_host = f"[{host_val}]" if ":" in host_val and not host_val.startswith("[") else host_val
                    asset_url = web_url or f"{proto}://{safe_host}:{port_str}"
                    tech_items = ["Naabu", f"port:{port_str}", f"proto:{proto}", service, category, f"risk:{risk}", f"mode:{ports_mode}"]
                    if ip_val:
                        tech_items.append(ip_val)
                    provider_lbl = (
                        "High-Risk Exposed Service"
                        if risk in ("critical", "high")
                        else ("Exposed Web Service" if entry.get("is_web") else "Network Service")
                    )
                    naabu_assets.append({
                        "url": asset_url,
                        "port": port_str,
                        "title": f"Port {port_str}/{proto} ({service}) — {host_val}",
                        "webserver": service,
                        "tech": tech_items,
                        "provider": provider_lbl,
                        "hosting_type": f"naabu_{category}",
                        "scope_badge": note or f"{service} ({risk})",
                    })
            elif isinstance(open_ports, list) and open_ports:
                for raw_ep in open_ports:
                    ep_str = str(raw_ep or "").strip()
                    if not ep_str or ":" not in ep_str:
                        continue
                    host_part, port_part = ep_str.rsplit(":", 1)
                    host_val = host_part.strip().strip("[]") or domain_part
                    try:
                        port_int = int(port_part.strip())
                        if not (1 <= port_int <= 65535):
                            continue
                    except ValueError:
                        continue
                    intel = classify_port(host_val, port_int)
                    port_str = str(port_int)
                    safe_host = f"[{host_val}]" if ":" in host_val and not host_val.startswith("[") else host_val
                    asset_url = intel["web_url"] or f"tcp://{safe_host}:{port_str}"
                    risk = intel["risk_level"]
                    naabu_assets.append({
                        "url": asset_url,
                        "port": port_str,
                        "title": f"Port {port_str}/tcp ({intel['service']}) — {host_val}",
                        "webserver": intel["service"],
                        "tech": ["Naabu", f"port:{port_str}", "proto:tcp", intel["service"], intel["category"], f"risk:{risk}", f"mode:{ports_mode}"],
                        "provider": (
                            "High-Risk Exposed Service"
                            if risk in ("critical", "high")
                            else ("Exposed Web Service" if intel["is_web"] else "Network Service")
                        ),
                        "hosting_type": f"naabu_{intel['category']}",
                        "scope_badge": intel["exposure_note"],
                    })

            port_spoofing = bool(req.results.get("port_spoofing_suspected", False))
            assets_capped = False
            if port_spoofing and len(naabu_assets) > 100:
                naabu_assets = naabu_assets[:100]
                assets_capped = True

            if not naabu_assets:
                audit_host = f"[{domain_part}]" if ":" in domain_part and not domain_part.startswith("[") else domain_part
                naabu_assets.append({
                    "url": f"tcp://{audit_host}",
                    "title": f"Naabu Port Audit: {domain_part} ({diagnosis})",
                    "webserver": "Naabu",
                    "tech": ["Naabu-Audit", diagnosis, f"mode:{ports_mode}", *[str(ip) for ip in resolved_ips[:3]]],
                    "provider": "Port Discovery Audit",
                    "hosting_type": "naabu_audit",
                    "scope_badge": summary_txt or f"0 open ports scanned ({ports_mode})",
                })

            save_discovered_assets(db, scan_id, naabu_assets, [])
            saved_assets_count = len(naabu_assets)
            extra_stats = {
                "diagnosis_status": diagnosis,
                "ip_version": str(req.results.get("ip_version") or "4"),
                "ports_mode": ports_mode,
                "ports_scanned": ports_scanned,
                "ports_scanned_count": int(req.results.get("ports_scanned_count") or 0),
                "open_ports_count": int(req.results.get("open_ports_count") or len(port_details) or len(open_ports)),
                "unique_port_count": int(req.results.get("unique_port_count") or 0),
                "web_ports_count": int(req.results.get("web_ports_count") or 0),
                "high_risk_ports_count": int(req.results.get("high_risk_ports_count") or 0),
                "filtered_unsafe_ips": int(req.results.get("filtered_unsafe_ips") or 0),
                "port_spoofing_suspected": port_spoofing,
                "assets_capped": assets_capped,
                "resolved_ips": [str(ip) for ip in resolved_ips[:5]],
            }
        elif tool_lower == "httpx":
            web_targets = req.results.get("web_targets") or []
            active_urls = req.results.get("active_urls") or []
            diagnosis = str(
                req.results.get("diagnosis_status")
                or ("live_services_found" if (web_targets or active_urls) else "no_live_services")
            )
            summary_txt = str(req.results.get("summary") or "")

            httpx_assets = []
            if isinstance(web_targets, list) and web_targets:
                for entry in web_targets:
                    if not isinstance(entry, dict):
                        continue
                    url_val = str(entry.get("url") or "").strip()
                    if not url_val:
                        continue
                    host_ip = str(entry.get("host_ip") or "").strip()
                    cdn_flag = bool(entry.get("cdn", False))
                    cdn_name = str(entry.get("cdn_name") or "").strip()
                    sec_hdr = entry.get("security_headers") if isinstance(entry.get("security_headers"), dict) else {}
                    tls_sum = entry.get("tls_summary") if isinstance(entry.get("tls_summary"), dict) else {}
                    base_tech = entry.get("tech") or entry.get("technologies") or []
                    tech_items = [str(t).strip() for t in base_tech if str(t).strip()] if isinstance(base_tech, list) else []
                    if "HTTPX" not in tech_items:
                        tech_items.insert(0, "HTTPX")
                    if host_ip and f"ip:{host_ip}" not in tech_items:
                        tech_items.append(f"ip:{host_ip}")
                    badge_parts = []
                    if sec_hdr.get("evaluated") and sec_hdr.get("grade"):
                        grade_str = f"SecHeaders:{sec_hdr['grade']}({sec_hdr.get('score', 0)}%)"
                        tech_items.append(grade_str)
                        badge_parts.append(grade_str)
                    if tls_sum.get("tls_version"):
                        tls_str = f"TLS:{tls_sum['tls_version']}"
                        tech_items.append(tls_str)
                        badge_parts.append(tls_str)
                    if host_ip:
                        badge_parts.append(f"IP:{host_ip}")

                    port_val = entry.get("port")
                    asset_rec = {
                        "url": url_val,
                        "status_code": entry.get("status_code"),
                        "title": str(entry.get("title") or "").strip() or None,
                        "webserver": str(entry.get("webserver") or "").strip() or None,
                        "tech": tech_items,
                        "content_length": entry.get("content_length"),
                        "cname": entry.get("cname") if isinstance(entry.get("cname"), list) else [],
                        "asn": entry.get("asn") if isinstance(entry.get("asn"), dict) else {},
                        "cdn": cdn_flag or bool(cdn_name),
                        "cdn_name": cdn_name or None,
                        "has_redirect": bool(entry.get("has_redirect", False)),
                        "redirect_url": entry.get("redirect_url") or entry.get("location"),
                        "provider": cdn_name or "Live Web Service",
                        "hosting_type": "cdn_web_service" if (cdn_flag or cdn_name) else "live_web_service",
                        "scope_badge": " | ".join(badge_parts) if badge_parts else None,
                    }
                    if port_val is not None:
                        asset_rec["port"] = str(port_val)
                    httpx_assets.append(asset_rec)
            elif isinstance(active_urls, list) and active_urls:
                for raw_u in active_urls:
                    u_val = str(raw_u or "").strip()
                    if u_val:
                        httpx_assets.append({
                            "url": u_val,
                            "tech": ["HTTPX"],
                            "provider": "Live Web Service",
                            "hosting_type": "live_web_service",
                        })

            if not httpx_assets:
                audit_host = f"[{domain_part}]" if ":" in domain_part and not domain_part.startswith("[") else domain_part
                httpx_assets.append({
                    "url": f"https://{audit_host}",
                    "title": f"HTTPX Web Probe Audit: {domain_part} ({diagnosis})",
                    "webserver": "HTTPX",
                    "tech": ["HTTPX-Audit", diagnosis],
                    "provider": "Web Probing Audit",
                    "hosting_type": "httpx_audit",
                    "scope_badge": summary_txt or "0 live web services discovered",
                })

            save_discovered_assets(db, scan_id, httpx_assets, [])
            saved_assets_count = len(httpx_assets)
            extra_stats = {
                "diagnosis_status": diagnosis,
                "input_targets_count": int(req.results.get("input_targets_count") or 0),
                "total_active_urls": int(req.results.get("total_active_urls") or len(web_targets) or len(active_urls)),
                "unique_host_count": int(req.results.get("unique_host_count") or 0),
                "scheme_counts": req.results.get("scheme_counts") if isinstance(req.results.get("scheme_counts"), dict) else {},
                "status_code_counts": req.results.get("status_code_counts") if isinstance(req.results.get("status_code_counts"), dict) else {},
                "cdn_detected_count": int(req.results.get("cdn_detected_count") or 0),
                "missing_security_headers_count": int(req.results.get("missing_security_headers_count") or 0),
                "protocol_mismatch_count": int(req.results.get("protocol_mismatch_count") or 0),
                "filtered_unsafe_ips": int(req.results.get("filtered_unsafe_ips") or 0),
            }
        elif tool_lower == "kiterunner":
            from core.standalone_tools.kiterunner_standalone import classify_api_endpoint

            api_endpoints = req.results.get("api_endpoints") or []
            target_url_val = str(req.results.get("target_url") or req.target or f"https://{domain_part}").strip()
            diagnosis = str(
                req.results.get("diagnosis_status")
                or ("endpoints_found" if api_endpoints else "no_endpoints_found")
            )
            diag_reason = str(req.results.get("diagnostic_reason") or "").strip()
            summary_txt = str(req.results.get("summary") or diag_reason or "").strip()
            filter_stats = req.results.get("filter_stats") if isinstance(req.results.get("filter_stats"), dict) else {}
            filter_diag_cat = str(
                req.results.get("filter_diagnosis_category")
                or filter_stats.get("diagnosis_category")
                or diagnosis
            )
            wordlist_name = str(req.results.get("wordlist") or "routes-small.kite")

            def _safe_int(val, default=None):
                if val is None or isinstance(val, bool):
                    return default
                try:
                    return int(val)
                except (ValueError, TypeError):
                    return default

            # Aggregate endpoints by canonical URL so multiple HTTP methods on the same URL
            # (e.g. GET + DELETE /api/users) preserve all methods and OR-merged sensitivity flags
            # in PostgreSQL without overwriting one another in save_discovered_assets().
            kr_by_url = {}
            kr_url_order = []
            raw_ep_total = 0

            if isinstance(api_endpoints, list) and api_endpoints:
                for ep in api_endpoints:
                    if isinstance(ep, str):
                        ep_u = ep.strip()
                        if not ep_u:
                            continue
                        raw_ep_total += 1
                        p_val = urlparse(ep_u).path or "/"
                        intel = classify_api_endpoint(p_val)
                        method_val = "GET"
                        sc_int = 200
                        clen_int = 0
                        custom_ct = None
                        is_swag = intel["is_swagger_or_doc"]
                        is_auth = intel["is_auth_endpoint"]
                        is_act = intel["is_actuator"]
                        cat_key = intel["category"]
                        url_val = ep_u
                        path_final = p_val
                    elif isinstance(ep, dict):
                        path_val = str(ep.get("path") or ep.get("endpoint") or "").strip()
                        url_val = str(ep.get("url") or "").strip()
                        if not url_val and path_val:
                            url_val = f"{target_url_val.rstrip('/')}/{path_val.lstrip('/')}"
                        if not url_val:
                            continue
                        raw_ep_total += 1
                        method_val = str(ep.get("method") or "GET").strip().upper() or "GET"
                        sc_int = _safe_int(ep.get("status_code"), default=None)
                        if sc_int is not None and not (100 <= sc_int <= 599):
                            sc_int = None
                        clen_raw = ep.get("content_length")
                        if clen_raw is None:
                            clen_raw = ep.get("length")
                        clen_parsed = _safe_int(clen_raw, default=0)
                        clen_int = clen_parsed if (clen_parsed is not None and clen_parsed >= 0) else 0
                        path_final = path_val or (urlparse(url_val).path or "/")
                        intel = classify_api_endpoint(
                            path_final,
                            method=method_val,
                            status_code=sc_int,
                        )
                        custom_ct = ep.get("content_type")
                        is_swag = bool(ep.get("is_swagger_or_doc", intel["is_swagger_or_doc"]))
                        is_auth = bool(ep.get("is_auth_endpoint", intel["is_auth_endpoint"]))
                        is_act = bool(ep.get("is_actuator", intel["is_actuator"]))
                        cat_key = str(ep.get("category") or intel["category"])
                    else:
                        continue

                    if url_val in kr_by_url:
                        rec = kr_by_url[url_val]
                        if method_val not in rec["_methods"]:
                            rec["_methods"].append(method_val)
                        if rec["status_code"] is None and sc_int is not None:
                            rec["status_code"] = sc_int
                        if clen_int > rec["content_length"]:
                            rec["content_length"] = clen_int
                        rec["is_swagger_or_doc"] = rec["is_swagger_or_doc"] or is_swag
                        rec["is_auth_endpoint"] = rec["is_auth_endpoint"] or is_auth
                        rec["is_actuator"] = rec["is_actuator"] or is_act
                        if custom_ct and not rec.get("_custom_ct"):
                            rec["_custom_ct"] = custom_ct
                    else:
                        kr_url_order.append(url_val)
                        kr_by_url[url_val] = {
                            "url": url_val,
                            "path": path_final,
                            "status_code": sc_int,
                            "content_length": clen_int,
                            "_methods": [method_val],
                            "_category": cat_key,
                            "_custom_ct": custom_ct,
                            "is_swagger_or_doc": is_swag,
                            "is_auth_endpoint": is_auth,
                            "is_actuator": is_act,
                        }

            kr_api_records = []
            for u_key in kr_url_order:
                rec = kr_by_url[u_key]
                methods_str = ", ".join(rec["_methods"])
                ct_val = rec["_custom_ct"] or f"{methods_str} ({rec['_category']})"
                kr_api_records.append({
                    "url": rec["url"],
                    "path": rec["path"],
                    "status_code": rec["status_code"],
                    "content_length": rec["content_length"],
                    "content_type": ct_val,
                    "is_swagger_or_doc": rec["is_swagger_or_doc"],
                    "is_auth_endpoint": rec["is_auth_endpoint"],
                    "is_actuator": rec["is_actuator"],
                })

            max_kr_db_assets = 500
            assets_capped = False
            if len(kr_api_records) > max_kr_db_assets:
                kr_api_records = kr_api_records[:max_kr_db_assets]
                assets_capped = True

            if kr_api_records:
                save_discovered_assets(db, scan_id, [], kr_api_records)
                saved_assets_count = len(kr_api_records)
            else:
                audit_host = f"[{domain_part}]" if ":" in domain_part and not domain_part.startswith("[") else domain_part
                audit_url = target_url_val if target_url_val.startswith(("http://", "https://")) else f"https://{audit_host}"
                kr_audit_asset = [{
                    "url": audit_url,
                    "title": f"Kiterunner API Audit: {domain_part} ({filter_diag_cat})",
                    "webserver": "Kiterunner",
                    "tech": ["Kiterunner-Audit", diagnosis, filter_diag_cat, wordlist_name],
                    "provider": "API Route Discovery Audit",
                    "hosting_type": "kiterunner_audit",
                    "scope_badge": summary_txt or "0 exposed API routes discovered",
                }]
                save_discovered_assets(db, scan_id, kr_audit_asset, [])
                saved_assets_count = 1

            extra_stats = {
                "diagnosis_status": diagnosis,
                "filter_diagnosis_category": filter_diag_cat,
                "raw_event_count": _safe_int(req.results.get("raw_event_count"), 0) or 0,
                "duplicate_count": _safe_int(req.results.get("duplicate_count"), 0) or 0,
                "total_api_endpoints": _safe_int(req.results.get("total_api_endpoints"), raw_ep_total) or raw_ep_total,
                "unique_saved_urls": len(kr_api_records),
                "assets_capped": assets_capped,
                "sensitive_endpoints_count": _safe_int(req.results.get("sensitive_endpoints_count"), 0) or 0,
                "swagger_count": _safe_int(req.results.get("swagger_count"), sum(1 for r in kr_api_records if r.get("is_swagger_or_doc"))) or 0,
                "auth_count": _safe_int(req.results.get("auth_count"), sum(1 for r in kr_api_records if r.get("is_auth_endpoint"))) or 0,
                "actuator_count": _safe_int(req.results.get("actuator_count"), sum(1 for r in kr_api_records if r.get("is_actuator"))) or 0,
                "waf_block_filtered": _safe_int(filter_stats.get("waf_block_filtered"), 0) or 0,
                "rate_limit_filtered": _safe_int(filter_stats.get("rate_limit_filtered"), 0) or 0,
                "methods": req.results.get("methods") if isinstance(req.results.get("methods"), dict) else {},
                "status_code_counts": req.results.get("status_code_counts") if isinstance(req.results.get("status_code_counts"), dict) else {},
                "filter_stats": filter_stats,
                "diagnostic_reason": diag_reason,
                "wordlist": wordlist_name,
            }
        elif tool_lower == "nuclei":
            raw_findings = req.results.get("findings") or []
            valid_findings = [f for f in raw_findings if isinstance(f, dict)] if isinstance(raw_findings, list) else []
            max_nuclei_db_findings = 500
            findings_capped = len(valid_findings) > max_nuclei_db_findings
            capped_findings = valid_findings[:max_nuclei_db_findings]

            repo_ver_id = req.results.get("repository_version_id")
            upstream_ver = str(req.results.get("upstream_version") or req.results.get("templates_version") or "").strip()
            policy_ver = str(req.results.get("policy_version") or "").strip()
            lifecycle = req.results.get("template_lifecycle") if isinstance(req.results.get("template_lifecycle"), dict) else {}
            sev_counts = req.results.get("severity_counts") if isinstance(req.results.get("severity_counts"), dict) else {}
            raw_counts = req.results.get("raw_counts") if isinstance(req.results.get("raw_counts"), dict) else {}
            dns_unresolved = bool(req.results.get("dns_unresolved", False))
            diagnosis = str(
                req.results.get("diagnosis_status")
                or ("dns_unresolved" if dns_unresolved else ("findings_found" if capped_findings else "clean_no_findings"))
            )
            summary_txt = str(req.results.get("summary") or "").strip()
            dur_raw = req.results.get("execution_duration_seconds")
            try:
                dur_val = float(dur_raw) if dur_raw is not None and not isinstance(dur_raw, bool) else 0.0
            except (ValueError, TypeError):
                dur_val = 0.0

            target_url_val = str(req.results.get("target") or req.results.get("target_url") or req.target or f"https://{domain_part}").strip()
            audit_host = f"[{domain_part}]" if ":" in domain_part and not domain_part.startswith("[") else domain_part
            audit_url = target_url_val if target_url_val.lower().startswith(("http://", "https://")) else f"https://{audit_host}"
            exec_tpls = lifecycle.get("executed", 0) if isinstance(lifecycle, dict) else 0
            sel_tpls = lifecycle.get("selected", 0) if isinstance(lifecycle, dict) else 0
            nuclei_audit_asset = [{
                "url": audit_url,
                "title": f"Nuclei Audit: {domain_part} ({upstream_ver or 'catalog'} / {diagnosis})",
                "webserver": "ProjectDiscovery Nuclei",
                "tech": [t for t in ["Nuclei", upstream_ver or None, diagnosis, f"exec:{exec_tpls}/{sel_tpls}" if sel_tpls else None] if t],
                "provider": "Vulnerability Template Scanner (Nuclei)",
                "hosting_type": "nuclei_audit",
                "scope_badge": summary_txt or f"{len(capped_findings)} findings ({exec_tpls}/{sel_tpls} templates)",
            }]
            vuln_ingest_warning = None
            if reused_existing_nuclei:
                from models.scan import Assets, VulnerabilityFindings
                existing_assets_cnt = int(db.query(Assets).filter(Assets.scan_id == scan_id).count() or 0)
                if existing_assets_cnt > 0:
                    saved_assets_count = existing_assets_cnt
                else:
                    save_discovered_assets(db, scan_id, nuclei_audit_asset, [])
                    saved_assets_count = 1

                existing_vulns_cnt = int(
                    db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == scan_id).count() or 0
                )
                if existing_vulns_cnt > 0:
                    saved_vulns_count = existing_vulns_cnt
                elif capped_findings:
                    try:
                        with db.begin_nested():
                            ingest_vulnerabilities(db, scan_id, capped_findings)
                        saved_vulns_count = len(capped_findings)
                    except Exception as ingest_err:
                        vuln_ingest_warning = str(ingest_err)[:240]
                        saved_vulns_count = 0
            else:
                save_discovered_assets(db, scan_id, nuclei_audit_asset, [])
                saved_assets_count = 1

                if capped_findings:
                    try:
                        with db.begin_nested():
                            ingest_vulnerabilities(db, scan_id, capped_findings)
                        saved_vulns_count = len(capped_findings)
                    except Exception as ingest_err:
                        vuln_ingest_warning = str(ingest_err)[:240]
                        saved_vulns_count = 0

            extra_stats = {
                "repository_version_id": repo_ver_id,
                "upstream_version": upstream_ver or None,
                "policy_version": policy_ver or None,
                "template_lifecycle": lifecycle,
                "diagnosis_status": diagnosis,
                "dns_unresolved": dns_unresolved,
                "severity_counts": sev_counts,
                "raw_counts": raw_counts,
                "reported_findings_count": len(valid_findings),
                "findings_capped": findings_capped,
                "execution_duration_seconds": dur_val,
                "source_scan_id": req.results.get("scan_id"),
            }
            if vuln_ingest_warning:
                extra_stats["vuln_ingest_warning"] = vuln_ingest_warning
        elif tool_lower == "wapiti":
            raw_findings = req.results.get("findings") or []
            valid_findings = [f for f in raw_findings if isinstance(f, dict)] if isinstance(raw_findings, list) else []
            max_wapiti_db_findings = 500
            findings_capped = False
            if len(valid_findings) > max_wapiti_db_findings:
                valid_findings = valid_findings[:max_wapiti_db_findings]
                findings_capped = True

            prof_name = str(req.results.get("profile") or "safe").strip().lower()
            mods_exec = req.results.get("modules_executed")
            if not isinstance(mods_exec, list):
                mods_exec = []
            mods_clean = [str(m).strip() for m in mods_exec if str(m).strip()]
            target_url_val = str(req.results.get("target_url") or req.target or f"https://{domain_part}").strip()
            diagnosis = str(
                req.results.get("diagnosis_status")
                or ("findings_found" if valid_findings else "no_findings_crawled")
            )
            summary_txt = str(req.results.get("summary") or "").strip()
            sev_counts = req.results.get("severity_counts") if isinstance(req.results.get("severity_counts"), dict) else {}
            def _safe_wp_int(val, default=None):
                if val is None or isinstance(val, bool):
                    return default
                try:
                    parsed_v = int(val)
                    return parsed_v if parsed_v >= 0 else default
                except (ValueError, TypeError):
                    return default

            crawled_pages_val = _safe_wp_int(req.results.get("crawled_pages"), default=None)
            anomalies_cnt = _safe_wp_int(req.results.get("anomalies_count"), default=0) or 0
            additionals_cnt = _safe_wp_int(req.results.get("additionals_count"), default=0) or 0
            dur_raw = req.results.get("execution_duration_seconds")
            try:
                dur_val = float(dur_raw) if dur_raw is not None and not isinstance(dur_raw, bool) else 0.0
            except (ValueError, TypeError):
                dur_val = 0.0

            audit_host = f"[{domain_part}]" if ":" in domain_part and not domain_part.startswith("[") else domain_part
            audit_url = target_url_val if target_url_val.startswith(("http://", "https://")) else f"https://{audit_host}"
            wapiti_audit_asset = [{
                "url": audit_url,
                "title": f"Wapiti DAST Audit: {domain_part} ({prof_name} / {diagnosis})",
                "webserver": "Wapiti DAST",
                "tech": ["Wapiti", f"profile:{prof_name}", diagnosis, *mods_clean[:6]],
                "provider": "Dynamic Application Security Testing (DAST)",
                "hosting_type": "wapiti_dast_audit",
                "scope_badge": summary_txt or f"{len(valid_findings)} findings ({prof_name})",
            }]
            save_discovered_assets(db, scan_id, wapiti_audit_asset, [])
            saved_assets_count = 1

            vuln_ingest_warning = None
            if valid_findings:
                existing_vulns_cnt = 0
                if reused_existing_session:
                    from models.scan import VulnerabilityFindings
                    existing_vulns_cnt = int(
                        db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == scan_id).count() or 0
                    )
                if existing_vulns_cnt > 0:
                    saved_vulns_count = existing_vulns_cnt
                else:
                    try:
                        with db.begin_nested():
                            ingest_vulnerabilities(db, scan_id, valid_findings)
                        saved_vulns_count = len(valid_findings)
                    except Exception as ingest_err:
                        vuln_ingest_warning = str(ingest_err)[:240]
                        saved_vulns_count = 0

            extra_stats = {
                "profile": prof_name,
                "modules_executed": mods_clean,
                "modules_count": len(mods_clean),
                "diagnosis_status": diagnosis,
                "crawled_pages": crawled_pages_val,
                "anomalies_count": anomalies_cnt,
                "additionals_count": additionals_cnt,
                "severity_counts": sev_counts,
                "reported_findings_count": len(raw_findings) if isinstance(raw_findings, list) else 0,
                "findings_capped": findings_capped,
                "execution_duration_seconds": dur_val,
                "summary": summary_txt,
                **({"vuln_ingest_warning": vuln_ingest_warning} if vuln_ingest_warning else {}),
            }
        elif tool_lower == "origin":
            verified_origins = req.results.get("verified_origins") or []
            candidate_sources = req.results.get("candidate_sources") or {}
            is_waf = bool(req.results.get("is_behind_waf", False))
            waf_prov = req.results.get("waf_provider") or ("WAF/CDN" if is_waf else "Direct")
            waf_bypassed = bool(req.results.get("waf_bypassed", False))
            diagnosis = req.results.get("diagnosis_status") or "origin_audit"
            summary_txt = req.results.get("summary") or ""

            origin_assets = []
            for item in verified_origins:
                ip_val = (item.get("origin_ip") or "").strip()
                if not ip_val:
                    continue
                sources = item.get("leak_sources") or candidate_sources.get(ip_val) or []
                origin_assets.append({
                    "url": f"http://{ip_val}",
                    "title": f"Origin IP for {domain_part} ({item.get('confidence', 'HIGH')})",
                    "webserver": waf_prov,
                    "tech": ["Origin-Server", diagnosis, *sources[:5]],
                    "cdn": is_waf,
                    "cdn_name": waf_prov if is_waf else None,
                    "provider": "Exposed Origin Behind WAF" if waf_bypassed else "Verified Direct Origin",
                    "hosting_type": "origin_waf_bypass" if waf_bypassed else "direct_origin",
                    "scope_badge": item.get("evidence") or summary_txt,
                })

            if not origin_assets:
                current_ips = req.results.get("current_ips") or []
                origin_assets.append({
                    "url": f"https://{domain_part}",
                    "title": f"Origin Recon Audit: {domain_part} ({diagnosis})",
                    "webserver": waf_prov,
                    "tech": ["Origin-Recon-Audit", diagnosis, *current_ips[:4]],
                    "cdn": is_waf,
                    "cdn_name": waf_prov if is_waf else None,
                    "provider": waf_prov if is_waf else "Direct Hosting",
                    "hosting_type": "waf_protected" if is_waf else "direct_server",
                    "scope_badge": req.results.get("waf_detection_evidence") or summary_txt,
                })

            save_discovered_assets(db, scan_id, origin_assets, [])
            saved_assets_count = len(origin_assets)
            extra_stats = {
                "is_behind_waf": is_waf,
                "waf_provider": waf_prov,
                "waf_bypassed": waf_bypassed,
                "diagnosis_status": diagnosis,
                "verified_origins_count": len(verified_origins),
                "candidate_ips_found": int(req.results.get("candidate_ips_found") or len(req.results.get("candidates") or [])),
            }

            if waf_bypassed and verified_origins:
                bypass_findings = []
                for item in verified_origins:
                    ip_val = (item.get("origin_ip") or "").strip()
                    if not ip_val:
                        continue
                    sources = item.get("leak_sources") or candidate_sources.get(ip_val) or []
                    src_note = f" (Leak sources: {', '.join(sources)})" if sources else ""
                    bypass_findings.append({
                        "title": f"Origin Server IP Exposure / WAF Bypass ({waf_prov})",
                        "severity": "High",
                        "tool": "Origin Recon",
                        "source": "Origin Recon",
                        "category": "Security Misconfiguration",
                        "cwe_id": "CWE-200",
                        "owasp_category": "A05:2021 - Security Misconfiguration",
                        "affected_url": f"https://{domain_part}",
                        "url": f"https://{domain_part}",
                        "description": (
                            f"The origin server IP ({ip_val}) for {domain_part} is directly reachable "
                            f"from the internet, allowing attackers to bypass {waf_prov} WAF protections{src_note}."
                        ),
                        "evidence": f"{item.get('evidence', '')}{src_note}",
                        "remediation": (
                            f"Restrict direct HTTP/HTTPS ingress on origin server {ip_val} at the host/cloud "
                            f"firewall level so only {waf_prov} IP ranges (or Authenticated Origin Pulls / mTLS) "
                            "are permitted, and rotate the exposed origin IP."
                        ),
                    })
                if bypass_findings:
                    existing_vulns_cnt = 0
                    if reused_existing_session:
                        from models.scan import VulnerabilityFindings
                        existing_vulns_cnt = int(
                            db.query(VulnerabilityFindings).filter(VulnerabilityFindings.scan_id == scan_id).count() or 0
                        )
                    if existing_vulns_cnt > 0:
                        saved_vulns_count = existing_vulns_cnt
                    else:
                        try:
                            with db.begin_nested():
                                ingest_vulnerabilities(db, scan_id, bypass_findings)
                            saved_vulns_count = len(bypass_findings)
                        except Exception:
                            pass

        standalone_stats = {
            "tool": tool_lower,
            "mode": "standalone",
            "total_assets": saved_assets_count,
            "in_scope_assets": saved_assets_count,
            "third_party_assets": 0,
            "total_vulnerabilities": saved_vulns_count,
            "vulnerability_count": saved_vulns_count,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            **extra_stats,
        }
        complete_scan_session(
            db,
            scan_id,
            status=reused_existing_status if reused_existing_session else "completed",
            stats_summary=standalone_stats,
        )
        return {
            "status": "success",
            "scan_id": scan_id,
            "already_persisted": reused_existing_session,
            "message": (
                f"تم تأكيد وتحديث حفظ جلسة فحص {req.tool} في قاعدة البيانات دون تكرار!"
                if reused_existing_session
                else f"تم حفظ نتائج أداة {req.tool} بنجاح في قاعدة البيانات!"
            ),
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"فشل حفظ النتائج في قاعدة البيانات: {str(e)}",
        )
