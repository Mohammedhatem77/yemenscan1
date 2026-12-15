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
from core.dependencies import get_current_user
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


@router.post("/api/tools/nuclei", tags=[TAG_STANDALONE])
def run_standalone_nuclei_endpoint(
    req: StandaloneNucleiReq,
    current_user: User = Depends(get_current_user),
):
    """تشغيل Nuclei المستقل لفحص الثغرات وفق قوالب محددة ودرجات الخطورة عبر Celery."""
    if not req.target_url:
        raise HTTPException(status_code=400, detail="يرجى إدخال رابط ويب أو نطاق صالح للفحص.")
    try:
        clean_target = validate_standalone_target("nuclei", req.target_url)
    except TargetValidationError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    opts = {}
    if req.severity:
        opts["severity"] = req.severity
    if req.category:
        opts["category"] = req.category
    if req.tags:
        opts["tags"] = req.tags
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
        clean_target = req.target.strip()
        if "://" in clean_target:
            domain_part = urlparse(clean_target).netloc or clean_target
        else:
            domain_part = clean_target.split("/")[0]
        domain_part = domain_part.split(":")[0].rstrip(".")
        if not domain_part:
            domain_part = "standalone-target"

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        rand_id = uuid.uuid4().hex[:6]
        scan_id = f"standalone_{req.tool}_{timestamp}_{rand_id}"

        create_target_and_session(db, domain_part, scan_id, owner_id=current_user.id)

        tool_lower = req.tool.lower().strip()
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
            open_ports = req.results.get("open_ports", [])
            save_discovered_assets(db, scan_id, open_ports, [])
            saved_assets_count = len(open_ports)
        elif tool_lower == "httpx":
            web_targets = req.results.get("web_targets", [])
            active_urls = req.results.get("active_urls", [])
            items = web_targets or active_urls
            save_discovered_assets(db, scan_id, items, [])
            saved_assets_count = len(items)
        elif tool_lower == "kiterunner":
            api_endpoints = req.results.get("api_endpoints", [])
            save_discovered_assets(db, scan_id, [], api_endpoints)
            saved_assets_count = len(api_endpoints)
        elif tool_lower in ("nuclei", "wapiti"):
            findings = req.results.get("findings", [])
            ingest_vulnerabilities(db, scan_id, findings)
            saved_vulns_count = len(findings)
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
        complete_scan_session(db, scan_id, status="completed", stats_summary=standalone_stats)
        return {
            "status": "success",
            "scan_id": scan_id,
            "message": f"تم حفظ نتائج أداة {req.tool} بنجاح في قاعدة البيانات!",
        }
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"فشل حفظ النتائج في قاعدة البيانات: {str(e)}",
        )
