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
from datetime import datetime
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
        if tool_lower == "subfinder":
            subdomains = req.results.get("subdomains", [])
            save_discovered_assets(db, scan_id, subdomains, [])
        elif tool_lower == "naabu":
            open_ports = req.results.get("open_ports", [])
            save_discovered_assets(db, scan_id, open_ports, [])
        elif tool_lower == "httpx":
            web_targets = req.results.get("web_targets", [])
            active_urls = req.results.get("active_urls", [])
            save_discovered_assets(db, scan_id, web_targets or active_urls, [])
        elif tool_lower == "kiterunner":
            api_endpoints = req.results.get("api_endpoints", [])
            save_discovered_assets(db, scan_id, [], api_endpoints)
        elif tool_lower in ("nuclei", "wapiti"):
            findings = req.results.get("findings", [])
            ingest_vulnerabilities(db, scan_id, findings)

        complete_scan_session(db, scan_id, status="completed")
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
