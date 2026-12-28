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

from core.db_service import persist_standalone_results_to_db
from core.dependencies import require_authenticated_user
from core.scan_access import authorize_scan_access, resolve_owned_scan_session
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
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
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
            db=db,
        )
    except BrokerConnectionError as bce:
        raise HTTPException(status_code=503, detail=str(bce))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


@router.get("/api/tools/status", tags=[TAG_STANDALONE])
def get_tools_status_endpoint(
    current_user: User = Depends(require_authenticated_user),
):
    """التحقق من جاهزية وحالة الحاويات الست والأدوات في النظام (للمستخدمين المصادق عليهم)."""
    del current_user
    return get_tools_readiness_status()


@router.get("/api/tools/{scan_id}/status", tags=[TAG_STANDALONE])
def get_standalone_tool_status_endpoint(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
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
    current_user: User = Depends(require_authenticated_user),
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
    current_user: User = Depends(require_authenticated_user),
):
    """
    حفظ نتائج جلسة فحص مستقل مكتملة ومملوكة للمستخدم في قاعدة البيانات (IAM.2.6).
    لا يقبل نتائج مُرسلة من العميل ولا ينشئ جلسات وهمية، بل يقرأ النتائج الموثقة من
    التنفيذ الخلفي للخادم فقط بعد التحقق من الملكية في PostgreSQL.
    """
    session_row = resolve_owned_scan_session(db, req.scan_id, current_user)
    scan_id = session_row.scan_id

    stats_meta = session_row.stats_summary if isinstance(session_row.stats_summary, dict) else {}
    exec_spec = stats_meta.get("_exec_spec") if isinstance(stats_meta.get("_exec_spec"), dict) else {}
    is_standalone = exec_spec.get("mode") == "standalone" or str(scan_id).startswith("standalone_")
    if not is_standalone:
        raise HTTPException(
            status_code=409,
            detail="هذا المسار مخصص لحفظ نتائج جلسات الفحص المستقل فقط.",
        )

    status_data = get_status(scan_id) or {}
    session_tool = str(exec_spec.get("tool") or status_data.get("tool") or "").strip().lower()
    if not session_tool and str(scan_id).startswith("standalone_"):
        parts = str(scan_id).split("_")
        if len(parts) >= 2 and parts[1]:
            session_tool = parts[1].strip().lower()
    if req.tool and session_tool and req.tool.strip().lower() != session_tool:
        raise HTTPException(
            status_code=400,
            detail="نوع الأداة المطلوب لا يطابق الأداة المسجلة لجلسة الفحص.",
        )
    if not session_tool:
        raise HTTPException(status_code=400, detail="تعذر تحديد الأداة المرتبطة بجلسة الفحص.")

    is_completed = bool(status_data.get("is_completed")) or str(session_row.status or "").lower() in ("completed", "partial")
    if not is_completed:
        raise HTTPException(
            status_code=409,
            detail="لا يمكن حفظ نتائج الفحص المستقل قبل اكتمال تنفيذه على الخادم.",
        )

    # Load verified server-side execution results ONLY (never trust client-supplied req.results)
    server_results = None
    session_dir = get_session_dir(scan_id)
    results_file = os.path.join(session_dir, "results.json")
    if os.path.isfile(results_file):
        try:
            with open(results_file, "r", encoding="utf-8") as rf:
                server_results = json.load(rf)
        except Exception:
            server_results = None
    if server_results is None and isinstance(status_data.get("results"), dict):
        server_results = status_data["results"]
    if not isinstance(server_results, dict):
        raise HTTPException(
            status_code=409,
            detail="لا توجد نتائج تنفيذ موثقة على الخادم لهذه الجلسة.",
        )

    final_status = "partial" if str(server_results.get("status") or session_row.status).lower() == "partial" else "completed"
    try:
        persisted = persist_standalone_results_to_db(
            db,
            scan_id=scan_id,
            owner_id=int(current_user.id),
            tool_name=session_tool,
            results=server_results,
            final_status=final_status,
        )
        return {
            "status": "success",
            "scan_id": persisted["scan_id"],
            "tool": persisted["tool"],
            "assets_saved": persisted["assets_saved"],
            "findings_saved": persisted["findings_saved"],
            "message": f"تم حفظ نتائج أداة {session_tool} الموثقة بنجاح في قاعدة البيانات!",
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"فشل حفظ النتائج في قاعدة البيانات: {str(e)}",
        )
