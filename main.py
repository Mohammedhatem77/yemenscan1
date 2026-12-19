import os
import json
import re
import uuid
from typing import Optional, List, Dict, Any, Set
from urllib.parse import urlparse
from fastapi import FastAPI, BackgroundTasks, HTTPException, Query, Depends
from fastapi.responses import HTMLResponse, FileResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database import get_db, SessionLocal, Base, engine
from models import (
    User,
    Targets,
    ScanSessions,
    Assets,
    VulnerabilityCatalog,
    FindingCVELink,
    VulnerabilityFindings,
    CWEDefinition,
    CISAKEVEntry,
    EnrichmentSyncMetadata,
    AIReports,
)
from core.dependencies import (
    RoleChecker,
    get_current_user,
    filter_by_ownership,
    verify_strict_scan_ownership,
)
from core.scan_access import authorize_scan_access
from core.db_service import (
    create_target_and_session,
    resolve_execution_owner_id,
    save_discovered_assets,
    ingest_vulnerabilities,
    complete_scan_session,
    save_ai_report,
    ingest_scan_from_directory,
)
from core.session import (
    create_scan_session,
    get_status,
    get_session_dir,
    get_session_execution_context,
    list_all_scans,
    resume_scan_session
)
from core.pipeline import run_full_pipeline
from core.target_validator import (
    TargetErrorCode,
    TargetValidationError,
    extract_normalized_host,
    parse_and_normalize_target,
    redact_target_string,
    validate_standalone_target,
    validate_target_decision,
    validate_target_domain,
)
from core.target_prioritizer import prioritize_hosts, prioritize_ports, prioritize_urls, prioritize_dict_records
from core.scope_classifier import build_scope_badge
from core.tasks import (
    dispatch_scan_pipeline,
    dispatch_stage1,
    dispatch_stage2,
    dispatch_stage3,
    dispatch_tool,
    dispatch_standalone_tool,
    BrokerConnectionError,
)

from datetime import datetime

# Safe environment loading for Google Gemini API
def get_gemini_api_key() -> Optional[str]:
    """Dynamically and securely fetches GEMINI_API_KEY from environment or .env file."""
    key = os.getenv("GEMINI_API_KEY")
    if not key:
        try:
            from dotenv import load_dotenv
            load_dotenv(override=False)
            key = os.getenv("GEMINI_API_KEY")
        except Exception:
            pass
    if not key:
        env_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
        if os.path.exists(env_file):
            try:
                with open(env_file, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith("GEMINI_API_KEY=") and not line.startswith("#"):
                            k = line.split("=", 1)[1].strip().strip('"').strip("'")
                            if k:
                                key = k
                                break
            except Exception:
                pass
    return key

GEMINI_API_KEY = get_gemini_api_key()

try:
    import warnings
    warnings.filterwarnings("ignore", category=FutureWarning)
    import google.generativeai as genai
    if GEMINI_API_KEY:
        genai.configure(api_key=GEMINI_API_KEY)
except ImportError:
    genai = None

from core.execution_engine import (
    _validate_session_override_items,
    run_stage1_pipeline,
    run_stage2_pipeline,
    run_stage3_pipeline,
    run_tool_in_session,
    get_tools_readiness_status,
)

tags_metadata = [
    {
        "name": "0. المصادقة وإدارة الصلاحيات (Authentication & RBAC)",
        "description": "تسجيل الحسابات، تسجيل الدخول الآمن، استخراج التوكنات (JWT)، والتحقق من صلاحيات المستخدمين وعزل البيانات."
    },
    {
        "name": "1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)",
        "description": "إدارة دورة حياة الفحص الشامل التلقائي، وتشغيل مراحله الثلاث، أو تشغيل أداة محددة داخل جلسة الفحص."
    },
    {
        "name": "2. نتائج واستخراج الأصول والثغرات (Findings & Assets)",
        "description": "استخراج وتصفية نتائج الفحص من أصول مكتشفة (نطاقات، منافذ، روابط، APIs) وقائمة الثغرات الأمنية."
    },
    {
        "name": "3. فحص الأدوات المستقلة (Independent Security Tools)",
        "description": "تشغيل كل أداة أمنية من الأدوات الست بشكل منفصل على هدف مخصص لاختبار النتائج بشكل فوري."
    }
]

from routers.auth import router as auth_router
from routers.standalone_nuclei import router as standalone_nuclei_router
from routers.standalone_tools import (
    router as standalone_tools_router,
    StandaloneSubfinderReq,
    StandaloneNaabuReq,
    StandaloneHttpxReq,
    StandaloneKiterunnerReq,
    StandaloneNucleiReq,
    StandaloneWapitiReq,
    OriginReconReq,
    SaveStandaloneReq,
)

app = FastAPI(
    title="YemenScan - منظومة الفحص الأمني السحابي",
    description="منصة آلية لإدارة سطح الهجوم وفحص واجهات برمجة التطبيقات وثغرات الويب وفق معايير OWASP و CVE",
    version="2.0.0",
    openapi_tags=tags_metadata
)

_cors_origins_env = os.getenv("CORS_ALLOWED_ORIGINS", "")
_allowed_origins = [o.strip() for o in _cors_origins_env.split(",") if o.strip()] if _cors_origins_env else [
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5555",
    "http://127.0.0.1:5555",
]

# Register Authentication & RBAC Router
app.include_router(auth_router, prefix="/api/auth")

# Register Independent Nuclei Scanning Router (mounted before legacy router)
app.include_router(standalone_nuclei_router)

# Register Standalone Independent Security Tools Router
app.include_router(standalone_tools_router)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")
FRONTEND_DIST = os.path.join(BASE_DIR, "frontend", "dist")
FRONTEND_ASSETS = os.path.join(FRONTEND_DIST, "assets")

os.makedirs(STATIC_DIR, exist_ok=True)
os.makedirs(TEMPLATES_DIR, exist_ok=True)

# Mount compiled React frontend assets if built
if os.path.exists(FRONTEND_ASSETS):
    app.mount("/assets", StaticFiles(directory=FRONTEND_ASSETS), name="frontend-assets")

class ScanRequest(BaseModel):
    domain: Optional[str] = None
    target: Optional[str] = None
    scan_profile: Optional[str] = "comprehensive"

class Stage1RunRequest(BaseModel):
    domain: Optional[str] = None

class SessionToolRunRequest(BaseModel):
    options: Optional[Dict[str, Any]] = None

class NucleiScanRequest(BaseModel):
    target: str
    category: Optional[str] = None

def sanitize_domain(v: str, check_dns: bool = True) -> str:
    """
    Sanitizes and validates a domain name using strict RFC syntax,
    valid TLD, and active DNS resolution checks.
    """
    try:
        clean, _ = validate_target_domain(v, check_dns=check_dns)
        return clean
    except TargetValidationError as e:
        raise HTTPException(status_code=e.status_code, detail=e.message)

@app.get("/", response_class=HTMLResponse)
def read_dashboard():
    """Serves the interactive YemenScan Security Dashboard with Authentication."""
    index_file = os.path.join(TEMPLATES_DIR, "index.html")
    if os.path.exists(index_file):
        with open(index_file, "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse("<h1>مرحباً بك في YemenScan</h1><p>جاري تجهيز لوحة التحكم...</p>")

@app.get("/react", response_class=HTMLResponse)
def read_react_dashboard():
    """Serves the React Vite frontend if compiled."""
    react_index = os.path.join(FRONTEND_DIST, "index.html")
    if os.path.exists(react_index):
        with open(react_index, "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse("<h1>React Build Not Found</h1>")

@app.on_event("startup")
def on_startup():
    """Ensure database tables exist and enrichment reference tables are seeded on startup."""
    try:
        Base.metadata.create_all(bind=engine)
        try:
            with SessionLocal() as db:
                if db.query(CWEDefinition).count() == 0:
                    from core.enrichment_service import seed_cwe_definitions_to_db
                    seed_cwe_definitions_to_db(db)
        except Exception as seed_err:
            print(f"[!] Note: Enrichment seed skipped on startup: {seed_err}", flush=True)
        print("[*] Database tables verified/created successfully.", flush=True)
    except Exception as e:
        print(f"[!] Warning: Database connection error on startup: {e}", flush=True)


def run_scan_pipeline_and_ingest(domain: str, scan_id: str):
    """
    Executes the full scanning pipeline and persists discovered
    assets, vulnerabilities, and status updates into the database.
    """
    try:
        run_full_pipeline(domain, scan_id)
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


class TargetValidationRequest(BaseModel):
    domain: Optional[str] = None
    target: Optional[str] = None


@app.post("/api/target/validate", include_in_schema=False)
def validate_target_endpoint(
    domain: Optional[str] = Query(None),
    target: Optional[str] = Query(None),
    request: Optional[TargetValidationRequest] = None
):
    """
    Pre-flight validation endpoint to verify domain syntax, public TLD,
    and active DNS resolution (A/AAAA records) BEFORE initiating a scan.
    """
    raw_target = None
    if isinstance(domain, str) and domain.strip():
        raw_target = domain.strip()
    elif isinstance(target, str) and target.strip():
        raw_target = target.strip()
    elif request:
        if isinstance(request.domain, str) and request.domain.strip():
            raw_target = request.domain.strip()
        elif isinstance(request.target, str) and request.target.strip():
            raw_target = request.target.strip()

    if not raw_target:
        raise HTTPException(
            status_code=400,
            detail="يرجى إدخال اسم النطاق أو الرابط المستهدف للتحقق منه."
        )

    safe_raw = redact_target_string(raw_target)
    try:
        decision = validate_target_decision(raw_target, check_dns=True, verify_lab_network=True)
        clean_domain = decision.effective_host
        resolved_ips = list(decision.resolved_ips)
        audit = decision.to_audit_dict()
        return {
            "status": "valid",
            "valid": True,
            "target_raw": safe_raw,
            "clean_domain": clean_domain,
            "normalized_target": audit["effective_destination"],
            "target_kind": decision.parsed.target_kind,
            "input_kind": decision.parsed.input_kind,
            "authorization_mode": decision.authorization.authorization_mode,
            "tool_compatibility": audit["tool_compatibility"],
            "resolved_ips": resolved_ips,
            "primary_ip": resolved_ips[0] if resolved_ips else None,
            "message": f"النطاق '{clean_domain}' صالح ونشط ومصرح بفحصه ({len(resolved_ips)} IP).",
            "ready_to_scan": True
        }
    except TargetValidationError as ve:
        return {
            "status": "invalid",
            "valid": False,
            "target_raw": safe_raw,
            "error": redact_target_string(ve.message),
            "error_code": ve.code,
            "target_kind": ve.target_kind,
            "authorization_mode": ve.authorization_mode,
            "ready_to_scan": False
        }
    except Exception as exc:
        return {
            "status": "invalid",
            "valid": False,
            "target_raw": safe_raw,
            "error": f"خطأ أثناء فحص النطاق عبر خوادم DNS: {redact_target_string(str(exc))}",
            "error_code": "DNS_ERROR",
            "ready_to_scan": False
        }


@app.get("/api/health", include_in_schema=False)
def get_system_health(db: Session = Depends(get_db)):
    """فحص سلامة النظام والاتصال بقاعدة البيانات PostgreSQL."""
    db_ok = False
    try:
        from sqlalchemy import text
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    return {
        "status": "healthy" if db_ok else "degraded",
        "database": "connected" if db_ok else "disconnected",
        "timestamp": datetime.utcnow().isoformat()
    }


def _owned_disk_scans(current_user: User) -> List[Dict[str, Any]]:
    """Disk scan summaries strictly owned by current_user (legacy/unowned never returned)."""
    try:
        return [
            s for s in list_all_scans()
            if s.get("owner_id") is not None and s.get("owner_id") == current_user.id
        ]
    except Exception:
        return []


@app.post("/api/scans/start", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
@app.post("/api/scan/start", include_in_schema=False)
def start_scan(
    background_tasks: BackgroundTasks,
    domain: Optional[str] = Query(None),
    scan_profile: Optional[str] = Query(None),
    request: Optional[ScanRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Starts an end-to-end security assessment across Phase 1, Phase 2, and Phase 3
    under the single Unified Comprehensive Sequential Policy ('comprehensive').
    Accepts target domain via query parameter ?domain=... OR JSON body {"domain": "..."}.
    Enforces strict RFC syntax, TLD/local-lab policy, and target authorization before starting.
    """
    from core.security_scan_planner import normalize_sequential_scan_policy
    target_raw = None
    effective_profile = normalize_sequential_scan_policy(scan_profile)

    if isinstance(domain, str) and domain.strip():
        target_raw = domain.strip()
    elif request:
        if isinstance(request.domain, str) and request.domain.strip():
            target_raw = request.domain.strip()
        elif isinstance(request.target, str) and request.target.strip():
            target_raw = request.target.strip()
        effective_profile = normalize_sequential_scan_policy(request.scan_profile or effective_profile)
        
    if not target_raw:
        raise HTTPException(
            status_code=400,
            detail="يرجى تحديد النطاق المستهدف عبر query parameter ?domain=... أو داخل الـ JSON body."
        )

    # 1. Unified Central Target Validation (Syntax, Policy/Lab Isolation, Live DNS & SSRF)
    try:
        decision = validate_target_decision(target_raw, check_dns=True, verify_lab_network=True)
    except TargetValidationError as ve:
        raise HTTPException(status_code=ve.status_code, detail=redact_target_string(ve.message))

    if decision.parsed.target_kind == "ipv6":
        raise HTTPException(
            status_code=400,
            detail=f"عنوان IPv6 غير مدعوم للتنفيذ الآلي عبر أدوات الفحص الحالية ({TargetErrorCode.TOOL_TARGET_TYPE_UNSUPPORTED}).",
        )

    clean_domain = decision.effective_host
    resolved_ips = list(decision.resolved_ips)
    target_spec = decision.to_audit_dict()

    trusted_owner_id: Optional[int] = getattr(current_user, "id", None) if current_user is not None else None
    if trusted_owner_id is None:
        try:
            trusted_owner_id = resolve_execution_owner_id(
                db,
                scan_id=None,
                authorization_mode=decision.authorization.authorization_mode,
            )
        except Exception as e:
            print(f"[!] Warning: Could not resolve dev execution owner: {e}", flush=True)

    if trusted_owner_id is not None and isinstance(target_spec.get("authorization"), dict):
        target_spec["authorization"]["owner_id"] = str(trusted_owner_id)

    # 2. Initialize Scan Session & Database Tracking (persisting trusted owner_id & redacted target_spec)
    scan_id = create_scan_session(clean_domain, owner_id=trusted_owner_id, target_spec=target_spec)

    try:
        create_target_and_session(db, clean_domain, scan_id, owner_id=trusted_owner_id)
    except Exception as e:
        print(f"[!] Warning: Could not register scan session in DB: {e}", flush=True)

    print(f"\n[*] تم التحقق بنجاح من الهدف ({clean_domain} -> {resolved_ips}, mode={decision.authorization.authorization_mode}). تشغيل أدوات الفحص في الخلفية (profile={effective_profile})...", flush=True)
    
    # 3. Pass to distributed execution (Celery worker with BackgroundTasks fallback)
    dispatch_scan_pipeline(clean_domain, scan_id, scan_profile=effective_profile, background_tasks=background_tasks)
    
    return {
        "status": "success",
        "scan_id": scan_id,
        "target_domain": clean_domain,
        "normalized_target": target_spec["effective_destination"],
        "target_kind": decision.parsed.target_kind,
        "authorization_mode": decision.authorization.authorization_mode,
        "resolved_ips": resolved_ips,
        "scan_profile": effective_profile,
        "message": f"تم التحقق بنجاح من الهدف '{clean_domain}'. بدأت منظومة الفحص الأمني العمل في الخلفية.",
        "phases": [
            "المرحلة الأولى: Subfinder (النطاقات) + Naabu (المنافذ)",
            "المرحلة الثانية: HTTPX (الخدمات الحية) + Kiterunner (واجهات الـ APIs)",
            "المرحلة الثالثة: Nuclei (CVEs و OWASP API) + Wapiti (DAST)"
        ]
    }


@app.post("/api/scans/{scan_id}/stop", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
@app.post("/api/scan/{scan_id}/stop", include_in_schema=False)
@app.post("/api/scan/stop", include_in_schema=False)
def stop_scan_endpoint(
    scan_id: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    إيقاف عملية الفحص الجارية فوراً وإنهاء كافة العمليات والأدوات والحاويات التابعة لها.
    """
    if not scan_id:
        all_scans = _owned_disk_scans(current_user)
        if all_scans:
            # Prefer stopping an actively running scan
            running_scans = [s for s in all_scans if not s.get("is_completed") and s.get("current_stage") != "stopped"]
            if running_scans:
                scan_id = running_scans[0]["scan_id"]
            else:
                scan_id = all_scans[0]["scan_id"]
        else:
            raise HTTPException(status_code=404, detail="لا توجد عمليات فحص مسجلة.")

    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    from core.session import stop_scan_session
    pre_stop_task_id = None
    try:
        from core.scan_lifecycle import ExecutionManifestStore
        pre_manifest = ExecutionManifestStore.load(get_session_dir(scan_id), scan_id=scan_id)
        pre_stop_task_id = pre_manifest.get("expected_task_id")
    except Exception:
        pre_stop_task_id = None

    stop_scan_session(scan_id, reason="user_requested")

    finalizing = False
    try:
        from core.scan_lifecycle import ExecutionManifestStore, ScanExecutionLease
        from core.celery_app import celery_app, is_celery_broker_reachable
        manifest = ExecutionManifestStore.load(get_session_dir(scan_id), scan_id=scan_id)
        finalizing = ScanExecutionLease.is_actively_locked(scan_id, get_session_dir(scan_id))
        exp_tid = (
            pre_stop_task_id
            or manifest.get("expected_task_id")
            or (manifest.get("last_cancellation") or {}).get("superseded_task_id")
        )
        if exp_tid and is_celery_broker_reachable():
            celery_app.control.revoke(exp_tid, terminate=False)
    except Exception:
        pass

    try:
        cur_prog = status.get("progress_percentage")
        complete_scan_session(
            db,
            scan_id,
            status="stopped",
            progress=int(cur_prog) if cur_prog is not None else None,
            stats_summary={
                "execution_finished": not finalizing,
                "finalization_in_progress": finalizing,
                "resume_eligible": not finalizing,
                "terminal_reason": "user_requested",
            },
        )
    except Exception as e:
        print(f"[!] Warning: failed to mark session stopped in DB: {e}", flush=True)

    return {
        "status": "success",
        "scan_id": scan_id,
        "finalization_in_progress": finalizing,
        "resume_eligible": not finalizing,
        "message": (
            f"تم إرسال أمر إيقاف الفحص '{scan_id}'؛ جاري تنظيف الموارد ونشر النتائج النهائية."
            if finalizing else f"تم إيقاف عملية الفحص '{scan_id}' بنجاح."
        ),
    }


@app.post("/api/scans/{scan_id}/resume", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
@app.post("/api/scan/{scan_id}/resume", include_in_schema=False)
@app.post("/api/scan/resume", include_in_schema=False)
def resume_scan_endpoint(
    background_tasks: BackgroundTasks,
    scan_id: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    استئناف عملية فحص متوقفة أو مقاطعة من نقطة التوقف مباشرة دون إعادة تنفيذ الأدوات المكتملة مسبقاً.
    """
    if not scan_id:
        all_scans = _owned_disk_scans(current_user)
        if all_scans:
            # Prefer stopped or interrupted scans
            stopped_scans = [s for s in all_scans if s.get("status") in ("stopped", "cancelled", "partial", "failed") or s.get("current_stage") == "stopped"]
            if stopped_scans:
                scan_id = stopped_scans[0]["scan_id"]
            else:
                scan_id = all_scans[0]["scan_id"]
        else:
            raise HTTPException(status_code=404, detail="لا توجد عمليات فحص مسجلة.")

    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    target_domain = status.get("target_domain")
    if not target_domain:
        session_record = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        if session_record and session_record.target:
            target_domain = getattr(session_record.target, "domain_name", None) or getattr(session_record.target, "domain", None)
        if not target_domain:
            raise HTTPException(status_code=400, detail="تعذر تحديد النطاق المستهدف لجلسة الفحص.")

    session_dir = get_session_dir(scan_id)
    try:
        get_session_execution_context(session_dir)
        validate_target_decision(target_domain, check_dns=False, verify_lab_network=True)
    except TargetValidationError as ve:
        raise HTTPException(status_code=ve.status_code, detail=ve.message)

    from core.security_scan_planner import SecurityScanPlanner, normalize_sequential_scan_policy
    from core.scan_lifecycle import (
        ExecutionManifestStore,
        _get_accumulated_consumed_seconds,
        authorize_manual_resume,
        compute_adaptive_lifecycle_budget,
        rollback_manual_resume_dispatch,
    )
    from core.tasks import BrokerConnectionError

    scan_profile = normalize_sequential_scan_policy(None)
    profile_cfg = SecurityScanPlanner().get_profile_config(scan_profile)
    manifest_snapshot = ExecutionManifestStore.load(session_dir, scan_id=scan_id, domain=target_domain)
    completed_cp = [
        k for k, v in (manifest_snapshot.get("checkpoints") or {}).items()
        if isinstance(v, dict) and v.get("status") in ("completed", "success", "empty", "not_applicable")
    ]
    budget_plan = compute_adaptive_lifecycle_budget(
        profile_cfg,
        session_dir=session_dir,
        completed_stages=completed_cp,
        continuations_used=int(manifest_snapshot.get("continuations_used") or 0),
        consumed_seconds=_get_accumulated_consumed_seconds(session_dir, manifest_snapshot),
    )
    new_task_id = str(uuid.uuid4())

    decision = authorize_manual_resume(
        session_dir=session_dir,
        scan_id=scan_id,
        domain=target_domain,
        task_id=new_task_id,
        scan_profile=scan_profile,
        budget_plan=budget_plan,
        requested_by=str(getattr(current_user, "id", "user")),
    )
    if not decision.get("eligible"):
        if decision.get("reason") == "already_running":
            return {
                "status": "already_running",
                "scan_id": scan_id,
                "message": "عملية الفحص قيد التشغيل بالفعل.",
            }
        reason_map = {
            "execution_in_progress": "لا يمكن استئناف الفحص بينما لا تزال المحاولة السابقة نشطة أو تحتفظ بالملكية.",
            "finalization_in_progress": "الفحص قيد تنظيف الموارد ونشر النتائج النهائية؛ يرجى الانتظار حتى اكتمال الإنهاء.",
            "publication_in_progress": "نشر النتائج ما زال قيد التنفيذ؛ لا يمكن الاستئناف قبل اكتمال النشر.",
            "continuation_in_progress": "توجد شريحة استكمال تلقائية قيد التسليم بالفعل.",
            "resume_already_dispatched": "تم إرسال مهمة استئناف بالفعل وهي بانتظار بدء التنفيذ.",
            "scan_already_completed": "الفحص مكتمل بالفعل ولا يحتاج إلى استئناف.",
        }
        rsn = str(decision.get("reason") or "not_eligible")
        raise HTTPException(status_code=409, detail=reason_map.get(rsn, f"الاستئناف غير متاح حاليًا ({rsn})."))

    try:
        session_record = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        if session_record:
            session_record.status = "running"
            session_record.completed_at = None
            db.commit()
    except Exception as e:
        print(f"[!] Warning: failed to update DB session status on resume: {e}", flush=True)

    try:
        dispatch_scan_pipeline(
            target_domain,
            scan_id,
            scan_profile=scan_profile,
            background_tasks=background_tasks,
            resume=True,
            pre_recorded_task_id=new_task_id,
            allow_in_process_fallback=False,
        )
    except BrokerConnectionError as disp_exc:
        rollback_manual_resume_dispatch(
            session_dir=session_dir,
            scan_id=scan_id,
            task_id=new_task_id,
            previous_status=str(decision.get("previous_status") or "stopped"),
            previous_progress=decision.get("previous_progress"),
            reason="resume_broker_unavailable",
        )
        try:
            session_record = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
            if session_record:
                session_record.status = str(decision.get("previous_status") or "stopped")
                db.commit()
        except Exception:
            pass
        raise HTTPException(
            status_code=503,
            detail="تعذر إرسال مهمة الاستئناف إلى Celery/Redis؛ تمت استعادة الحالة السابقة بأمان. يرجى المحاولة لاحقًا.",
        ) from disp_exc

    return {
        "status": "success",
        "scan_id": scan_id,
        "task_id": new_task_id,
        "resume_epoch": decision.get("resume_epoch"),
        "target_domain": target_domain,
        "message": f"تم استئناف عملية الفحص '{scan_id}' بنجاح من نقطة التوقف."
    }



@app.delete("/api/scans/{scan_id}", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
def delete_scan_endpoint(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """حذف جلسة فحص وكافة بياناتها وأصولها المكتشفة وثغراتها من قاعدة البيانات (للمالك فقط)."""
    authorize_scan_access(db, scan_id, current_user)
    session = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    db.delete(session)
    db.commit()

    return {
        "status": "success",
        "scan_id": scan_id,
        "message": f"تم حذف جلسة الفحص '{scan_id}' وكافة بياناتها بنجاح."
    }


@app.post("/api/scans/{scan_id}/stages/stage1", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
def run_stage1_endpoint(
    scan_id: str,
    background_tasks: BackgroundTasks,
    req: Optional[Stage1RunRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """تشغيل المرحلة الأولى فقط (Subfinder + Naabu) لجلسة الفحص المحددة."""
    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    bound_domain = status.get("target_domain")
    requested_domain = req.domain.strip() if (req and req.domain and req.domain.strip()) else None
    domain = bound_domain or requested_domain
    if not domain:
        raise HTTPException(status_code=400, detail="يرجى إرسال النطاق المستهدف للمرحلة الأولى.")

    try:
        get_session_execution_context(get_session_dir(scan_id))
        if requested_domain and bound_domain:
            p_req = parse_and_normalize_target(requested_domain)
            p_bnd = parse_and_normalize_target(bound_domain)
            if p_req.normalized_host != p_bnd.normalized_host:
                raise HTTPException(
                    status_code=403,
                    detail=f"تم رفض تبديل الهدف في المرحلة الأولى: الهدف المطلوب '{requested_domain}' لا يطابق هدف الجلسة '{bound_domain}'.",
                )
        decision = validate_target_decision(domain, check_dns=False, verify_lab_network=True)
        clean_domain = decision.effective_host
    except TargetValidationError as ve:
        raise HTTPException(status_code=ve.status_code, detail=ve.message)

    try:
        dispatch_stage1(scan_id, clean_domain, background_tasks=background_tasks)
    except TargetValidationError as ve:
        raise HTTPException(status_code=ve.status_code, detail=ve.message)
    return {
        "status": "started",
        "scan_id": scan_id,
        "stage": "stage1_discovery",
        "target_domain": clean_domain,
        "message": "بدأ تنفيذ المرحلة الأولى (الاستكشاف وفحص المنافذ) في الخلفية."
    }


@app.post("/api/scans/{scan_id}/stages/stage2", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
def run_stage2_endpoint(
    scan_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """تشغيل المرحلة الثانية فقط (HTTPX + Kiterunner) لجلسة الفحص المحددة."""
    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    try:
        get_session_execution_context(get_session_dir(scan_id))
        if status.get("target_domain"):
            validate_target_decision(status["target_domain"], check_dns=False, verify_lab_network=True)
    except TargetValidationError as ve:
        raise HTTPException(status_code=ve.status_code, detail=ve.message)

    dispatch_stage2(scan_id, background_tasks=background_tasks)
    return {
        "status": "started",
        "scan_id": scan_id,
        "stage": "stage2_web_probing",
        "message": "بدأ تنفيذ المرحلة الثانية (فحص خدمات الويب واستكشاف APIs) في الخلفية."
    }


@app.post("/api/scans/{scan_id}/stages/stage3", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
def run_stage3_endpoint(
    scan_id: str,
    background_tasks: BackgroundTasks,
    scan_profile: Optional[str] = Query("comprehensive", description="Unified comprehensive sequential policy"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """تشغيل المرحلة الثالثة (Nuclei الشامل + Wapiti التكاملي) وفق السياسة الشاملة الموحدة."""
    from core.security_scan_planner import normalize_sequential_scan_policy
    effective_profile = normalize_sequential_scan_policy(scan_profile)

    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    try:
        get_session_execution_context(get_session_dir(scan_id))
        if status.get("target_domain"):
            validate_target_decision(status["target_domain"], check_dns=False, verify_lab_network=True)
    except TargetValidationError as ve:
        raise HTTPException(status_code=ve.status_code, detail=ve.message)

    dispatch_stage3(scan_id, scan_profile=effective_profile, background_tasks=background_tasks)
    return {
        "status": "started",
        "scan_id": scan_id,
        "stage": "stage3_vulnerabilities",
        "scan_profile": effective_profile,
        "message": f"بدأ تنفيذ المرحلة الثالثة (فحص الثغرات الأمنية المتكامل) بملف تعريف [{effective_profile.upper()}] في الخلفية."
    }


@app.post("/api/scans/{scan_id}/tools/{tool_name}", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
def run_session_tool_endpoint(
    scan_id: str,
    tool_name: str,
    background_tasks: BackgroundTasks,
    req: Optional[SessionToolRunRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """تشغيل أداة محددة داخل جلسة الفحص (subfinder, naabu, httpx, kiterunner, nuclei, wapiti)."""
    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    valid_tools = ["subfinder", "naabu", "httpx", "kiterunner", "nuclei", "wapiti"]
    if tool_name.lower() not in valid_tools:
        raise HTTPException(
            status_code=400,
            detail=f"الأداة غير معروفة: '{tool_name}'. الأدوات المتاحة هي: {', '.join(valid_tools)}"
        )

    opts = req.options if req else {}
    session_dir = get_session_dir(scan_id)
    bound_domain = status.get("target_domain")
    try:
        exec_ctx = get_session_execution_context(session_dir)
        if bound_domain:
            validate_target_decision(bound_domain, check_dns=False, verify_lab_network=True)
        if opts and isinstance(opts, dict):
            if opts.get("targets"):
                opts = dict(opts)
                opts["targets"] = _validate_session_override_items(list(opts["targets"]), session_dir, bound_domain, exec_ctx)
            if opts.get("urls"):
                opts = dict(opts)
                opts["urls"] = _validate_session_override_items(list(opts["urls"]), session_dir, bound_domain, exec_ctx)
    except TargetValidationError as ve:
        raise HTTPException(status_code=ve.status_code, detail=ve.message)

    dispatch_tool(scan_id, tool_name.lower(), opts, background_tasks=background_tasks)
    return {
        "status": "started",
        "scan_id": scan_id,
        "tool": tool_name.lower(),
        "message": f"بدأ تشغيل الأداة '{tool_name}' داخل جلسة الفحص في الخلفية."
    }


@app.get("/api/scans", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
def get_all_scans(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Returns ONLY the authenticated user's own scan sessions (legacy unowned sessions are isolated)."""
    from sqlalchemy import func, case
    from sqlalchemy.orm import joinedload

    # Read disk scan statuses once to avoid duplicate filesystem scans
    disk_scans: List[Dict[str, Any]] = []
    disk_by_id: Dict[str, Dict[str, Any]] = {}
    try:
        disk_scans = _owned_disk_scans(current_user)
        disk_by_id = {ds["scan_id"]: ds for ds in disk_scans if ds.get("scan_id")}
    except Exception as disk_err:
        print(f"[!] Warning: failed to list disk scans: {disk_err}", flush=True)

    scans_list = []
    try:
        db_sessions = (
            filter_by_ownership(
                db.query(ScanSessions)
                .options(joinedload(ScanSessions.target))
                .join(Targets, ScanSessions.target_id == Targets.id),
                ScanSessions,
                current_user,
            )
            .order_by(ScanSessions.started_at.desc())
            .all()
        )

        # Pre-aggregate findings and assets in 2 SQL queries (avoids N+1 lazy loading)
        vuln_counts: Dict[str, Dict[str, int]] = {}
        for scan_id_val, sev_val, cnt in (
            db.query(
                VulnerabilityFindings.scan_id,
                func.lower(func.coalesce(VulnerabilityFindings.severity, "info")),
                func.count(VulnerabilityFindings.id),
            )
            .group_by(VulnerabilityFindings.scan_id, func.lower(func.coalesce(VulnerabilityFindings.severity, "info")))
            .all()
        ):
            bucket = vuln_counts.setdefault(
                scan_id_val, {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "_total": 0}
            )
            bucket["_total"] += cnt
            if sev_val in bucket:
                bucket[sev_val] += cnt

        asset_counts: Dict[str, Dict[str, int]] = {}
        for scan_id_val, live_cnt, api_cnt in (
            db.query(
                Assets.scan_id,
                func.sum(case((Assets.is_api == False, 1), else_=0)),
                func.sum(case((Assets.is_api == True, 1), else_=0)),
            )
            .group_by(Assets.scan_id)
            .all()
        ):
            asset_counts[scan_id_val] = {
                "live_urls_count": int(live_cnt or 0),
                "api_endpoints_count": int(api_cnt or 0),
            }

        for s in db_sessions:
            disk_info = disk_by_id.get(s.scan_id) or {}
            is_completed = (
                s.status in ("completed", "failed", "stopped", "cancelled", "partial", "timed_out", "blocked_no_targets")
                or bool(disk_info.get("is_completed", False))
            )
            if s.status == "interrupted":
                is_completed = False
            current_stage = disk_info.get("current_stage") or s.current_stage or s.status
            progress = disk_info.get(
                "progress",
                s.progress if s.progress is not None else (100 if s.status == "completed" else (0 if s.status == "pending" else 50)),
            )

            stats = disk_info.get("stats") or (s.stats_summary if isinstance(s.stats_summary, dict) else None)
            if not stats or not stats.get("vulnerabilities_count"):
                vc = vuln_counts.get(s.scan_id, {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "_total": 0})
                ac = asset_counts.get(s.scan_id, {"live_urls_count": 0, "api_endpoints_count": 0})
                base_stats = stats if isinstance(stats, dict) else {}
                stats = {
                    "subdomains_count": base_stats.get("subdomains_count", 0),
                    "open_ports_count": base_stats.get("open_ports_count", 0),
                    "live_urls_count": base_stats.get("live_urls_count", ac["live_urls_count"]),
                    "api_endpoints_count": base_stats.get("api_endpoints_count", ac["api_endpoints_count"]),
                    "vulnerabilities_count": vc["_total"],
                    "vuln_by_severity": {
                        "critical": vc["critical"],
                        "high": vc["high"],
                        "medium": vc["medium"],
                        "low": vc["low"],
                        "info": vc["info"],
                    },
                }

            scans_list.append({
                "scan_id": s.scan_id,
                "target_domain": s.target.domain_name if s.target else "unknown",
                "created_at": s.started_at.isoformat() if s.started_at else disk_info.get("created_at", ""),
                "status": s.status or disk_info.get("status") or current_stage,
                "current_stage": current_stage,
                "progress": progress,
                "is_completed": is_completed,
                "has_error": disk_info.get("has_error", s.status in ("failed", "partial")),
                "stats": stats,
            })
    except Exception as e:
        print(f"[!] Warning: failed to retrieve scans from DB: {e}", flush=True)

    # Merge any scans on disk not yet in the DB
    existing_ids = {s["scan_id"] for s in scans_list}
    for ds in disk_scans:
        if ds["scan_id"] not in existing_ids:
            scans_list.append(ds)

    return {
        "status": "success",
        "scans": scans_list
    }

@app.get("/api/scans/{scan_id}/status", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
@app.get("/api/scan/{scan_id}/status", include_in_schema=False)
@app.get("/api/scan/status", include_in_schema=False)
def get_scan_status(
    scan_id: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Retrieves real-time execution progress, current tool, and metrics (owner only)."""
    if not scan_id:
        try:
            latest_session = (
                filter_by_ownership(db.query(ScanSessions), ScanSessions, current_user)
                .order_by(ScanSessions.started_at.desc())
                .first()
            )
            if latest_session:
                scan_id = latest_session.scan_id
        except Exception:
            pass

        if not scan_id:
            all_scans = _owned_disk_scans(current_user)
            if all_scans:
                scan_id = all_scans[0]["scan_id"]
            else:
                raise HTTPException(status_code=404, detail="لا توجد عمليات فحص مسجلة حتى الآن.")

    authorize_scan_access(db, scan_id, current_user)

    status = get_status(scan_id)
    if isinstance(status, dict) and str(status.get("status") or "").strip().lower() in ("running", "queued", "pending"):
        try:
            from core.scan_lifecycle import reconcile_stranded_scan_status
            _rec = reconcile_stranded_scan_status(
                get_session_dir(scan_id),
                scan_id,
                db_session_factory=SessionLocal,
            )
            if isinstance(_rec, dict) and _rec.get("reconciled"):
                status = get_status(scan_id) or status
        except Exception:
            pass
    if not status:
        try:
            db_session = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
            if db_session:
                stats = db_session.stats_summary
                if not stats:
                    subdomains = {extract_normalized_host(a.url) for a in db_session.assets if a.url}
                    subdomains.discard("")
                    stats = {
                        "subdomains_count": len(subdomains),
                        "live_urls_count": len([a for a in db_session.assets if not a.is_api]),
                        "api_endpoints_count": len([a for a in db_session.assets if a.is_api]),
                        "vulnerabilities_count": len(db_session.findings),
                    }
                is_term_db = db_session.status in ("completed", "failed", "stopped", "cancelled", "partial", "timed_out", "blocked_no_targets", "interrupted")
                status = {
                    "scan_id": db_session.scan_id,
                    "target_domain": db_session.target.domain_name if db_session.target else "unknown",
                    "current_stage": db_session.current_stage or db_session.status,
                    "current_tool": "none" if is_term_db else (stats.get("current_tool") if isinstance(stats, dict) else "none"),
                    "progress_percentage": db_session.progress,
                    "is_completed": db_session.status in ("completed", "failed", "stopped", "cancelled", "partial", "timed_out", "blocked_no_targets"),
                    "execution_finished": is_term_db,
                    "scan_completed_fully": db_session.status == "completed",
                    "active_attempt_id": None if is_term_db else (stats.get("active_attempt_id") if isinstance(stats, dict) else None),
                    "published_attempt_id": stats.get("published_attempt_id") if isinstance(stats, dict) else None,
                    "terminal_reason": stats.get("terminal_reason") if isinstance(stats, dict) else None,
                    "final_status": db_session.status,
                    "execution_evidence_complete": (
                        (stats.get("nuclei_execution_summary") or {}).get("execution_evidence_complete")
                        if isinstance(stats, dict) and isinstance(stats.get("nuclei_execution_summary"), dict)
                        else None
                    ),
                    "status": db_session.status,
                    "stats": stats,
                    "created_at": db_session.started_at.isoformat() if db_session.started_at else "",
                    "logs": db_session.execution_logs or [],
                }
        except Exception as e:
            print(f"[!] Warning: DB status query error: {e}", flush=True)

    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    # Normalize terminal identity/tool consistency on read without mutating non-terminal scans
    try:
        st_name = str(status.get("status") or "").strip().lower()
        if st_name in ("completed", "failed", "stopped", "cancelled", "partial", "timed_out", "blocked_no_targets", "interrupted"):
            status["current_tool"] = "none"
            from core.scan_lifecycle import ExecutionManifestStore
            cur_manifest = ExecutionManifestStore.load(get_session_dir(scan_id), scan_id=scan_id)
            if cur_manifest.get("active_attempt_id") is None:
                status["active_attempt_id"] = None
    except Exception:
        pass

    # Enrich status with real-time WAF bypass intelligence
    try:
        from core.origin_recon import load_waf_bypass_info
        waf_info = load_waf_bypass_info(get_session_dir(scan_id))
        if waf_info and waf_info.get("status") != "none":
            status["waf_bypass"] = waf_info
    except Exception:
        pass

    return {
        "status": "success",
        "data": status
    }

@app.get("/api/scans/{scan_id}/results", tags=["2. نتائج واستخراج الأصول والثغرات (Findings & Assets)"])
@app.get("/api/scan/{scan_id}/results", include_in_schema=False)
@app.get("/api/scan/results", include_in_schema=False)
def get_scan_results(
    scan_id: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Returns live web URLs (HTTPX) isolated strictly by scan session (owner only).
    If scan_id is omitted, returns results from the user's latest owned scan session.
    """
    file_path = None
    active_scan_id = scan_id
    if scan_id:
        authorize_scan_access(db, scan_id, current_user)

    if scan_id:
        session_dir = get_session_dir(scan_id)
        cand = os.path.join(session_dir, "active_urls.json")
        if os.path.exists(cand):
            file_path = cand
    else:
        all_scans = _owned_disk_scans(current_user)
        if all_scans:
            active_scan_id = all_scans[0]["scan_id"]
            cand = os.path.join(get_session_dir(active_scan_id), "active_urls.json")
            if os.path.exists(cand):
                file_path = cand
                
    if not file_path or not os.path.exists(file_path):
        return {
            "status": "success",
            "scan_id": active_scan_id,
            "total_urls_found": 0,
            "data": []
        }
    
    try:
        results = []
        with open(file_path, "r", encoding="utf-8", errors="replace") as file:
            for line in file:
                if line.strip():
                    try:
                        rec = json.loads(line.strip())
                        if "scope_badge" not in rec:
                            rec["scope_badge"] = build_scope_badge(
                                scope_tag=rec.get("scope_tag"),
                                is_third_party=bool(rec.get("is_third_party", False)),
                                provider=rec.get("provider"),
                                redirect_url=rec.get("redirect_url")
                            )
                        results.append(rec)
                    except Exception:
                        pass
                        
        stat = get_status(active_scan_id) if active_scan_id else {}
        target_domain = (stat or {}).get("target_domain", "")
        results = prioritize_dict_records(results, target_domain, key="url")

        in_scope_count = sum(1 for r in results if not r.get("is_third_party"))
        third_party_count = len(results) - in_scope_count

        return {
            "status": "success",
            "scan_id": active_scan_id,
            "total_urls_found": len(results),
            "in_scope_count": in_scope_count,
            "third_party_count": third_party_count,
            "data": results
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"خطأ أثناء قراءة النتائج: {str(e)}")

def _serialize_cve_catalog_summary(cat: VulnerabilityCatalog) -> Dict[str, Any]:
    """Serializes a single independent CVE catalog record with full reference provenance."""
    return {
        "cve_id": cat.cve_id,
        "vuln_status": cat.vuln_status,
        "is_disputed": bool(cat.is_disputed),
        "cvss_score": cat.cvss_score,
        "cvss_vector": cat.cvss_vector,
        "cvss_version": cat.cvss_version,
        "cvss_severity": cat.cvss_severity,
        "cvss_source": cat.cvss_source,
        "cvss_source_type": cat.cvss_source_type,
        "cvss_reference_url": cat.cvss_reference_url,
        "cvss_fetched_at": cat.cvss_fetched_at.isoformat() if cat.cvss_fetched_at else None,
        "cvss_last_modified": cat.cvss_last_modified,
        "cvss_status": cat.cvss_status,
        "cvss_assessments": cat.cvss_assessments or [],
        "cwe_id": cat.cwe_id,
        "cwe_ids": cat.cwe_ids or ([cat.cwe_id] if cat.cwe_id else []),
        "cwe_status": cat.cwe_status,
        "nvd_cwe_placeholders": cat.nvd_cwe_placeholders or [],
        "owasp_2025_categories": cat.owasp_2025_categories or [],
        "owasp_2021_categories": cat.owasp_2021_categories or [],
        "owasp_status": cat.owasp_status,
        "is_cisa_kev": cat.is_cisa_kev,
        "kev_status": cat.kev_status,
        "cisa_kev_date_added": cat.cisa_kev_date_added,
        "cisa_kev_due_date": cat.cisa_kev_due_date,
        "cisa_ransomware_use": cat.cisa_ransomware_use,
        "epss_score": cat.epss_score,
        "epss_percentile": cat.epss_percentile,
        "epss_date": cat.epss_date,
        "epss_status": cat.epss_status,
        "enrichment_status": cat.enrichment_status,
        "enrichment_source": cat.enrichment_source,
        "source_provenance": cat.source_provenance,
    }


def _serialize_finding_with_catalog(
    finding: VulnerabilityFindings,
    catalog: Optional[VulnerabilityCatalog],
    db: Optional[Session] = None,
    include_normalizer_fallback: bool = True,
) -> Dict[str, Any]:
    """
    Unified DB-First Serializer for VulnerabilityFindings + VulnerabilityCatalog
    + FindingCVELink (multi-CVE independent reference records).

    POLICY:
      - Official Reference Data First: CVSS, EPSS, KEV, CWE, and OWASP come strictly
        from official PostgreSQL reference records (zero fabricated values, zero P1-P5).
      - Strictly separates scanner_severity, cvss_severity, effective_severity, severity_source.
      - Applies OWASP API Security Top 10:2023 ONLY when finding.is_api_context is True.
    """
    from core.cvss_validator import (
        normalize_scanner_severity,
        resolve_effective_severity,
        validate_scanner_published_cvss,
    )
    from core.cwe_owasp_kb import (
        WAPITI_CWE_REVIEW_NOTES,
        evaluate_cwe_mapping_policy,
        evaluate_official_cwe_definition_review,
        resolve_evidence_based_owasp,
    )
    from core.vuln_normalizer import classify_finding_category

    raw = finding.raw_output if isinstance(finding.raw_output, dict) else {}
    is_api_ctx = bool(getattr(finding, "is_api_context", False) or raw.get("is_api_context", False))

    # Load independent multi-CVE records linked via finding_cve_links
    cve_references: List[Dict[str, Any]] = []
    cve_ids: List[str] = []
    if db is not None and finding.id is not None:
        try:
            link_rows = (
                db.query(FindingCVELink, VulnerabilityCatalog)
                .join(VulnerabilityCatalog, FindingCVELink.catalog_id == VulnerabilityCatalog.id)
                .filter(FindingCVELink.finding_id == finding.id)
                .order_by(FindingCVELink.is_primary.desc(), FindingCVELink.id.asc())
                .all()
            )
            for lnk, linked_cat in link_rows:
                cve_references.append(_serialize_cve_catalog_summary(linked_cat))
                if linked_cat.cve_id and linked_cat.cve_id not in cve_ids:
                    cve_ids.append(linked_cat.cve_id)
        except Exception:
            pass

    cve_id = (catalog.cve_id if catalog else None) or (cve_ids[0] if cve_ids else None)
    if cve_id and cve_id not in cve_ids:
        cve_ids.insert(0, cve_id)
    if catalog and catalog.cve_id and not cve_references:
        cve_references.append(_serialize_cve_catalog_summary(catalog))

    info_raw = raw.get("info") if isinstance(raw.get("info"), dict) else {}
    title = (catalog.title if catalog else None) or raw.get("title", "Unknown Vulnerability")
    desc = raw.get("description") or (catalog.description if catalog else None) or ""

    cat_prov = (catalog.source_provenance or {}) if catalog and isinstance(catalog.source_provenance, dict) else {}
    cwe_prov = cat_prov.get("cwe") or cat_prov.get("mitre_cwe") or {}
    raw_cwe_ids = list(catalog.cwe_ids or []) if catalog and catalog.cwe_ids else ([catalog.cwe_id] if catalog and catalog.cwe_id else [])
    scanner_cwe_ids = list(raw.get("scanner_cwe_ids") or cwe_prov.get("scanner_cwe_ids") or raw_cwe_ids)
    cwe_mapping_source = raw.get("cwe_mapping_source") or cwe_prov.get("cwe_mapping_source") or ("official_cve_catalog" if cve_id else None)
    cwe_mapping_method = raw.get("cwe_mapping_method") or cwe_prov.get("cwe_mapping_method") or cwe_mapping_source
    cwe_context_text = " ".join(
        str(p).strip() for p in (title, desc, catalog.description if catalog else None) if p and str(p).strip()
    )
    cwe_policy = evaluate_cwe_mapping_policy(
        raw_cwe_ids,
        mapping_source=cwe_mapping_source,
        approved_review_cwes=(
            set(WAPITI_CWE_REVIEW_NOTES.keys())
            if str(cwe_mapping_source or "").startswith("wapiti_") or "wapiti" in str(finding.source or "").lower()
            else None
        ),
        trust_allowed_with_review=bool(cve_id),
        extra_review_notes=list(raw.get("cwe_review_notes") or cwe_prov.get("cwe_review_notes") or []),
        context_text=cwe_context_text,
        mapping_method=cwe_mapping_method,
    )
    cwe_ids = list(cwe_policy["approved_cwe_ids"])
    cwe_id = cwe_policy["cwe_id"]
    cwe_status = (
        catalog.cwe_status
        if (catalog and catalog.cwe_status in ("PENDING", "NOT_APPLICABLE", "DISCOURAGED", "PROHIBITED", "NEEDS_REVIEW", "UNMAPPED") and not cwe_ids)
        else cwe_policy["cwe_status"]
    )
    cwe_mapping_usage = raw.get("cwe_mapping_usage") or cwe_prov.get("cwe_mapping_usage") or cwe_policy["cwe_mapping_usage"]
    cwe_review_notes = list(cwe_policy["cwe_review_notes"])
    cwe_assessments = list(raw.get("cwe_assessments") or cwe_prov.get("cwe_assessments") or cwe_policy["cwe_assessments"])
    csp_violation_types = list(raw.get("csp_violation_types") or [])
    nvd_cwe_placeholders = list(catalog.nvd_cwe_placeholders or []) if catalog else []

    if not cve_id and not cwe_ids and (not catalog or catalog.enrichment_status != "QUARANTINED_TEST"):
        def_review = evaluate_official_cwe_definition_review(raw)
        if def_review:
            if def_review.get("csp_violation_types") and not csp_violation_types:
                csp_violation_types = list(def_review["csp_violation_types"])
            for note in (def_review.get("cwe_review_notes") or []):
                if note and note not in cwe_review_notes:
                    cwe_review_notes.append(note)
            if def_review.get("approved_cwe_ids"):
                cwe_ids = list(def_review["approved_cwe_ids"])
                cwe_id = def_review["cwe_id"]
                cwe_status = "VERIFIED"
                cwe_mapping_usage = def_review.get("cwe_mapping_usage") or "Allowed"
                cwe_mapping_source = def_review.get("cwe_mapping_source") or "official_cwe_definition_review"
                cwe_mapping_method = def_review.get("cwe_mapping_method") or "official_cwe_definition_review"
                for a_item in (def_review.get("cwe_assessments") or []):
                    if a_item not in cwe_assessments:
                        cwe_assessments.append(a_item)
            elif cwe_status not in ("DISCOURAGED", "PROHIBITED") and def_review.get("cwe_status"):
                cwe_status = def_review["cwe_status"]

    # Official Reference CVSS (ONLY from verified/stale official catalog; NEVER from scanner hints
    # and NEVER exposing an internally conflicted score as a verified primary display score)
    cvss_prov_pre = (catalog.source_provenance or {}).get("cvss", {}) if catalog and isinstance(catalog.source_provenance, dict) else {}
    has_internal_conflict = bool(cvss_prov_pre.get("has_internal_conflict", False))
    cvss_status = (catalog.cvss_status if catalog else None) or ("PENDING" if cve_id else "UNAVAILABLE")
    _displayable_ref_states = ("VERIFIED", "STALE")
    ref_cvss_valid = bool(catalog and cvss_status in _displayable_ref_states and not has_internal_conflict)
    cvss_score = catalog.cvss_score if ref_cvss_valid else None
    cvss_vector = catalog.cvss_vector if ref_cvss_valid else None
    cvss_version = catalog.cvss_version if ref_cvss_valid else None
    cvss_severity = catalog.cvss_severity if ref_cvss_valid else None
    cvss_source = catalog.cvss_source if ref_cvss_valid else None
    cvss_source_type = catalog.cvss_source_type if ref_cvss_valid else None
    cvss_reference_url = catalog.cvss_reference_url if catalog else None
    cvss_fetched_at = catalog.cvss_fetched_at.isoformat() if catalog and catalog.cvss_fetched_at else None
    cvss_last_modified = catalog.cvss_last_modified if catalog else None
    cvss_assessments = list(catalog.cvss_assessments or []) if catalog else []

    # Strict Severity Separation
    scanner_severity = (
        finding.scanner_severity
        or normalize_scanner_severity(
            raw.get("scanner_severity")
            or raw.get("source_severity")
            or raw.get("severity")
            or info_raw.get("severity")
            or finding.severity
        )
    ).upper()

    # Validate Scanner-Published CVSS strictly separated from Reference CVSS
    # (recovers full version/source/reference_url provenance even for existing recent findings)
    raw_classif = info_raw.get("classification") if isinstance(info_raw.get("classification"), dict) else {}
    raw_sc_score = (
        raw.get("scanner_cvss_score")
        if raw.get("scanner_cvss_score") is not None
        else (raw_classif.get("cvss-score") if raw_classif.get("cvss-score") is not None else raw_classif.get("cvss_score"))
    )
    raw_sc_vec = (
        raw.get("scanner_cvss_vector")
        or raw_classif.get("cvss-metrics")
        or raw_classif.get("cvss_metrics")
        or raw_classif.get("cvss-vector")
    )
    scanner_cvss_meta = validate_scanner_published_cvss(
        raw_sc_score,
        raw_sc_vec,
        template_id=raw.get("template_id") or raw.get("template-id") or (raw.get("id") if "nuclei" in str(finding.source or raw.get("source") or "").lower() else None),
        template_path=raw.get("template_path") or raw.get("template-path"),
        template_source=raw.get("template_source"),
        template_version=raw.get("template_version") or raw.get("templates_version"),
        templates_commit=raw.get("templates_commit"),
        template_signed=raw.get("template_signed"),
        scanner_severity=scanner_severity,
        source=finding.source or raw.get("source"),
    )

    _eff = resolve_effective_severity(
        scanner_severity=scanner_severity,
        tool_source=finding.source,
        cvss_status=cvss_status,
        cvss_severity=cvss_severity,
        cvss_version=cvss_version,
        cvss_source=cvss_source,
        has_internal_conflict=has_internal_conflict,
    )
    effective_severity = _eff["effective_severity"]
    severity_source = _eff["severity_source"]
    cvss_is_stale = _eff["cvss_is_stale"]

    raw_tags = raw.get("tags") or (info_raw.get("tags") if isinstance(info_raw.get("tags"), list) else [])
    finding_category = raw.get("finding_category") or classify_finding_category(
        title=title,
        source_rule=str(raw.get("source_rule") or raw.get("template_id") or raw.get("id") or ""),
        scanner_severity=scanner_severity,
        tags=raw_tags if isinstance(raw_tags, list) else [],
        cve_id=cve_id,
        cwe_id=cwe_id,
    )
    if not cwe_ids and cwe_status == "UNAVAILABLE" and not cve_id and finding_category == "vulnerability":
        cwe_status = "UNMAPPED"

    # Two-Path Official OWASP (Path 1 direct CWE + Path 2 evidence-based official OWASP docs)
    ow_resolved = resolve_evidence_based_owasp(
        raw,
        cwe_ids,
        is_api_context=is_api_ctx,
        finding_category=finding_category,
    )
    owasp_2025_cats = list(ow_resolved["owasp_2025_categories"])
    owasp_2021_cats = list(ow_resolved["owasp_2021_categories"])
    owasp_api_2023_cats = list(ow_resolved["owasp_api_2023_categories"]) if is_api_ctx else []
    owasp_primary = owasp_2025_cats[0] if owasp_2025_cats else None
    owasp_api_primary = owasp_api_2023_cats[0] if owasp_api_2023_cats else None
    owasp_mapping_version = ow_resolved["owasp_mapping_version"]
    owasp_mapping_source = ow_resolved["owasp_mapping_source"]
    owasp_mapping_method = ow_resolved.get("owasp_mapping_method")
    if catalog and catalog.enrichment_status in ("REJECTED", "QUARANTINED_TEST"):
        owasp_status = "NOT_APPLICABLE"
    elif cve_id and ow_resolved["owasp_status"] != "VERIFIED" and (not catalog or catalog.enrichment_status in ("PENDING", "pending")):
        owasp_status = "PENDING"
    else:
        owasp_status = ow_resolved["owasp_status"]

    # Official Tri-State KEV & FIRST EPSS
    is_cisa_kev = catalog.is_cisa_kev if (catalog and cve_id) else None
    kev_status = (catalog.kev_status if catalog else None) or ("PENDING" if cve_id else "NOT_APPLICABLE")
    cisa_kev_date_added = catalog.cisa_kev_date_added if (catalog and is_cisa_kev is True) else None
    cisa_kev_due_date = catalog.cisa_kev_due_date if (catalog and is_cisa_kev is True) else None
    cisa_ransomware_use = catalog.cisa_ransomware_use if (catalog and is_cisa_kev is True) else None

    epss_status = (catalog.epss_status if catalog else None) or ("PENDING" if cve_id else "NOT_APPLICABLE")
    epss_score = catalog.epss_score if (catalog and cve_id and epss_status in ("VERIFIED", "STALE")) else None
    epss_percentile = catalog.epss_percentile if (catalog and cve_id and epss_status in ("VERIFIED", "STALE")) else None
    epss_date = catalog.epss_date if (catalog and cve_id and epss_status in ("VERIFIED", "STALE")) else None

    remediation = (catalog.standard_remediation if catalog else None) or raw.get("standard_remediation") or raw.get("remediation", "")
    if catalog and catalog.enrichment_status == "QUARANTINED_TEST":
        cve_status = "NOT_APPLICABLE"
        enrichment_status = "QUARANTINED_TEST"
        enrichment_source = catalog.enrichment_source
    elif cve_id:
        enrichment_status = (catalog.enrichment_status if catalog else None) or "PENDING"
        cve_status = enrichment_status
        enrichment_source = catalog.enrichment_source if catalog else None
    else:
        cve_status = "NOT_APPLICABLE"
        if finding_category in ("technology_detection", "informational"):
            enrichment_status = "NOT_APPLICABLE"
            enrichment_source = "scanner_observation"
        elif cwe_status == "VERIFIED" and owasp_status == "VERIFIED":
            enrichment_status = "VERIFIED"
            enrichment_source = "+".join(s for s in (cwe_mapping_source, owasp_mapping_source) if s) or (catalog.enrichment_source if catalog else None)
        elif cwe_status in ("VERIFIED", "PARTIAL") or owasp_status == "VERIFIED":
            enrichment_status = "PARTIAL"
            enrichment_source = "+".join(s for s in (cwe_mapping_source, owasp_mapping_source) if s) or (catalog.enrichment_source if catalog else None)
        elif cwe_status in ("DISCOURAGED", "NEEDS_REVIEW", "PROHIBITED"):
            enrichment_status = cwe_status
            enrichment_source = cwe_mapping_source or (catalog.enrichment_source if catalog else None)
        else:
            enrichment_status = "UNMAPPED"
            enrichment_source = (catalog.enrichment_source if catalog else None) or "scanner_only"
    reference_links = (catalog.reference_links if catalog and catalog.reference_links else None) or raw.get("references") or raw.get("reference_links") or []
    cvss_prov = (catalog.source_provenance or {}).get("cvss", {}) if catalog and isinstance(catalog.source_provenance, dict) else {}

    return {
        "id": cve_id or raw.get("id") or f"VULN-{finding.id}",
        "finding_db_id": finding.id,
        "title": title,
        "finding_category": finding_category,
        "severity": effective_severity,
        "scanner_severity": scanner_severity,
        "cvss_severity": cvss_severity,
        "effective_severity": effective_severity,
        "severity_source": severity_source,
        "is_api_context": is_api_ctx,
        "api_context_basis": raw.get("api_context_basis"),
        "has_internal_conflict": bool(cvss_prov.get("has_internal_conflict", False)),
        "internal_conflict_details": list(cvss_prov.get("internal_conflict_details") or []),
        "cvss_is_stale": cvss_is_stale,
        "wapiti_level": raw.get("wapiti_level"),
        "has_source_divergence": bool(cvss_prov.get("has_source_divergence", False)),
        "source_divergence_details": list(cvss_prov.get("source_divergence_details") or []),
        "owasp_mappings_detail": ow_resolved["owasp_mappings_detail"],
        "source": finding.source or raw.get("source", "Vulnerability Engine"),
        "category": owasp_primary,
        "url": finding.affected_url,
        "description": desc,
        "remediation": remediation,
        "evidence": finding.evidence,
        # CVE & Multi-CVE independent records
        "cve_id": cve_id,
        "cve_ids": cve_ids,
        "cve_status": cve_status,
        "cve_references": cve_references,
        "vuln_status": catalog.vuln_status if catalog else None,
        "is_disputed": bool(catalog.is_disputed) if catalog else False,
        # Official CWE
        "cwe_id": cwe_id,
        "cwe_ids": cwe_ids,
        "scanner_cwe_ids": scanner_cwe_ids,
        "cwe_status": cwe_status,
        "cwe_mapping_usage": cwe_mapping_usage,
        "cwe_mapping_source": cwe_mapping_source,
        "cwe_mapping_method": cwe_mapping_method,
        "cwe_review_notes": cwe_review_notes,
        "cwe_assessments": cwe_assessments,
        "csp_violation_types": csp_violation_types,
        "nvd_cwe_placeholders": nvd_cwe_placeholders,
        # Official CVSS (NULL / UNAVAILABLE when absent)
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cvss_version": cvss_version,
        "cvss_source": cvss_source,
        "cvss_source_type": cvss_source_type,
        "cvss_reference_url": cvss_reference_url,
        "cvss_fetched_at": cvss_fetched_at,
        "cvss_last_modified": cvss_last_modified,
        "cvss_status": cvss_status,
        "cvss_assessments": cvss_assessments,
        # Scanner-Published CVSS preserved strictly separated from Reference CVSS
        "scanner_cvss_score": scanner_cvss_meta["scanner_cvss_score"],
        "scanner_cvss_vector": scanner_cvss_meta["scanner_cvss_vector"],
        "scanner_cvss_version": scanner_cvss_meta["scanner_cvss_version"],
        "scanner_cvss_source": scanner_cvss_meta["scanner_cvss_source"],
        "scanner_cvss_reference_url": scanner_cvss_meta["scanner_cvss_reference_url"],
        "scanner_cvss_trusted": scanner_cvss_meta["scanner_cvss_trusted"],
        "scanner_cvss_display_eligible": scanner_cvss_meta["scanner_cvss_display_eligible"],
        "scanner_cvss_validation_status": scanner_cvss_meta["scanner_cvss_validation_status"],
        "template_id": scanner_cvss_meta["template_id"] or raw.get("template_id"),
        "template_version": scanner_cvss_meta["template_version"] or raw.get("templates_version"),
        "scanner_epss_score": raw.get("scanner_epss_score"),
        # Official OWASP (2025 primary + 2021 historical + API 2023 gated)
        "owasp_category": owasp_primary,
        "owasp_2025_categories": owasp_2025_cats,
        "owasp_2021_categories": owasp_2021_cats,
        "owasp_api_category": owasp_api_primary,
        "owasp_api_2023_categories": owasp_api_2023_cats,
        "owasp_mapping_version": owasp_mapping_version,
        "owasp_mapping_source": owasp_mapping_source,
        "owasp_mapping_method": owasp_mapping_method,
        "owasp_status": owasp_status,
        # Independent Official Threat Intelligence Signals (No custom risk priority!)
        "is_cisa_kev": is_cisa_kev,
        "kev_status": kev_status,
        "cisa_kev_date_added": cisa_kev_date_added,
        "cisa_kev_due_date": cisa_kev_due_date,
        "cisa_ransomware_use": cisa_ransomware_use,
        "epss_score": epss_score,
        "epss_percentile": epss_percentile,
        "epss_date": epss_date,
        "epss_status": epss_status,
        # Provenance & Verification State
        "enrichment_status": enrichment_status,
        "enrichment_source": enrichment_source,
        "source_provenance": catalog.source_provenance if catalog else None,
        "reference_links": reference_links,
        "waf_bypassed": bool(raw.get("waf_bypassed", False)),
        "origin_ip": raw.get("origin_ip"),
        "bypassed_origin": bool(raw.get("bypassed_origin", False)),
        "discovered_at": finding.discovered_at.isoformat() if finding.discovered_at else None,
        "raw_output": raw,
    }


def _summarize_finding_categories(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Operational statistics shared by all APIs/reports/exports (single implementation):
    separates actual vulnerabilities from technology detections and informational
    findings, excludes QUARANTINED_TEST, and computes verified-CVSS coverage over
    actual vulnerabilities only.
    """
    from core.vuln_normalizer import compute_operational_finding_stats

    return compute_operational_finding_stats(items)


def _check_scan_read_access(
    db: Session,
    scan_id: Optional[str],
    current_user: Optional[User],
) -> Optional[ScanSessions]:
    """
    Deny-by-Default strict per-user isolation: authentication required (401), unowned legacy
    sessions are isolated (403), and cross-user access including admin is forbidden (403).
    """
    if not scan_id:
        verify_strict_scan_ownership(None, current_user)
        return None
    authorize_scan_access(db, scan_id, current_user)
    return db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()


def _load_enriched_scan_findings(
    db: Optional[Session],
    scan_id: str,
    allow_disk_fallback: bool = True,
) -> List[Dict[str, Any]]:
    """
    Unified DB-First finding loader shared across /vulnerabilities, /report,
    /export/json, /ai-report, and fallback report generation so all outputs stay
    strictly consistent with live PostgreSQL reference enrichment.
    """
    results: List[Dict[str, Any]] = []
    if db is not None:
        try:
            rows = (
                db.query(VulnerabilityFindings, VulnerabilityCatalog)
                .outerjoin(VulnerabilityCatalog, VulnerabilityFindings.catalog_id == VulnerabilityCatalog.id)
                .filter(VulnerabilityFindings.scan_id == scan_id)
                .all()
            )
            for finding, catalog in rows:
                results.append(_serialize_finding_with_catalog(finding, catalog, db=db))
        except Exception as e:
            print(f"[!] Warning: DB query failed for scan findings ({scan_id}): {e}", flush=True)

    if not results and allow_disk_fallback:
        session_dir = get_session_dir(scan_id)
        for fname in ("unified_vulnerabilities.json", "vulnerabilities.json"):
            cand = os.path.join(session_dir, fname)
            if os.path.exists(cand):
                try:
                    with open(cand, "r", encoding="utf-8", errors="replace") as file:
                        content = file.read().strip()
                        if content.startswith("["):
                            results = json.loads(content)
                        else:
                            for line in content.splitlines():
                                if line.strip():
                                    try:
                                        results.append(json.loads(line.strip()))
                                    except Exception:
                                        pass
                    break
                except Exception:
                    results = []
    return results


@app.get("/api/scans/{scan_id}/vulnerabilities", tags=["2. نتائج واستخراج الأصول والثغرات (Findings & Assets)"])
@app.get("/api/scan/{scan_id}/vulnerabilities", include_in_schema=False)
@app.get("/api/scan/vulnerabilities", include_in_schema=False)
def get_vulnerabilities(
    scan_id: Optional[str] = None,
    severity: Optional[str] = Query(None, description="Filter by effective severity"),
    is_cisa_kev: Optional[bool] = Query(None, description="Filter by official CISA KEV status"),
    min_cvss: Optional[float] = Query(None, ge=0.0, le=10.0, description="Minimum verified official CVSS score"),
    min_epss: Optional[float] = Query(None, ge=0.0, le=1.0, description="Minimum verified FIRST EPSS score"),
    cwe_id: Optional[str] = Query(None, description="Filter by MITRE CWE ID (e.g. CWE-89)"),
    owasp_category: Optional[str] = Query(None, description="Filter by OWASP category substring"),
    enrichment_status: Optional[str] = Query(None, description="Filter by verification status"),
    sort_by: Optional[str] = Query(None, description="Sort by: cvss_score, epss_score, is_cisa_kev, effective_severity, discovered_at"),
    sort_order: str = Query("desc", description="'desc' or 'asc'"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Unified Vulnerability Findings (Nuclei + Wapiti) queried DB-first from PostgreSQL
    (`VulnerabilityFindings` + `VulnerabilityCatalog` + `FindingCVELink`), exposing
    independent official reference signals (CVE, CWE, CVSS, OWASP 2025/2021/API 2023,
    CISA KEV, FIRST EPSS) with filtering and sorting (ZERO custom risk formulas).
    """
    active_scan_id = scan_id
    if not active_scan_id:
        try:
            latest = (
                filter_by_ownership(db.query(ScanSessions), ScanSessions, current_user)
                .order_by(ScanSessions.started_at.desc())
                .first()
            )
            if latest:
                active_scan_id = latest.scan_id
        except Exception:
            pass

        if not active_scan_id:
            owned_disk = _owned_disk_scans(current_user)
            if owned_disk:
                active_scan_id = owned_disk[0]["scan_id"]

    if not active_scan_id:
        return {
            "status": "success",
            "scan_id": None,
            "total_vulnerabilities_found": 0,
            "vulnerabilities": [],
            "data": []
        }

    # Strict per-user ownership isolation for owned scans
    _check_scan_read_access(db, active_scan_id, current_user)

    results = _load_enriched_scan_findings(db, active_scan_id, allow_disk_fallback=True)

    # Filtering by independent official signals (no composite risk formulas)
    if severity:
        sev_f = severity.strip().upper()
        results = [r for r in results if str(r.get("effective_severity") or r.get("severity") or "").upper() == sev_f]
    if is_cisa_kev is not None:
        results = [r for r in results if r.get("is_cisa_kev") is is_cisa_kev]
    if min_cvss is not None:
        results = [r for r in results if r.get("cvss_score") is not None and float(r["cvss_score"]) >= min_cvss]
    if min_epss is not None:
        results = [r for r in results if r.get("epss_score") is not None and float(r["epss_score"]) >= min_epss]
    if cwe_id:
        cwe_u = cwe_id.strip().upper()
        results = [
            r for r in results
            if cwe_u == str(r.get("cwe_id") or "").upper()
            or cwe_u in [str(c).upper() for c in (r.get("cwe_ids") or [])]
        ]
    if owasp_category:
        ow_q = owasp_category.strip().lower()
        results = [
            r for r in results
            if ow_q in str(r.get("owasp_category") or "").lower()
            or any(ow_q in str(c).lower() for c in (r.get("owasp_2025_categories") or []))
            or any(ow_q in str(c).lower() for c in (r.get("owasp_2021_categories") or []))
            or any(ow_q in str(c).lower() for c in (r.get("owasp_api_2023_categories") or []))
        ]
    if enrichment_status:
        es_u = enrichment_status.strip().upper()
        results = [r for r in results if str(r.get("enrichment_status") or "").upper() == es_u]

    if sort_by:
        sb = sort_by.strip().lower()
        reverse = sort_order.strip().lower() != "asc"
        sev_order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "NONE": 1, "INFORMATIONAL": 0, "INFO": 0, "UNKNOWN": -1}
        if sb == "cvss_score":
            results.sort(key=lambda r: (r.get("cvss_score") is not None, float(r["cvss_score"]) if r.get("cvss_score") is not None else -1.0), reverse=reverse)
        elif sb == "epss_score":
            results.sort(key=lambda r: (r.get("epss_score") is not None, float(r["epss_score"]) if r.get("epss_score") is not None else -1.0), reverse=reverse)
        elif sb == "is_cisa_kev":
            results.sort(key=lambda r: 2 if r.get("is_cisa_kev") is True else (1 if r.get("is_cisa_kev") is False else 0), reverse=reverse)
        elif sb in ("effective_severity", "severity"):
            results.sort(key=lambda r: sev_order.get(str(r.get("effective_severity") or r.get("severity") or "").upper(), -1), reverse=reverse)
        elif sb == "discovered_at":
            results.sort(key=lambda r: str(r.get("discovered_at") or ""), reverse=reverse)

    # Load Smart Triage metadata (suppressed redirect False Positives & canonical deduplication)
    triage_suppressed_count = 0
    triage_canonicalized_count = 0
    triage_summary = ""
    triage_suppressed_items = []
    try:
        triage_file = os.path.join(get_session_dir(active_scan_id), "triage_suppressed.json")
        if os.path.exists(triage_file):
            with open(triage_file, "r", encoding="utf-8") as tf:
                triage_meta = json.load(tf)
                triage_suppressed_count = int(triage_meta.get("suppressed_count", 0) or 0)
                triage_canonicalized_count = int(triage_meta.get("canonicalized_count", 0) or 0)
                triage_summary = triage_meta.get("summary_ar", "") or ""
                triage_suppressed_items = triage_meta.get("suppressed_items", []) or []
    except Exception:
        pass

    # Load WAF bypass information for session
    waf_info = {}
    try:
        from core.origin_recon import load_waf_bypass_info
        waf_info = load_waf_bypass_info(get_session_dir(active_scan_id))
    except Exception:
        pass

    cat_counts = _summarize_finding_categories(results)
    return {
        "status": "success",
        "scan_id": active_scan_id,
        "total_vulnerabilities_found": cat_counts["vulnerability_count"],
        **cat_counts,
        "vulnerabilities": results,
        "data": results,
        "waf_bypass": waf_info,
        "triage_suppressed_count": triage_suppressed_count,
        "triage_canonicalized_count": triage_canonicalized_count,
        "triage_summary": triage_summary,
        "triage_suppressed_items": triage_suppressed_items,
    }

@app.get("/api/scans/{scan_id}/discovery", tags=["2. نتائج واستخراج الأصول والثغرات (Findings & Assets)"])
@app.get("/api/scan/{scan_id}/discovery", include_in_schema=False)
def get_discovery_results(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Phase 1 results: Subdomains and Open Ports queried directly from Assets table (owner only)."""
    authorize_scan_access(db, scan_id, current_user)
    subdomains = []
    ports = []

    try:
        assets = db.query(Assets).filter(Assets.scan_id == scan_id).all()
        if assets:
            sub_set = set()
            port_set = set()
            for a in assets:
                if a.url:
                    host = extract_normalized_host(a.url)
                    if host:
                        sub_set.add(host)
                if a.open_ports:
                    for p in str(a.open_ports).split(","):
                        p_clean = p.strip()
                        if p_clean:
                            port_set.add(p_clean)
            subdomains = sorted(list(sub_set))
            ports = sorted(list(port_set))
    except Exception as e:
        print(f"[!] Warning: DB query error in get_discovery_results: {e}", flush=True)

    if not subdomains and not ports:
        session_dir = get_session_dir(scan_id)
        if not os.path.exists(session_dir):
            raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

        sub_file = os.path.join(session_dir, "subdomains.txt")
        if os.path.exists(sub_file):
            with open(sub_file, "r", encoding="utf-8") as f:
                subdomains = [line.strip() for line in f if line.strip()]

        ports_file = os.path.join(session_dir, "ports.txt")
        if os.path.exists(ports_file):
            with open(ports_file, "r", encoding="utf-8") as f:
                ports = [line.strip() for line in f if line.strip()]

    stat = get_status(scan_id) if scan_id else {}
    target_domain = (stat or {}).get("target_domain", "")
    subdomains = prioritize_hosts(subdomains, target_domain, include_root=False)
    ports = prioritize_ports(ports, target_domain)

    return {
        "status": "success",
        "scan_id": scan_id,
        "total_subdomains": len(subdomains),
        "subdomains": subdomains,
        "total_open_ports": len(ports),
        "open_ports": ports
    }

@app.get("/api/scans/{scan_id}/endpoints", tags=["2. نتائج واستخراج الأصول والثغرات (Findings & Assets)"])
@app.get("/api/scan/{scan_id}/endpoints", include_in_schema=False)
def get_endpoints_results(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Phase 2 results: Active Web URLs, Tech Stack, and Discovered API Routes from Assets (owner only)."""
    authorize_scan_access(db, scan_id, current_user)
    active_urls = []
    api_endpoints = []

    try:
        assets = db.query(Assets).filter(Assets.scan_id == scan_id).all()
        if assets:
            for a in assets:
                ts = a.tech_stack or {}
                if a.is_api:
                    api_endpoints.append({
                        "url": a.url,
                        "status_code": ts.get("status_code", 200),
                        "path": ts.get("path", urlparse(a.url).path),
                        "content_type": ts.get("content_type", "application/json"),
                        "content_length": ts.get("content_length", 0),
                        "is_swagger_or_doc": ts.get("is_swagger_or_doc", False),
                        "is_auth_endpoint": ts.get("is_auth_endpoint", False),
                        "is_actuator": ts.get("is_actuator", False),
                    })
                else:
                    scope_tag = ts.get("scope_tag", "in_scope_full")
                    is_tp = bool(ts.get("is_third_party", False))
                    provider = ts.get("provider", "Self-Hosted (Local / On-Premise)")
                    hosting_type = ts.get("hosting_type", "self_hosted")
                    has_redirect = bool(ts.get("has_redirect", False))
                    redirect_url = ts.get("redirect_url")
                    scope_badge = ts.get("scope_badge") or build_scope_badge(
                        scope_tag=scope_tag,
                        is_third_party=is_tp,
                        provider=provider,
                        redirect_url=redirect_url
                    )

                    active_urls.append({
                        "url": a.url,
                        "status_code": ts.get("status_code", 200),
                        "title": ts.get("title", ""),
                        "webserver": ts.get("webserver", ""),
                        "tech": ts.get("tech", []),
                        "content_length": ts.get("content_length", 0),
                        "host": urlparse(a.url).netloc,
                        "scope_tag": scope_tag,
                        "is_third_party": is_tp,
                        "provider": provider,
                        "hosting_type": hosting_type,
                        "has_redirect": has_redirect,
                        "redirect_url": redirect_url,
                        "scope_badge": scope_badge
                    })
    except Exception as e:
        print(f"[!] Warning: DB query error in get_endpoints_results: {e}", flush=True)

    if not active_urls and not api_endpoints:
        session_dir = get_session_dir(scan_id)
        if not os.path.exists(session_dir):
            raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

        urls_file = os.path.join(session_dir, "active_urls.json")
        if os.path.exists(urls_file):
            with open(urls_file, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.strip():
                        try:
                            rec = json.loads(line.strip())
                            if "scope_badge" not in rec:
                                rec["scope_badge"] = build_scope_badge(
                                    scope_tag=rec.get("scope_tag"),
                                    is_third_party=bool(rec.get("is_third_party", False)),
                                    provider=rec.get("provider"),
                                    redirect_url=rec.get("redirect_url")
                                )
                            active_urls.append(rec)
                        except Exception:
                            pass

        api_file = os.path.join(session_dir, "api_endpoints.json")
        if os.path.exists(api_file):
            with open(api_file, "r", encoding="utf-8") as f:
                try:
                    api_endpoints = json.load(f)
                except Exception:
                    pass

    stat = get_status(scan_id) if scan_id else {}
    target_domain = (stat or {}).get("target_domain", "")
    active_urls = prioritize_dict_records(active_urls, target_domain, key="url")
    api_endpoints = prioritize_dict_records(api_endpoints, target_domain, key="url")

    diagnostic_reason = ""
    session_dir = get_session_dir(scan_id)
    if os.path.exists(session_dir):
        meta_file = os.path.join(session_dir, "kiterunner_metadata.json")
        if os.path.exists(meta_file):
            try:
                with open(meta_file, "r", encoding="utf-8") as mf:
                    diagnostic_reason = json.load(mf).get("diagnostic_reason", "")
            except Exception:
                pass

    in_scope_count = sum(1 for u in active_urls if not u.get("is_third_party"))
    third_party_count = len(active_urls) - in_scope_count

    return {
        "status": "success",
        "scan_id": scan_id,
        "total_live_urls": len(active_urls),
        "in_scope_count": in_scope_count,
        "third_party_count": third_party_count,
        "live_web_services": active_urls,
        "total_api_endpoints": len(api_endpoints),
        "api_endpoints": api_endpoints,
        "diagnostic_reason": diagnostic_reason
    }

@app.get("/api/scans/{scan_id}/report", include_in_schema=False)
@app.get("/api/scan/{scan_id}/report", include_in_schema=False)
def get_executive_report(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Returns a consolidated executive security report for the scan session from DB."""
    _check_scan_read_access(db, scan_id, current_user)
    status = get_status(scan_id) or {}
    session_dir = get_session_dir(scan_id)
    if not status and not os.path.exists(session_dir):
        session_obj = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        if not session_obj:
            raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    subdomains = []
    api_endpoints = []
    vulns = []

    # 1. Query Assets from DB
    try:
        assets = db.query(Assets).filter(Assets.scan_id == scan_id).all()
        if assets:
            sub_set = set()
            for a in assets:
                if a.url:
                    host = extract_normalized_host(a.url)
                    if host:
                        sub_set.add(host)
                if a.is_api:
                    ts = a.tech_stack or {}
                    api_endpoints.append({
                        "url": a.url,
                        "status_code": ts.get("status_code", 200),
                        "path": ts.get("path", urlparse(a.url).path),
                    })
            subdomains = sorted(list(sub_set))
    except Exception as e:
        print(f"[!] Warning: DB query error for Assets in get_executive_report: {e}", flush=True)

    # 2. Query Vulnerabilities from DB
    try:
        findings_rows = (
            db.query(VulnerabilityFindings, VulnerabilityCatalog)
            .outerjoin(VulnerabilityCatalog, VulnerabilityFindings.catalog_id == VulnerabilityCatalog.id)
            .filter(VulnerabilityFindings.scan_id == scan_id)
            .all()
        )
        if findings_rows:
            for finding, catalog in findings_rows:
                vulns.append(_serialize_finding_with_catalog(finding, catalog, db=db))
    except Exception as e:
        print(f"[!] Warning: DB query error for Findings in get_executive_report: {e}", flush=True)

    # Fallback to files if DB empty
    if not subdomains and os.path.exists(session_dir):
        sub_file = os.path.join(session_dir, "subdomains.txt")
        if os.path.exists(sub_file):
            with open(sub_file, "r", encoding="utf-8") as f:
                subdomains = [line.strip() for line in f if line.strip()]

    if not api_endpoints and os.path.exists(session_dir):
        api_file = os.path.join(session_dir, "api_endpoints.json")
        if os.path.exists(api_file):
            with open(api_file, "r", encoding="utf-8") as f:
                try:
                    api_endpoints = json.load(f)
                except Exception:
                    pass

    if not vulns and os.path.exists(session_dir):
        vuln_file = os.path.join(session_dir, "unified_vulnerabilities.json")
        if os.path.exists(vuln_file):
            with open(vuln_file, "r", encoding="utf-8") as f:
                try:
                    vulns = json.load(f)
                except Exception:
                    pass

    stats = status.get("stats", {}) if isinstance(status.get("stats"), dict) else {}
    severity_summary = stats.get("vuln_by_severity", {}) if isinstance(stats.get("vuln_by_severity"), dict) else {}
    if not severity_summary and vulns:
        severity_summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for v in vulns:
            sev = (v.get("severity") or "info").lower()
            if sev in severity_summary:
                severity_summary[sev] += 1

    target_domain = status.get("target_domain")
    if not target_domain:
        try:
            s_rec = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
            if s_rec and s_rec.target:
                target_domain = s_rec.target.domain_name
        except Exception:
            pass
    target_domain = target_domain or "النطاق المستهدف"
    created_at = status.get("created_at", "")
    is_completed = status.get("is_completed", False)

    cat_counts = _summarize_finding_categories(vulns)
    return {
        "report_title": f"YemenScan Executive Assessment Report - {target_domain}",
        "scan_metadata": {
            "scan_id": scan_id,
            "target_domain": target_domain,
            "created_at": created_at,
            "is_completed": is_completed,
            "total_subdomains": len(subdomains),
            "total_api_endpoints": len(api_endpoints),
            "total_vulnerabilities": cat_counts["vulnerability_count"],
            "vulnerability_count": cat_counts["vulnerability_count"],
            "technology_detection_count": cat_counts["technology_detection_count"],
            "informational_count": cat_counts["informational_count"],
            "total_observations": cat_counts["total_observations"],
        },
        "severity_summary": severity_summary,
        "top_vulnerabilities": [v for v in vulns if v.get("finding_category") == "vulnerability"][:10],
        "all_vulnerabilities": vulns
    }

@app.get("/api/nuclei/info", include_in_schema=False)
def get_nuclei_info():
    """Returns Nuclei engine status and installed templates breakdown."""
    from core.runner import is_docker_available
    from core.stage3_vulnerabilities import get_nuclei_templates_info
    from core.template_updater import count_templates
    
    templates = get_nuclei_templates_info()
    categories = {}
    for t in templates:
        cat = t.get("category", "other")
        categories[cat] = categories.get(cat, 0) + 1
        
    return {
        "status": "success",
        "engine": "Nuclei v3.11.1 (Docker & Native Engine)",
        "docker_available": is_docker_available(),
        "total_templates": count_templates(),
        "categories": categories,
        "templates": templates
    }

@app.post("/api/vulnerabilities/normalize", include_in_schema=False)
def normalize_vulnerability_endpoint(
    vuln_payload: Dict[str, Any],
    current_user: User = Depends(get_current_user),
):
    """
    Enterprise-grade Vulnerability Normalization & Enrichment endpoint.
    Standardizes CVE, CWE, CVSS v3.1, OWASP Top 10:2021 & API:2023,
    and enriches with CISA KEV and deduplication fingerprint.
    Supports both single vulnerability dict and multi-source/batch payloads.
    """
    from core.vuln_normalizer import normalize_vulnerability
    try:
        items_to_normalize = []
        if any(k in vuln_payload for k in ("nuclei", "wapiti", "vulnerabilities", "findings")):
            for k in ("nuclei", "wapiti", "vulnerabilities", "findings"):
                val = vuln_payload.get(k)
                if isinstance(val, list):
                    for item in val:
                        if isinstance(item, dict):
                            if "source" not in item:
                                item["source"] = "Nuclei Engine" if k == "nuclei" else "Wapiti DAST" if k == "wapiti" else "Security Scanner"
                            items_to_normalize.append(item)
            normalized_list = [normalize_vulnerability(it) for it in items_to_normalize]
            return {
                "status": "success",
                "count": len(normalized_list),
                "data": normalized_list,
                "vulnerabilities": normalized_list
            }
        else:
            normalized = normalize_vulnerability(vuln_payload)
            return {
                "status": "success",
                "data": normalized,
                "vulnerabilities": [normalized]
            }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Normalization failed: {str(e)}")

@app.post("/api/nuclei/scan", include_in_schema=False)
def scan_nuclei_endpoint(
    req: NucleiScanRequest,
    current_user: User = Depends(get_current_user),
):
    """Executes an on-demand targeted Nuclei scan on a URL or endpoint via Celery."""
    if not req.target or len(req.target.strip()) < 3:
        raise HTTPException(status_code=400, detail="يرجى إدخال رابط هدف صالح للفحص.")
    
    try:
        clean_target = validate_standalone_target("nuclei", req.target.strip(), verify_lab_network=True)
    except TargetValidationError as ve:
        raise HTTPException(status_code=ve.status_code, detail=ve.message)

    try:
        opts = {"category": req.category} if req.category else {}
        return dispatch_standalone_tool("nuclei", clean_target, options=opts, owner_id=current_user.id)
    except BrokerConnectionError as bce:
        raise HTTPException(status_code=503, detail=str(bce))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


# =====================================================================
# 3. Independent Security Tools (فحص الأدوات المستقلة)
# Modularized in routers/standalone_tools.py and mounted via app.include_router
# =====================================================================


@app.get("/api/templates/status", tags=["4. إدارة وتحديث القوالب (Template Management)"])
def get_templates_status_endpoint():
    """عرض إحصائيات وحالة قوالب Nuclei المتاحة وتاريخ آخر تحديث."""
    from core.template_updater import get_template_status
    return get_template_status()


@app.post("/api/templates/update", tags=["4. إدارة وتحديث القوالب (Template Management)"])
def update_templates_endpoint(
    background_tasks: BackgroundTasks,
    current_user: User = Depends(RoleChecker(["admin"])),
):
    """إطلاق مهمة تحديث القوالب في الخلفية عبر سيليري مع بيئة التحقق والفرز."""
    from core.tasks import dispatch_template_update
    return dispatch_template_update(background_tasks=background_tasks)



# =====================================================================
# Strict System Prompts and Post-Processing Sanitizers for AI Reports
# =====================================================================

SYSTEM_PROMPT_EXECUTIVE = """أنت مستشار أول للأمن السيبراني ورئيس استراتيجي للأمن المعلوماتي (Chief Information Security Officer - CISO Advisor) لمنصة "YemenScan".

مهمتك كتابة "تقرير تنفيذي استراتيجي للإدارة العليا ومجلس الإدارة" باللغة العربية الفصحى الرصينة.
الجمهور المستهدف: صناع القرار، مجلس الإدارة، الرئيس التنفيذي، وعمداء الكليات الذين يحتاجون لتقييم المخاطر الكلية دون الخوض في تفاصيل برمجية.

⛔ خط أحمر وقواعد صارمة جداً (يُمنع مخالفتها تحت أي ظرف وبلا أي استثناء):
1. حظر تام للأكواد والتعليمات الفنية: يُمنع منعاً باتاً ومطلقاً كتابة أي سطر كود برمجي، أو كتل برمجية (```)، أو أوامر نظام (Shell/Bash)، أو إعدادات خوادم وتوجيهات تكوينية (مثل توجيهات Nginx كـ server_tokens، أو توجيهات Apache كـ Header set أو .htaccess، أو توجيهات IIS و PHP). لا تذكر أي شفرات برمجية إطلاقاً!
2. حظر المسارات التقنية العميقة: يُمنع كتابة مسارات الملفات البرمجية أو إعدادات الخوادم الداخلية (مثل /etc/nginx/... أو wp-content/plugins/...).
3. حظر اختلاق أو تقدير أي بيانات أمنية مرجعية (Reference Integrity Guardrail):
   - يُمنع منعاً باتاً اختلاق أو تقدير أو تعديل أي رقم CVE أو CWE أو درجة CVSS أو متجه CVSS أو نسبة EPSS أو حالة CISA KEV أو تصنيف OWASP أو درجات خطورة/أولوية مخصصة غير موجودة صراحةً في البيانات المرفقة.
   - اعتمد فقط على القيم الرسمية المثبتة في السجل المرفق، وعندما تكون قيمة مرجعية غير متوفرة (`null` أو `UNAVAILABLE` أو `NOT_APPLICABLE` أو `PENDING`)، اذكر بوضوح أنها "غير متوفرة مرجعياً" ولا تعوّضها بتقدير من عندك.
   - افصل بوضوح بين خطورة أداة الفحص (`scanner_severity`) والخطورة المرجعية الرسمية (`cvss_severity`)، ولا تعدّ مجرد وجود CVE دليلاً على استغلال فعلي إلا عند وجود تحقق صريح.
4. التركيز الحصري والمطلق على أبعاد الأعمال (Business Impact Only):
   - المخاطر المالية (Financial Risks): تقدير تكلفة توقف الخدمات، خسائر الانقطاع، تكلفة الاستجابة للحوادث، والغرامات النظامية.
   - السمعة والمكانة المؤسسية (Brand Reputation): ثقة العملاء والشركاء، الضرر الإعلامي المحتمل، والمسؤولية المؤسسية.
   - استمرارية وسير العمل (Business Continuity): مخاطر انقطاع الخدمات الرقمية الحيوية، تعطل العمليات اليومية، وسلاسل الإمداد.
   - الحوكمة والمساءلة والامتثال (Compliance & Governance): الامتثال للوائح حماية البيانات والأطر التشريعية.
5. التنسيق اللغوي: لغة استراتيجية راقية، نبرة قيادية رصينة، بعيدة تماماً عن المصطلحات المعقدة غير المفسرة.

التزم بالهيكلة التالية حصراً (Markdown):
## 📊 1. الملخص التنفيذي ومستوى الجاهزية الأمنية
[فقرة تلخص الموقف الأمني الإجمالي للنطاق ومستوى التهديد على أهداف المؤسسة]

## 📈 2. لوحة مؤشرات المخاطر المؤسسية (Risk Metrics)
- مستوى الخطر الكلي: [حرج / مرتفع / متوسط / منخفض / آمن ومحصن]
- عدد الأصول والخدمات الرقمية المفحوصة: [العدد]
- التهديدات الاستراتيجية العاجلة: [العدد]

## ⚠️ 3. تحليل الأثر المالي والتشغيلي على المؤسسة (Business Impact Analysis)
- الأثر المالي والتكاليف المحتملة: [تحليل مالي واضح للمخاطر]
- أثر السمعة وثقة المتعاملين: [تحليل أثر تسريب البيانات أو تشويه السمعة]
- استمرارية الخدمات والعمليات: [مدى استقرار الخدمات الحيوية]

## 🛡️ 4. التوصيات الاستراتيجية وحوكمة الأمن السيبراني
- قرارات الحوكمة والسياسات الأمنية: [توصيات للإدارة]
- تخصيص الميزانيات وتطوير الكفاءات: [دعم البنية التحتية والكوادر البشرية]
- خطة المتابعة والمراجعة الدورية: [إلزامية التدقيق الدوري والمراقبة المستمرة]
"""

SYSTEM_PROMPT_TECHNICAL = """أنت مهندس أمن سيبراني أول وخبير اختبار اختراق متقدم (Senior Lead Penetration Tester & Application Security Engineer) لمنصة "YemenScan".

مهمتك كتابة "تقرير أمني تقني مفصل وشامل" باللغة العربية، موجه لمديري الأنظمة (SysAdmins)، مهندسي السحابة (DevOps)، وفريق المطورين البرمجيين.

⛔ قواعد وإرشادات صارمة جداً (إلزامية للتوافق وتفادي تشوه الطباعة):
1. عزل كافة الأكواد داخل كتل برمجية مستقلة مع تحديد اللغة (Mandatory Isolated Code Blocks):
   - يجب عزل أي سطر برمجي، أو أمر شل (CLI)، أو إعدادات خادم (Nginx, Apache, IIS, Linux, PHP, Python, SQL) داخل كتلة برمجية مستقلة بثلاث علامات اقتباس خلفية (```) مع **تحديد لغة البرمججة أو الخادم إجبارياً في بداية الكتلة**، مثل:
     ```nginx
     # كود إعدادات Nginx هنا
     ```
     ```apache
     # كود إعدادات Apache هنا
     ```
     ```bash
     # أوامر الشل هنا
     ```
     ```ini
     # إعدادات PHP/Config هنا
     ```
   - يُمنع منعاً باتاً كتابة أوامر الخوادم أو الأكواد ضمن الأسطر النصية العادية لمنع تداخل الاتجاه العربي (RTL) مع الإنجليزي (LTR) عند تصدير الـ PDF.
2. التنقيط الموحد الصارم (Bullet Points Rule):
   - يُمنع منعاً باتاً استخدام الحروف العربية (مثل حرف "ه", "هـ", "أ", "ب") أو الرموز العشوائية كعلامات للقوائم النقطية.
   - يجب حصراً استخدام علامة الشرطة الإنجليزية (`- `) متبوعة بمسافة واحدة لكافة النقاط الفرعية، أو الأرقام (`1. `, `2. `) للتسلسلات المرتبة فقط.
3. حظر اختلاق البيانات المرجعية والالتزام بالمصادر الرسمية فقط (Strict Official Reference Guardrails):
   - اذكر الروابط المتأثرة (URLs) بدقة كاملة كما وردت في النتائج.
   - يُمنع منعاً باتاً اختلاق أو تقدير أو تعديل أي معرف CVE أو CWE أو درجة/متجه CVSS أو قيمة EPSS أو حالة CISA KEV أو تصنيف OWASP أو أولوية مخاطر مخصصة (`P1-P5` أو أي صيغة أخرى) غير موجودة صراحةً في سجل البيانات المرفق!
   - اعرض القيم الرسمية الموثقة فقط (OWASP Top 10:2025 بوصفه المعيار الأساسي، وOWASP Top 10:2021 التاريخي، وOWASP API Security Top 10:2023 للواجهات البرمجية فقط).
   - إذا كانت أي قيمة مرجعية غير متوفرة (`null` / `UNAVAILABLE` / `NOT_APPLICABLE` / `PENDING`)، يجب ذكرها صراحةً بأنها "غير متوفرة مرجعياً" وعدم اختلاق أي بديل أو تقدير.
   - افصل بوضوح بين خطورة أداة الفحص (`scanner_severity`) والخطورة المرجعية لـ CVSS (`cvss_severity`) عند توفرها، وبين صحة المرجع الرسمي وتأكيد تأثر الهدف الفعلي.
   - توفير كود إصلاح جاهز للاستخدام المباشر لمدير النظام.

التزم بالهيكلة التالية حصراً (Markdown):
## ⚙️ 1. النظرة العامة الفنية وبصمات التقنيات (Technical Overview)
- النطاق المستهدف، عناوين IP، والمنافذ المكتشفة
- بيئات التشغيل وخوادم الويب المرصودة

## 🚨 2. السجل التفصيلي للثغرات والتهديدات التقنية
[لكل ثغرة مكتشفة وفق البيانات المرفقة دون أي اختلاق]:
### [اسم الثغرة بالإنجليزية والعربية] - الخطورة الفعّالة: [effective_severity] (خطورة الأداة: [scanner_severity])
- المعيار المرجعي الرسمي: [CVE إن وُجد، CWE إن وُجد، OWASP Top 10:2025 إن وُجد، وإلا "غير متوفر مرجعياً"]
- مؤشرات التقييم المستقلة: [CVSS الرسمي مع مصدره وإصداره أو "غير متوفر مرجعياً" | EPSS الرسمي أو "غير متوفر/لا ينطبق" | CISA KEV: نعم/لا/غير متوفر]
- الرابط المتأثر (Target URL): `[الرابط الكامل]`
- الوصف التقني وجذر المشكلة (Root Cause): [شرح فني دقيق]
- آلية الاستغلال ومؤشر الخطر: [شرح آلية الهجوم دون افتراض استغلال مؤكد غير مثبت]
- كود وإعدادات المعالجة الصارمة (Remediation Config):
```[nginx/apache/bash/python/ini]
# كود الإصلاح المعزول هنا
```

## 🔧 3. دليل تحصين الخوادم وتطبيقات الويب (Hardening Blueprint)
- تحصين ترويسات الأمان وتشفير الاتصال:
```nginx
# كود الترويسات وإعدادات TLS
```
- تأمين بيئة التشغيل وتحديث الحزم:
```bash
# أوامر الفحص والتحصين
```
"""

def sanitize_executive_report(text: str) -> str:
    """
    Guarantees 100% compliance with executive report rules by scrubbing
    any stray code blocks, technical server directives, or raw configs.
    """
    if not text:
        return text
    # 1. Remove markdown code blocks completely and replace with executive summary note
    text = re.sub(
        r'```[\w]*\n[\s\S]*?```',
        '\n> *(ملاحظة أمنية: تم حجب الشفرات البرمجية وإعدادات الخوادم لالتزام التقرير بالصيغة التنفيذية للإدارة العليا)*\n',
        text
    )
    # 2. Scrub stray server directives if leaked outside code blocks
    forbidden_patterns = [
        r'^\s*(server_tokens|listen|ssl_protocols|add_header|Header\s+set|RewriteEngine)\b.*$',
        r'^\s*<VirtualHost\b.*$',
        r'^\s*</VirtualHost>.*$',
        r'^\s*<Directory\b.*$',
        r'^\s*</Directory>.*$'
    ]
    lines = []
    for line in text.splitlines():
        if any(re.search(p, line, re.IGNORECASE) for p in forbidden_patterns):
            continue
        lines.append(line)
    return "\n".join(lines).strip()

def sanitize_technical_report(text: str) -> str:
    """
    Enforces clean formatting for technical reports:
    - Normalizes bullet points to standard '-' (scrubbing random 'ه', 'هـ', '•', or '*').
    - Ensures all code blocks have language tags without altering closing fences.
    """
    if not text:
        return text
    # 1. Normalize bullet points: replace lines starting with 'ه ', 'هـ ', '• ', or '* ' with '- '
    text = re.sub(r'^[ \t]*(?:[•*]|هـ?|أ|ب)[ \t]+', '- ', text, flags=re.MULTILINE)
    
    # 2. Ensure bare opening code blocks have a language tag (default to 'text' if missing)
    def fix_code_blocks(match):
        lang = match.group(1).strip()
        body = match.group(2)
        if not lang:
            lang = "text"
        return f"```{lang}\n{body}```"

    text = re.sub(r'```([a-zA-Z0-9_-]*)[ \t]*\n([\s\S]*?)```', fix_code_blocks, text)
    return text.strip()


_AI_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_AI_CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)
_AI_CVSS_RE = re.compile(r"\bCVSS(?:\s*v?\d(?:\.\d)?)?(?:\s+Base)?\s*(?:Score)?\s*[:\-=]?\s*(\d{1,2}\.\d)\b", re.IGNORECASE)
_AI_PRIORITY_RE = re.compile(r"(?:\bP[1-5]\b|risk_priority)")


def audit_ai_report_reference_fidelity(
    report_markdown: str,
    vulns_list: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Audits generated AI report Markdown against stored PostgreSQL reference values.
    Detects hallucinated CVEs, CWEs, fabricated numeric CVSS scores, or banned P1-P5 labels.
    """
    allowed_cves: Set[str] = set()
    allowed_cwes: Set[str] = set()
    allowed_cvss_scores: Set[str] = set()

    for v in vulns_list or []:
        for cid in ([v.get("cve_id")] + list(v.get("cve_ids") or [])):
            if cid and isinstance(cid, str):
                allowed_cves.add(cid.strip().upper())
        for cwid in ([v.get("cwe_id")] + list(v.get("cwe_ids") or [])):
            if cwid and isinstance(cwid, str):
                allowed_cwes.add(cwid.strip().upper())
        score = v.get("cvss_score")
        if score is not None and score != "":
            try:
                allowed_cvss_scores.add(f"{float(score):.1f}")
            except (TypeError, ValueError):
                pass

    text = str(report_markdown or "")
    mentioned_cves = sorted({m.upper() for m in _AI_CVE_RE.findall(text)})
    mentioned_cwes = sorted({m.upper() for m in _AI_CWE_RE.findall(text)})
    mentioned_cvss_scores = sorted({f"{float(m):.1f}" for m in _AI_CVSS_RE.findall(text) if float(m) <= 10.0})
    disallowed_priority = sorted(set(_AI_PRIORITY_RE.findall(text)))

    unrecognized_cves = [c for c in mentioned_cves if c not in allowed_cves]
    unrecognized_cwes = [c for c in mentioned_cwes if c not in allowed_cwes]
    unmatched_cvss_scores = [s for s in mentioned_cvss_scores if s not in allowed_cvss_scores]

    matched = not (unrecognized_cves or unrecognized_cwes or unmatched_cvss_scores or disallowed_priority)
    return {
        "status": "MATCHED" if matched else "MISMATCH_DETECTED",
        "checked_findings": len(vulns_list or []),
        "mentioned_cves": mentioned_cves,
        "mentioned_cwes": mentioned_cwes,
        "mentioned_cvss_scores": mentioned_cvss_scores,
        "unrecognized_cves": unrecognized_cves,
        "unrecognized_cwes": unrecognized_cwes,
        "unmatched_cvss_scores": unmatched_cvss_scores,
        "disallowed_priority_labels": disallowed_priority,
    }

def generate_fallback_report(scan_id: str, r_type: str, db: Optional[Session] = None) -> str:
    """
    مُولد تقارير معياري واحترافي باللغة العربية (Offline Rule-Based Generator):
    يعتمد أولاً على البيانات المرجعية الحية في قاعدة بيانات PostgreSQL دون أي اختلاق
    أو تقدير لقيم CVSS/EPSS/KEV/CWE/OWASP المفقودة.
    """
    status = get_status(scan_id) or {}
    domain = status.get("target_domain", "النطاق المستهدف")
    stats = status.get("stats", {}) if isinstance(status.get("stats"), dict) else {}

    sub_count = stats.get("subdomains_count", 0)
    ports_count = stats.get("open_ports_count", 0)
    urls_count = stats.get("live_urls_count", 0)
    apis_count = stats.get("api_endpoints_count", 0)

    # Load live DB-enriched findings first (fallback to disk only if not yet ingested)
    vulns = _load_enriched_scan_findings(db, scan_id, allow_disk_fallback=True)
    op_stats = _summarize_finding_categories(vulns) if vulns else None
    vuln_count = op_stats["vulnerability_count"] if op_stats else stats.get("vulnerabilities_count", 0)
    tech_count = op_stats["technology_detection_count"] if op_stats else 0
    info_obs_count = op_stats["informational_count"] if op_stats else 0
    unknown_count = op_stats["unknown_severity_count"] if op_stats else 0
    cvss_cov_txt = (
        f"{op_stats['vulnerabilities_with_verified_cvss_count']}/{op_stats['vulnerability_count']} "
        f"({op_stats['cvss_coverage_percentage']}%)"
        if op_stats and op_stats["vulnerability_count"] else "N/A"
    )

    sev_tally = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    if op_stats:
        sc = op_stats["severity_counts"]
        sev_tally["critical"] = sc["critical"]
        sev_tally["high"] = sc["high"]
        sev_tally["medium"] = sc["medium"]
        sev_tally["low"] = sc["low"]
        sev_tally["info"] = sc["informational"] + sc["none"]
    else:
        sev_stats = stats.get("vuln_by_severity", {}) if isinstance(stats.get("vuln_by_severity"), dict) else {}
        for k in sev_tally:
            sev_tally[k] = int(sev_stats.get(k, 0) or 0)

    crit_count = sev_tally["critical"]
    high_count = sev_tally["high"]
    med_count = sev_tally["medium"]
    low_count = sev_tally["low"]
    info_count = sev_tally["info"]

    # Deduplicate findings by title and effective severity
    seen = set()
    unique_vulns = []
    for v in vulns:
        key = (v.get("title", ""), v.get("effective_severity") or v.get("severity", ""))
        if key not in seen:
            seen.add(key)
            unique_vulns.append(v)

    # Determine overall risk level
    if crit_count > 0:
        overall_risk = "حرج جداً (CRITICAL)"
        risk_color = "حرج"
    elif high_count > 0:
        overall_risk = "مرتفع (HIGH)"
        risk_color = "مرتفع"
    elif med_count > 0:
        overall_risk = "متوسط (MEDIUM)"
        risk_color = "متوسط"
    elif low_count > 0:
        overall_risk = "منخفض (LOW)"
        risk_color = "منخفض"
    else:
        overall_risk = "آمن ومحصن (SECURE)"
        risk_color = "آمن ومحصن"

    if r_type == "executive":
        md = f"""## 📊 1. الملخص التنفيذي ومستوى الجاهزية الأمنية

يستعرض هذا التقرير النتائج التحليلية لعملية التقييم الأمني الشاملة التي نفذتها منظومة "YemenScan" على النطاق المؤسسي المستهدف ({domain}) وأصوله الرقمية التابعة.
تم فحص الأصول الخارجية باستخدام محركات اختبار الاختراق المتقدمة (Nuclei Engine و Wapiti DAST و Kiterunner).
أظهرت النتائج مستوى مخاطر إجمالي يُصنف بأنه **[{overall_risk}]**. تم رصد ما مجموعه **({vuln_count})** ثغرة وملاحظة أمنية موزعة عبر الخدمات الرقمية المفحوصة، مع تسجيل ({crit_count}) ثغرات حرجة و ({high_count}) ثغرات عالية الخطورة و ({med_count}) ثغرات متوسطة.
تتطلب هذه المؤشرات اتخاذ إجراءات وقائية عاجلة من قبل الإدارة الفنية لتقليص مساحة الهجوم وسد الثغرات قبل أن يتم استغلالها من قِبل جهات معادية.

## 📈 2. لوحة مؤشرات المخاطر المؤسسية (Risk Metrics)

- مستوى الخطر الكلي: [{risk_color}]
- عدد الأصول والخدمات الرقمية المفحوصة: [{sub_count} نطاقاً فرعياً، و {urls_count} خدمة ويب نشطة، و {apis_count} مسار برمجي]
- التهديدات الاستراتيجية المرصودة: [{vuln_count} ثغرة أمنية فعلية]
- اكتشافات التقنيات (غير مصنفة كثغرات): [{tech_count}]
- الملاحظات المعلوماتية: [{info_obs_count}]
- ملاحظات بخطورة غير محددة (UNKNOWN): [{unknown_count}]
- تغطية CVSS المرجعية الموثّقة على الثغرات الفعلية: [{cvss_cov_txt}]
- مؤشر الثغرات الحرجة (Critical): [{crit_count}]
- مؤشر الثغرات عالية الخطورة (High): [{high_count}]
- مؤشر الثغرات متوسطة الخطورة (Medium): [{med_count}]
- مؤشر الملاحظات والتنبيهات (Low & Info): [{low_count + info_count}]

## ⚠️ 3. تحليل الأثر المالي والتشغيلي على المؤسسة (Business Impact Analysis)

- الأثر المالي والتكاليف المحتملة: إن استغلال الثغرات المرصودة في بيئات الإنتاج قد يؤدي إلى خسائر مالية جسيمة نتيجة توقف المعاملات الرقمية، وتكاليف الاستجابة للحوادث والتحقيق الجنائي الرقمي، فضلاً عن احتمالية فرض غرامات تنظيمية نتيجة الإخلال بضوابط حماية البيانات.
- أثر السمعة وثقة المتعاملين: تمثل الثقة الرقمية الركيزة الأساسية لسمعة المؤسسة. إن حدوث أي اختراق أو تسريب لبيانات المستخدمين سيلحق ضرراً بالغاً بالصورة الذهنية والعلامة التجارية في الأوساط العامة، مما يؤدي إلى فقدان الشركاء والعملاء.
- استمرارية الخدمات والعمليات: تشير نتائج الفحص إلى وجود نقاط ضعف قد تستغل في تعطيل الخوادم والبوابات الحيوية، مما يهدد استمرارية الأعمال اليومية ويعطل سير العمل وسلاسل الإمداد الرقمية للمؤسسة.

## 🛡️ 4. التوصيات الاستراتيجية وحوكمة الأمن السيبراني

- قرارات الحوكمة والسياسات الأمنية: اعتماد سياسة أمنية ملزمة لتأمين دورة حياة تطوير البرمجيات (SSDLC)، وتفعيل ضوابط إدارة الهوية والوصول، وفرض معايير التشفير القياسية على جميع البوابات الرقمية.
- تخصيص الميزانيات وتطوير الكفاءات: رصد ميزانيات مخصصة لأدوات المراقبة والدفاع الاستباقي، وتأهيل الفرق البرمجية وإدارات الشبكات عبر دورات مكثفة في الأمن السيبراني واختبار الاختراق.
- خطة المتابعة والمراجعة الدورية: إلزامية إجراء فحوصات أمنية واختبارات اختراق دورية شاملة (ربع سنوية) عبر منصة YemenScan لمواكبة التهديدات المتجددة وضمان استمرارية التحصين.
"""
        return md.strip()

    else:
        # Technical Report
        sub_list_str = f"- إجمالي النطاقات الفرعية المكتشفة: {sub_count}\n"
        port_list_str = f"- إجمالي المنافذ المفتوحة: {ports_count}\n"
        url_list_str = f"- إجمالي عناوين الويب والخدمات النشطة: {urls_count}\n"

        vulns_section = []
        if not unique_vulns:
            vulns_section.append("لم يتم رصد ثغرات أمنية نشطة في هذا الفحص. جميع الاختبارات القياسية اجتازت بنجاح.")
        else:
            for v in unique_vulns[:15]:
                title = v.get("title", "ثغرة أمنية غير محددة")
                eff_sev = str(v.get("effective_severity") or v.get("severity") or "UNKNOWN").upper()
                scan_sev = str(v.get("scanner_severity") or eff_sev).upper()
                sev_src = v.get("severity_source") or "unknown"
                ref_parts = []
                if v.get("cve_id"):
                    ref_parts.append(f"CVE: {v['cve_id']}")
                if v.get("cwe_id"):
                    ref_parts.append(f"CWE: {v['cwe_id']}")
                if v.get("owasp_category"):
                    ref_parts.append(f"OWASP 2025: {v['owasp_category']}")
                if v.get("owasp_api_category"):
                    ref_parts.append(f"OWASP API 2023: {v['owasp_api_category']}")
                ref_str = " | ".join(ref_parts) if ref_parts else "غير متوفر مرجعياً (UNAVAILABLE)"

                cvss_txt = (
                    f"{v['cvss_score']} (v{v.get('cvss_version') or '?'} - {v.get('cvss_source') or 'official'})"
                    + (" [STALE - قد تكون قديمة]" if v.get("cvss_is_stale") else "")
                    if v.get("cvss_score") is not None
                    else f"N/A ({v.get('cvss_status') or 'UNAVAILABLE'})"
                )
                epss_txt = (
                    f"{v['epss_score']} (date={v.get('epss_date') or 'N/A'})"
                    if v.get("epss_score") is not None
                    else f"غير متوفر ({v.get('epss_status') or 'NOT_APPLICABLE'})"
                )
                kev_val = v.get("is_cisa_kev")
                kev_txt = "نعم (مدرج في CISA KEV)" if kev_val is True else ("لا (غير مدرج في CISA KEV)" if kev_val is False else f"غير متوفر ({v.get('kev_status') or 'NOT_APPLICABLE'})")
                target_url = v.get("url", f"https://{domain}")
                desc = v.get("description", "تم اكتشاف ملاحظة أمنية تتطلب المراجعة الفنية.")

                lang = "nginx"
                if "clickjacking" in title.lower() or "x-frame" in title.lower():
                    code = "add_header X-Frame-Options \"SAMEORIGIN\" always;\nadd_header Content-Security-Policy \"frame-ancestors 'self';\" always;"
                elif "cors" in title.lower():
                    code = f"# Whitelist only trusted application origins\nadd_header 'Access-Control-Allow-Origin' \"https://{domain}\" always;\nadd_header 'Access-Control-Allow-Credentials' 'true' always;"
                elif "csp" in title.lower() or "content-security-policy" in title.lower():
                    code = "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';\" always;"
                elif "cookie" in title.lower() or "httponly" in title.lower():
                    lang = "ini"
                    code = "session.cookie_httponly = 1\nsession.cookie_secure = 1\nsession.cookie_samesite = \"Strict\""
                else:
                    lang = "bash"
                    code = f"# التحقق من المسار وتأمين التكوينات\ncurl -I -s {target_url}\n# تطبيق التحديثات الأمنية وإعادة تشغيل الخدمة"

                item = f"""### {title} - الخطورة الفعّالة: {eff_sev} (مصدر التصنيف: {sev_src} | خطورة الأداة: {scan_sev})
- المعيار المرجعي الرسمي: {ref_str}
- مؤشرات التقييم المستقلة: CVSS: {cvss_txt} | EPSS: {epss_txt} | CISA KEV: {kev_txt}
- الرابط المتأثر (Target URL): `{target_url}`
- الوصف التقني وجذر المشكلة (Root Cause): {desc}
- كود وإعدادات المعالجة الصارمة (Remediation Config):
```{lang}
{code}
```"""
                vulns_section.append(item)

        vulns_joined = "\n\n".join(vulns_section)

        md = f"""## ⚙️ 1. النظرة العامة الفنية وبصمات التقنيات (Technical Overview)
- النطاق المستهدف: `{domain}`
{sub_list_str}{port_list_str}{url_list_str}- خوادم الويب وبيئات التشغيل: تم رصد الخدمات النشطة وإخضاعها لاختبارات الاستجابة وتحليل الترويسات.

## 🚨 2. السجل التفصيلي للثغرات والتهديدات التقنية (مرتبة حسب الأولوية)

{vulns_joined}

## 🔧 3. دليل تحصين الخوادم وتطبيقات الويب (Hardening Blueprint)
- تحصين ترويسات الأمان وتشفير الاتصال:
```nginx
# ترويسات الأمان الموصى بها لكافة خوادم الويب
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'self';" always;
```
- تأمين بيئة التشغيل وتحديث الحزم:
```bash
# فحص وتحديث الحزم البرمجية على الخادم
sudo apt-get update && sudo apt-get upgrade -y
# فحص شهادات SSL/TLS
openssl s_client -connect {domain}:443 -tls1_2
```
"""
        return md.strip()

def parse_markdown_inline(text: str) -> str:
    text = re.sub(r'`([^`]+)`', r'<code class="ltr-inline-code" dir="ltr">\1</code>', text)
    text = re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', text)
    text = re.sub(r'\*([^*]+)\*', r'<em>\1</em>', text)
    return text

def markdown_to_html(md_text: str) -> str:
    """Converts structured Markdown to clean semantic HTML for standalone export."""
    lines = md_text.splitlines()
    html_lines = []
    in_code_block = False
    code_lang = ""
    code_lines = []
    in_list = False
    in_table = False
    table_lines = []

    def render_table(t_lines):
        if not t_lines:
            return ""
        rows = []
        is_header = True
        h = ['<div class="table-responsive"><table class="report-table">']
        for row in t_lines:
            cells = [c.strip() for c in row.strip("|").split("|")]
            if all(re.match(r"^:?-+:?$", c) for c in cells):
                is_header = False
                continue
            tag = "th" if is_header else "td"
            cells_html = "".join(f"<{tag}>{parse_markdown_inline(c)}</{tag}>" for c in cells)
            rows.append(f"<tr>{cells_html}</tr>")
            if is_header:
                is_header = False
        h.extend(rows)
        h.append("</table></div>")
        return "\n".join(h)

    for line in lines:
        stripped = line.strip()

        if stripped.startswith("```"):
            if not in_code_block:
                in_code_block = True
                code_lang = stripped[3:].strip() or "text"
                code_lines = []
                continue
            else:
                in_code_block = False
                code_content = "\n".join(code_lines)
                html_lines.append(
                    f'<pre class="ltr-code-block language-{code_lang}" dir="ltr"><code class="ltr-code" dir="ltr">{code_content}</code></pre>'
                )
                code_lines = []
                continue

        if in_code_block:
            escaped = (line.replace("&", "&amp;")
                           .replace("<", "&lt;")
                           .replace(">", "&gt;"))
            code_lines.append(escaped)
            continue

        if in_list and not stripped.startswith("- "):
            html_lines.append("</ul>")
            in_list = False

        if stripped.startswith("|") and stripped.endswith("|"):
            if not in_table:
                in_table = True
                table_lines = []
            table_lines.append(stripped)
            continue
        elif in_table:
            html_lines.append(render_table(table_lines))
            table_lines = []
            in_table = False

        if stripped.startswith("### "):
            html_lines.append(f"<h3>{parse_markdown_inline(stripped[4:])}</h3>")
        elif stripped.startswith("## "):
            html_lines.append(f"<h2>{parse_markdown_inline(stripped[3:])}</h2>")
        elif stripped.startswith("# "):
            html_lines.append(f"<h1>{parse_markdown_inline(stripped[2:])}</h1>")
        elif stripped.startswith("> "):
            html_lines.append(f"<blockquote>{parse_markdown_inline(stripped[2:])}</blockquote>")
        elif stripped.startswith("- "):
            if not in_list:
                html_lines.append("<ul>")
                in_list = True
            html_lines.append(f"<li>{parse_markdown_inline(stripped[2:])}</li>")
        elif not stripped:
            html_lines.append("")
        else:
            html_lines.append(f"<p>{parse_markdown_inline(stripped)}</p>")

    if in_code_block and code_lines:
        code_content = "\n".join(code_lines)
        html_lines.append(f'<pre class="ltr-code-block language-{code_lang}" dir="ltr"><code class="ltr-code" dir="ltr">{code_content}</code></pre>')

    if in_list:
        html_lines.append("</ul>")

    if in_table and table_lines:
        html_lines.append(render_table(table_lines))

    return "\n".join(html_lines)

def build_standalone_html(report_md: str, scan_id: str, r_type: str, status: dict, op_stats: Optional[Dict[str, Any]] = None) -> str:
    """Builds a beautiful, responsive, self-contained HTML assessment report."""
    body_content = markdown_to_html(report_md)
    domain = status.get("target_domain", "Target")
    stats = status.get("stats", {}) if isinstance(status.get("stats"), dict) else {}
    sub_count = stats.get("subdomains_count", 0)
    ports_count = stats.get("open_ports_count", 0)
    urls_count = stats.get("live_urls_count", 0)
    apis_count = stats.get("api_endpoints_count", 0)
    vuln_count = op_stats["vulnerability_count"] if op_stats else stats.get("vulnerabilities_count", 0)
    tech_box_count = op_stats["technology_detection_count"] if op_stats else 0
    info_box_count = op_stats["informational_count"] if op_stats else 0
    cvss_box = (
        f"{op_stats['cvss_coverage_percentage']}%"
        if op_stats and op_stats["vulnerability_count"] else "N/A"
    )
    is_exec = (r_type == "executive")
    title = "التقرير الأمني الاستشاري للإدارة العليا (CISO Assessment)" if is_exec else "التقرير الأمني التقني للمطورين ومديري الأنظمة (Technical Remediation)"
    badge_theme = "#0284c7" if is_exec else "#6366f1"

    html = f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>YemenScan - {title} - {domain}</title>
    <link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;600;700;800;900&display=swap" rel="stylesheet">
    <style>
        :root {{
            --primary: {badge_theme};
            --text-dark: #0f172a;
            --text-muted: #64748b;
            --border-color: #cbd5e1;
            --bg-light: #f8fafc;
        }}
        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            font-family: 'Cairo', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
        }}
        body {{
            background-color: #f1f5f9;
            color: var(--text-dark);
            line-height: 1.7;
            padding: 24px 16px;
        }}
        .report-page {{
            max-width: 1000px;
            margin: 0 auto;
            background: #ffffff;
            border: 1px solid var(--border-color);
            border-radius: 12px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.06);
            overflow: hidden;
        }}
        .action-toolbar {{
            background: #0f172a;
            color: #ffffff;
            padding: 12px 24px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
        }}
        .action-toolbar h3 {{
            font-size: 0.95rem;
            color: #38bdf8;
        }}
        .action-buttons {{
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
        }}
        .btn {{
            padding: 8px 16px;
            border-radius: 8px;
            font-size: 0.85rem;
            font-weight: 700;
            cursor: pointer;
            border: none;
            text-decoration: none;
            display: inline-flex;
            align-items: center;
            gap: 6px;
            transition: all 0.2s;
        }}
        .btn-print {{
            background: #0284c7;
            color: #ffffff;
        }}
        .btn-print:hover {{
            background: #0369a1;
        }}
        .btn-download {{
            background: #334155;
            color: #ffffff;
        }}
        .btn-download:hover {{
            background: #475569;
        }}
        .report-header {{
            padding: 30px 36px 20px;
            border-bottom: 2px solid var(--primary);
            background: linear-gradient(180deg, #ffffff 0%, var(--bg-light) 100%);
        }}
        .brand-row {{
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            flex-wrap: wrap;
            gap: 16px;
            margin-bottom: 20px;
        }}
        .brand-title h1 {{
            font-size: 1.6rem;
            font-weight: 900;
            color: #0f172a;
        }}
        .brand-title p {{
            font-size: 0.95rem;
            color: var(--text-muted);
            font-weight: 600;
            margin-top: 4px;
        }}
        .meta-card {{
            background: #ffffff;
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 10px 16px;
            font-size: 0.82rem;
            color: #475569;
            line-height: 1.6;
        }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
            gap: 12px;
            margin-top: 20px;
        }}
        .stat-box {{
            background: #ffffff;
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 10px 14px;
            text-align: center;
        }}
        .stat-box .num {{
            font-size: 1.4rem;
            font-weight: 900;
            color: var(--primary);
        }}
        .stat-box .lbl {{
            font-size: 0.75rem;
            color: var(--text-muted);
            font-weight: 700;
        }}
        .report-body {{
            padding: 36px;
            color: #1e293b;
            font-size: 10.5pt;
        }}
        .report-body h1, .report-body h2, .report-body h3 {{
            color: #0f172a;
            margin-top: 24px;
            margin-bottom: 12px;
            font-weight: 800;
        }}
        .report-body h1 {{
            font-size: 1.4rem;
            border-bottom: 2px solid var(--primary);
            padding-bottom: 6px;
        }}
        .report-body h2 {{
            font-size: 1.2rem;
            color: var(--primary);
        }}
        .report-body h3 {{
            font-size: 1.05rem;
            color: #0f172a;
        }}
        .report-body p {{
            margin-bottom: 14px;
        }}
        .report-body ul, .report-body ol {{
            margin-right: 24px;
            margin-bottom: 16px;
        }}
        .report-body li {{
            margin-bottom: 6px;
        }}
        .report-body blockquote {{
            background: #f8fafc;
            border-right: 4px solid var(--primary);
            padding: 12px 18px;
            border-radius: 6px;
            margin: 16px 0;
            color: #334155;
            font-style: italic;
        }}
        pre, .ltr-code-block {{
            direction: ltr !important;
            text-align: left !important;
            unicode-bidi: isolate !important;
            background-color: #0f172a !important;
            color: #38bdf8 !important;
            border: 1px solid #1e293b !important;
            border-radius: 8px;
            padding: 14px 18px;
            margin: 16px 0;
            font-family: Consolas, Monaco, 'Courier New', monospace;
            font-size: 0.88rem;
            line-height: 1.5;
            white-space: pre-wrap !important;
            word-wrap: break-word !important;
            overflow-wrap: break-word !important;
            overflow-x: auto;
        }}
        pre code, .ltr-code {{
            direction: ltr !important;
            text-align: left !important;
            unicode-bidi: isolate !important;
            color: #34d399 !important;
            background: transparent !important;
            padding: 0 !important;
            border: none !important;
        }}
        :not(pre) > code, .ltr-inline-code {{
            direction: ltr !important;
            text-align: left !important;
            unicode-bidi: isolate !important;
            display: inline-block;
            background: #e2e8f0;
            color: #0369a1;
            padding: 2px 6px;
            border-radius: 4px;
            font-family: Consolas, Monaco, monospace;
            font-size: 0.85em;
        }}
        .table-responsive {{
            overflow-x: auto;
            margin: 16px 0;
        }}
        .report-table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 0.9rem;
        }}
        .report-table th, .report-table td {{
            border: 1px solid var(--border-color);
            padding: 10px 14px;
            text-align: right;
        }}
        .report-table th {{
            background: #f1f5f9;
            font-weight: 800;
            color: #0f172a;
        }}
        .report-table tr:nth-child(even) {{
            background: #f8fafc;
        }}
        .report-footer {{
            border-top: 1px solid var(--border-color);
            padding: 16px 36px;
            background: var(--bg-light);
            text-align: center;
            font-size: 0.8rem;
            color: var(--text-muted);
        }}
        @media print {{
            @page {{
                size: A4 portrait;
                margin: 12mm 10mm;
            }}
            body {{
                background: #ffffff !important;
                padding: 0 !important;
            }}
            .action-toolbar {{
                display: none !important;
            }}
            .report-page {{
                border: none !important;
                box-shadow: none !important;
                max-width: 100% !important;
            }}
            pre, .ltr-code-block {{
                background-color: #0f172a !important;
                color: #38bdf8 !important;
                page-break-inside: avoid !important;
                break-inside: avoid !important;
            }}
            .report-body h1, .report-body h2, .report-body h3 {{
                page-break-after: avoid !important;
                break-after: avoid !important;
            }}
            .report-table, tr {{
                page-break-inside: avoid !important;
                break-inside: avoid !important;
            }}
        }}
    </style>
</head>
<body>
    <div class="report-page">
        <div class="action-toolbar">
            <h3>🛡️ تقرير التقييم الأمني - منظومة YemenScan</h3>
            <div class="action-buttons">
                <button onclick="window.print()" class="btn btn-print">🖨️ طباعة التقرير / حفظ PDF</button>
                <a href="/api/scan/{scan_id}/export/markdown?report_type={r_type}" class="btn btn-download">📝 تحميل Markdown</a>
                <a href="/api/scan/{scan_id}/export/json" class="btn btn-download">📊 تحميل JSON</a>
                <a href="/" class="btn btn-download">🏠 لوحة التحكم</a>
            </div>
        </div>

        <div class="report-header">
            <div class="brand-row">
                <div class="brand-title">
                    <h1>🛡️ YemenScan Cyber Security Platform</h1>
                    <p>{title}</p>
                </div>
                <div class="meta-card">
                    <div><strong>النطاق المستهدف:</strong> <span dir="ltr" style="font-family: monospace; font-weight: bold;">{domain}</span></div>
                    <div><strong>معرف الفحص:</strong> <span dir="ltr" style="font-family: monospace;">{scan_id}</span></div>
                    <div><strong>تاريخ الإصدار:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M')}</div>
                    <div><strong>التصنيف:</strong> <span style="color: #b91c1c; font-weight: bold;">سري ومحمي (Confidential)</span></div>
                </div>
            </div>

            <div class="stats-grid">
                <div class="stat-box">
                    <div class="num">{sub_count}</div>
                    <div class="lbl">النطاقات الفرعية</div>
                </div>
                <div class="stat-box">
                    <div class="num">{ports_count}</div>
                    <div class="lbl">المنافذ المفتوحة</div>
                </div>
                <div class="stat-box">
                    <div class="num">{urls_count}</div>
                    <div class="lbl">خدمات الويب</div>
                </div>
                <div class="stat-box">
                    <div class="num">{apis_count}</div>
                    <div class="lbl">مسارات الـ APIs</div>
                </div>
                <div class="stat-box">
                    <div class="num" style="color: #ef4444;">{vuln_count}</div>
                    <div class="lbl">الثغرات الفعلية</div>
                </div>
                <div class="stat-box">
                    <div class="num">{tech_box_count}</div>
                    <div class="lbl">اكتشافات التقنيات</div>
                </div>
                <div class="stat-box">
                    <div class="num">{info_box_count}</div>
                    <div class="lbl">ملاحظات معلوماتية</div>
                </div>
                <div class="stat-box">
                    <div class="num">{cvss_box}</div>
                    <div class="lbl">تغطية CVSS الموثّقة</div>
                </div>
            </div>
        </div>

        <div class="report-body">
            {body_content}
        </div>

        <div class="report-footer">
            تم توليد هذا التقرير الأمني آلياً عبر منصة YemenScan لإدارة سطح الهجوم واختبار الاختراق • جميع الحقوق محفوظة 2026
        </div>
    </div>
</body>
</html>"""
    return html

@app.get("/api/scans/{scan_id}/ai-report", include_in_schema=False)
@app.get("/api/scan/{scan_id}/ai-report", include_in_schema=False)
def generate_ai_report(
    scan_id: str,
    refresh: bool = Query(False),
    report_type: str = Query("executive", description="Type of report: 'executive' (CISO) or 'technical' (SysAdmins)"),
    db: Optional[Session] = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    قراءة نتائج الفحص الأمني الموثقة من قاعدة بيانات PostgreSQL
    (`VulnerabilityFindings` + `VulnerabilityCatalog` + `FindingCVELink`)
    وتمريرها إلى نماذج الذكاء الاصطناعي (Google Gemini) مع حفظ لقطة مرجعية غير قابلة
    للتغيير (`reference_snapshot`) داخل `AIReports.report_metadata`.
    لا يُسمح لمخرجات الذكاء الاصطناعي بتعديل أي حقل مرجعي في قاعدة البيانات.
    """
    close_db_after = False
    if not isinstance(db, Session):
        db = SessionLocal()
        close_db_after = True

    try:
        _check_scan_read_access(db, scan_id, current_user)
        session_dir = get_session_dir(scan_id)
        session_exists = os.path.exists(session_dir)
        if not session_exists:
            try:
                s_rec = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
                if s_rec:
                    session_exists = True
                    os.makedirs(session_dir, exist_ok=True)
            except Exception:
                pass

        if not session_exists:
            raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

        r_type = "technical" if report_type.lower() == "technical" else "executive"

        # Resolve current published_attempt_id so stale reports from an earlier attempt are never served
        _status_snapshot = get_status(scan_id) or {}
        current_published_attempt_id = _status_snapshot.get("published_attempt_id")
        if not current_published_attempt_id:
            try:
                from core.scan_lifecycle import ExecutionManifestStore
                _m = ExecutionManifestStore.load(session_dir, scan_id=scan_id)
                current_published_attempt_id = _m.get("published_attempt_id")
            except Exception:
                current_published_attempt_id = None

        # 0. التحقق أولاً من جدول AIReports في قاعدة البيانات إذا لم يُطلب التحديث
        if not refresh:
            try:
                db_report = db.query(AIReports).filter(AIReports.scan_id == scan_id).first()
                if db_report:
                    db_rep_meta = db_report.report_metadata if isinstance(db_report.report_metadata, dict) else {}
                    db_rep_att = db_rep_meta.get("published_attempt_id")
                    cache_fresh = (not current_published_attempt_id) or (db_rep_att == current_published_attempt_id)
                    cached_text = db_report.technical_report if r_type == "technical" else db_report.executive_report
                    if cache_fresh and cached_text and cached_text.strip():
                        return {
                            "status": "success",
                            "scan_id": scan_id,
                            "report_type": r_type,
                            "model_used": "Gemini (Database Cached)",
                            "cached": True,
                            "published_attempt_id": db_rep_att,
                            "ai_report_markdown": cached_text.strip()
                        }
            except Exception as e:
                print(f"[!] Warning: DB query error for AIReports cache: {e}", flush=True)

            # فحص الملف المؤقت على القرص كإجراء احتياطي وتحديث قاعدة البيانات به
            cached_report_file = os.path.join(session_dir, f"ai_report_{r_type}.md")
            cached_meta_file = os.path.join(session_dir, f"ai_report_{r_type}.json")
            if not os.path.exists(cached_report_file) and r_type == "executive":
                legacy_f = os.path.join(session_dir, "ai_report.md")
                if os.path.exists(legacy_f):
                    cached_report_file = legacy_f

            if os.path.exists(cached_report_file):
                try:
                    with open(cached_report_file, "r", encoding="utf-8") as cf:
                        cached_md = cf.read()
                    model_used = "gemini-3.6-flash"
                    disk_rep_att = None
                    if os.path.exists(cached_meta_file):
                        with open(cached_meta_file, "r", encoding="utf-8") as mf:
                            meta = json.load(mf)
                            model_used = meta.get("model_used", model_used)
                            disk_rep_att = meta.get("published_attempt_id")
                    disk_fresh = (not current_published_attempt_id) or (disk_rep_att == current_published_attempt_id)
                    if disk_fresh:
                        # حفظ التقرير الموجود على القرص إلى قاعدة البيانات للاستعلامات القادمة
                        try:
                            _disk_meta_save = {"published_attempt_id": disk_rep_att} if disk_rep_att else None
                            if r_type == "executive":
                                save_ai_report(db, scan_id, executive_report=cached_md, report_metadata=_disk_meta_save)
                            else:
                                save_ai_report(db, scan_id, technical_report=cached_md, report_metadata=_disk_meta_save)
                        except Exception:
                            pass

                        return {
                            "status": "success",
                            "scan_id": scan_id,
                            "report_type": r_type,
                            "model_used": model_used,
                            "cached": True,
                            "published_attempt_id": disk_rep_att,
                            "ai_report_markdown": cached_md
                        }
                except Exception:
                    pass

        # 1. جلب الثغرات المكتشفة للجلسة من جدول VulnerabilityFindings مع الربط بجدول VulnerabilityCatalog
        vulns_list = []
        try:
            rows = (
                db.query(VulnerabilityFindings, VulnerabilityCatalog)
                .outerjoin(VulnerabilityCatalog, VulnerabilityFindings.catalog_id == VulnerabilityCatalog.id)
                .filter(VulnerabilityFindings.scan_id == scan_id)
                .all()
            )
            if rows:
                for finding, catalog in rows:
                    item = _serialize_finding_with_catalog(finding, catalog, db=db)
                    item.pop("raw_output", None)
                    vulns_list.append(item)
        except Exception as e:
            print(f"[!] Warning: DB query error for VulnerabilityFindings: {e}", flush=True)

        # Fallback إلى الملفات المحلية إذا لم تكن مسجلة في قاعدة البيانات بعد
        if not vulns_list and os.path.exists(session_dir):
            vuln_file = os.path.join(session_dir, "unified_vulnerabilities.json")
            if not os.path.exists(vuln_file):
                vuln_file = os.path.join(session_dir, "vulnerabilities.json")
            if os.path.exists(vuln_file):
                try:
                    with open(vuln_file, "r", encoding="utf-8", errors="replace") as f:
                        content = f.read().strip()
                        if content.startswith("["):
                            vulns_list = json.loads(content)
                        else:
                            for line in content.splitlines():
                                if line.strip():
                                    try:
                                        vulns_list.append(json.loads(line.strip()))
                                    except Exception:
                                        pass
                except Exception:
                    vulns_list = []

        vulns_data = json.dumps(vulns_list, ensure_ascii=False, indent=2) if vulns_list else "[]"

        # بيانات النطاق والإحصائيات
        domain = "النطاق المستهدف"
        try:
            s_rec = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
            if s_rec and s_rec.target and s_rec.target.domain_name:
                domain = s_rec.target.domain_name
        except Exception:
            pass

        status = get_status(scan_id) or {}
        if domain == "النطاق المستهدف":
            domain = status.get("target_domain", domain)

        stats = status.get("stats", {}) if isinstance(status.get("stats"), dict) else {}
        sub_count = stats.get("subdomains_count", 0)
        ports_count = stats.get("open_ports_count", 0)
        urls_count = stats.get("live_urls_count", 0)
        apis_count = stats.get("api_endpoints_count", 0)
        vuln_count = len(vulns_list) if vulns_list else stats.get("vulnerabilities_count", 0)

        # حساب الإحصائيات من جدول Assets إذا لم تتوفر
        try:
            db_assets = db.query(Assets).filter(Assets.scan_id == scan_id).all()
            if db_assets:
                if not urls_count:
                    urls_count = len([a for a in db_assets if not a.is_api])
                if not apis_count:
                    apis_count = len([a for a in db_assets if a.is_api])
                if not sub_count:
                    sub_count = len({h for h in (extract_normalized_host(a.url) for a in db_assets if a.url) if h})
                if not ports_count:
                    ports_count = len({a.open_ports for a in db_assets if a.open_ports})
        except Exception:
            pass

        has_vulns = bool(vulns_list and len(vulns_list) > 0)
        if not has_vulns:
            vulns_data_summary = f"""ملخص الفحص الأمني (لا توجد ثغرات مكشوفة):
- النطاق المستهدف: {domain}
- إجمالي النطاقات الفرعية المكتشفة: {sub_count}
- إجمالي المنافذ المفتوحة: {ports_count}
- إجمالي عناوين الويب النشطة: {urls_count}
- إجمالي واجهات برمجة التطبيقات (APIs) المفحوصة: {apis_count}
- حالة الثغرات: تم اجتياز اختبارات فحص الثغرات (Nuclei & Wapiti) بنجاح دون رصد مؤشرات اختراق نشطة (0 Vulnerabilities)."""
        else:
            vulns_data_summary = f"""بيانات الفحص الأمني المكتشفة (JSON):
```json
{vulns_data}
```"""

        # 2. الحصول على مفتاح GEMINI_API_KEY
        api_key = get_gemini_api_key()

        # 3. اختيار System Prompt وموجه المستخدم بدقة بحسب نوع التقرير
        if r_type == "executive":
            system_prompt = SYSTEM_PROMPT_EXECUTIVE
            user_prompt = f"""قم بتحليل نتائج الفحص الأمني التالية للنطاق المستهدف ({domain}) وكتابة التقرير التنفيذي للإدارة العليا:

{vulns_data_summary}

تذكير حاسم: يُمنع منعاً باتاً كتابة أي كود برمجي أو أوامر شل أو إعدادات خوادم فنية في هذا التقرير، والتركيز بالكامل على مخاطر الأعمال والسمعة والتكاليف المالية."""
        else:
            system_prompt = SYSTEM_PROMPT_TECHNICAL
            user_prompt = f"""قم بتحليل نتائج الفحص الأمني التالية للنطاق المستهدف ({domain}) وكتابة التقرير التقني المفصل:

{vulns_data_summary}

تذكير حاسم: ضع جميع الأكواد وإعدادات الإصلاح داخل كتل برمجية معزولة (```) محددة اللغة (nginx, apache, bash, ini...)، واستخدم حصراً علامة (-) للقوائم النقطية."""

        # 4. قائمة النماذج المرشحة مع دعم التبديل التلقائي بدءاً من النماذج المدعومة حالياً
        candidate_models = [
            "gemini-3.6-flash",
            "gemini-3.5-flash",
            "gemini-2.5-flash"
        ]

        report_markdown = None
        successful_model = None

        import requests

        if api_key:
            for model_name in candidate_models:
                try:
                    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={api_key}"
                    headers = {"Content-Type": "application/json"}
                    payload = {
                        "system_instruction": {
                            "parts": [{"text": system_prompt}]
                        },
                        "contents": [
                            {"parts": [{"text": user_prompt}]}
                        ],
                        "generationConfig": {
                            "temperature": 0.2,
                            "topP": 0.85,
                            "maxOutputTokens": 4096
                        }
                    }
                    res = requests.post(url, headers=headers, json=payload, timeout=25)
                    if res.status_code == 200:
                        res_data = res.json()
                        candidates = res_data.get("candidates", [])
                        if candidates:
                            parts = candidates[0].get("content", {}).get("parts", [])
                            if parts and "text" in parts[0] and parts[0]["text"].strip():
                                report_markdown = parts[0]["text"].strip()
                                successful_model = model_name
                                break
                except Exception:
                    pass

        # 5. شبكة الأمان الشاملة (Fallback Engine): تقرأ البيانات المرجعية من PostgreSQL أولاً
        if not report_markdown:
            report_markdown = generate_fallback_report(scan_id, r_type, db=db)
            successful_model = "YemenScan Rule-Based Report Engine (Offline Fallback)"

        # 6. تطبيق التعقيم والتنظيف البرمجي الصارم (Sanitization Guardrails)
        if r_type == "executive":
            report_markdown = sanitize_executive_report(report_markdown)
        else:
            report_markdown = sanitize_technical_report(report_markdown)

        # 6.5. التحقق المرجعي الآلي لمطابقة مخرجات الذكاء الاصطناعي مع بيانات PostgreSQL المخزنة
        fidelity_audit = audit_ai_report_reference_fidelity(report_markdown, vulns_list)
        gemini_raw_audit = None
        if fidelity_audit["status"] != "MATCHED" and successful_model and "Fallback" not in successful_model:
            gemini_raw_audit = {
                "model_used": successful_model,
                **fidelity_audit,
            }
            print(
                f"[!] Reference fidelity mismatch in Gemini output for {scan_id}: {gemini_raw_audit}. Falling back to verified report engine.",
                flush=True,
            )
            fallback_md = generate_fallback_report(scan_id, r_type, db=db)
            report_markdown = (
                sanitize_executive_report(fallback_md)
                if r_type == "executive"
                else sanitize_technical_report(fallback_md)
            )
            successful_model = f"{successful_model} -> Verified Fallback Guard"
            fidelity_audit = audit_ai_report_reference_fidelity(report_markdown, vulns_list)

        # 7. بناء لقطة مرجعية ثابتة (Immutable Reference Snapshot) وحفظ التقرير في AIReports فقط
        from datetime import timezone as _tz
        reference_snapshot = {
            "snapshot_created_at": datetime.now(_tz.utc).isoformat(),
            "report_type": r_type,
            "findings_count": len(vulns_list),
            "findings_reference_state": [
                {
                    "id": v.get("id"),
                    "title": v.get("title"),
                    "cve_id": v.get("cve_id"),
                    "cve_ids": v.get("cve_ids"),
                    "cwe_id": v.get("cwe_id"),
                    "cwe_ids": v.get("cwe_ids"),
                    "scanner_severity": v.get("scanner_severity"),
                    "cvss_severity": v.get("cvss_severity"),
                    "effective_severity": v.get("effective_severity") or v.get("severity"),
                    "cvss_score": v.get("cvss_score"),
                    "cvss_version": v.get("cvss_version"),
                    "cvss_source": v.get("cvss_source"),
                    "cvss_status": v.get("cvss_status"),
                    "epss_score": v.get("epss_score"),
                    "epss_date": v.get("epss_date"),
                    "epss_status": v.get("epss_status"),
                    "is_cisa_kev": v.get("is_cisa_kev"),
                    "kev_status": v.get("kev_status"),
                    "owasp_2025_categories": v.get("owasp_2025_categories"),
                    "owasp_2021_categories": v.get("owasp_2021_categories"),
                    "owasp_api_2023_categories": v.get("owasp_api_2023_categories"),
                    "enrichment_status": v.get("enrichment_status"),
                }
                for v in vulns_list[:200]
            ],
        }
        meta_payload = {
            f"reference_snapshot_{r_type}": reference_snapshot,
            "reference_snapshot": reference_snapshot,
            f"reference_fidelity_audit_{r_type}": fidelity_audit,
            "generated_at": datetime.now().isoformat(),
            "model_used": successful_model,
            "published_attempt_id": current_published_attempt_id,
            "reference_fidelity_audit": fidelity_audit,
        }
        if gemini_raw_audit is not None:
            meta_payload["gemini_raw_fidelity_audit"] = gemini_raw_audit

        try:
            if r_type == "executive":
                save_ai_report(
                    db,
                    scan_id,
                    executive_report=report_markdown,
                    model_used=successful_model,
                    report_metadata=meta_payload,
                )
            else:
                save_ai_report(
                    db,
                    scan_id,
                    technical_report=report_markdown,
                    model_used=successful_model,
                    report_metadata=meta_payload,
                )
        except Exception as e:
            print(f"[!] Warning: Failed to save AI report to DB for scan_id {scan_id}: {e}", flush=True)

        # 8. حفظ التقرير في مجلد الجلسة كمرجع محلي متزامن
        try:
            cached_report_file = os.path.join(session_dir, f"ai_report_{r_type}.md")
            cached_meta_file = os.path.join(session_dir, f"ai_report_{r_type}.json")
            from core.fs_utils import atomic_write_bytes, atomic_write_json
            atomic_write_bytes(cached_report_file, report_markdown.encode("utf-8"), fsync=True)
            atomic_write_json(cached_meta_file, {
                "scan_id": scan_id,
                "report_type": r_type,
                "model_used": successful_model,
                "published_attempt_id": current_published_attempt_id,
                "generated_at": datetime.now().isoformat()
            }, indent=2, ensure_ascii=False, fsync=True)
        except Exception:
            pass

        return {
            "status": "success",
            "scan_id": scan_id,
            "report_type": r_type,
            "model_used": successful_model,
            "cached": False,
            "ai_report_markdown": report_markdown,
            "reference_fidelity_audit": fidelity_audit,
        }
    finally:
        if close_db_after:
            db.close()

@app.get("/api/scans/{scan_id}/export/markdown", include_in_schema=False)
@app.get("/api/scan/{scan_id}/export/markdown", include_in_schema=False)
def export_scan_markdown(
    scan_id: str,
    report_type: str = Query("executive", description="'executive' or 'technical'"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """تنزيل التقرير الأمني بصيغة Markdown (.md) مع ترويسات التنزيل المباشر."""
    _check_scan_read_access(db, scan_id, current_user)
    r_type = "technical" if report_type.lower() == "technical" else "executive"
    session_dir = get_session_dir(scan_id)
    content = None

    # Check DB AIReports first
    try:
        report_record = db.query(AIReports).filter(AIReports.scan_id == scan_id).first()
        if report_record:
            cached_text = report_record.technical_report if r_type == "technical" else report_record.executive_report
            if cached_text and cached_text.strip():
                content = cached_text.strip()
    except Exception as e:
        print(f"[!] Warning: DB query error for AIReports in export_scan_markdown: {e}", flush=True)

    # Check file on disk if not in DB
    if not content:
        report_file = os.path.join(session_dir, f"ai_report_{r_type}.md")
        if os.path.exists(report_file):
            try:
                with open(report_file, "r", encoding="utf-8") as f:
                    content = f.read()
            except Exception:
                pass

    # Generate if not found
    if not content:
        res = generate_ai_report(scan_id=scan_id, refresh=False, report_type=r_type, db=db, current_user=current_user)
        content = res.get("ai_report_markdown", "") if isinstance(res, dict) else ""

    if not content:
        content = generate_fallback_report(scan_id, r_type, db=db)

    filename = f"YemenScan_{r_type.capitalize()}_Report_{scan_id}.md"
    return Response(
        content=content,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )

@app.get("/api/scans/{scan_id}/export/html", include_in_schema=False)
@app.get("/api/scan/{scan_id}/export/html", include_in_schema=False)
def export_scan_html(
    scan_id: str,
    report_type: str = Query("executive", description="'executive' or 'technical'"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """توليد واستعراض تقرير أمني HTML متكامل ومستقل بذاته وجاهز للطباعة الفورية."""
    _check_scan_read_access(db, scan_id, current_user)
    status = get_status(scan_id) or {}
    r_type = "technical" if report_type.lower() == "technical" else "executive"
    session_dir = get_session_dir(scan_id)
    content = None

    # Check DB AIReports first
    try:
        report_record = db.query(AIReports).filter(AIReports.scan_id == scan_id).first()
        if report_record:
            cached_text = report_record.technical_report if r_type == "technical" else report_record.executive_report
            if cached_text and cached_text.strip():
                content = cached_text.strip()
    except Exception as e:
        print(f"[!] Warning: DB query error for AIReports in export_scan_html: {e}", flush=True)

    # Check file on disk if not in DB
    if not content:
        report_file = os.path.join(session_dir, f"ai_report_{r_type}.md")
        if os.path.exists(report_file):
            try:
                with open(report_file, "r", encoding="utf-8") as f:
                    content = f.read()
            except Exception:
                pass

    # Generate if not found
    if not content:
        res = generate_ai_report(scan_id=scan_id, refresh=False, report_type=r_type, db=db, current_user=current_user)
        content = res.get("ai_report_markdown", "") if isinstance(res, dict) else ""

    if not content:
        content = generate_fallback_report(scan_id, r_type, db=db)

    html_op_stats = None
    try:
        html_op_stats = _summarize_finding_categories(_load_enriched_scan_findings(db, scan_id))
    except Exception:
        html_op_stats = None
    html_content = build_standalone_html(content, scan_id, r_type, status, op_stats=html_op_stats)
    filename = f"YemenScan_{r_type.capitalize()}_Report_{scan_id}.html"
    return HTMLResponse(
        content=html_content,
        headers={"Content-Disposition": f'inline; filename="{filename}"'}
    )

@app.get("/api/scans/{scan_id}/export/json", include_in_schema=False)
@app.get("/api/scan/{scan_id}/export/json", include_in_schema=False)
def export_scan_json(
    scan_id: str,
    report_type: Optional[str] = Query(None, description="Optional filter: 'executive' or 'technical'"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """تصدير شامل لكافة بيانات التقييم الأمني والتقارير التنفيذية والتقنية بصيغة JSON مهيكلة."""
    _check_scan_read_access(db, scan_id, current_user)
    status = get_status(scan_id) or {}
    session_dir = get_session_dir(scan_id)

    # 1. Assets from DB
    subdomains = []
    ports = []
    active_urls = []
    api_endpoints = []
    try:
        assets = db.query(Assets).filter(Assets.scan_id == scan_id).all()
        if assets:
            sub_set = set()
            port_set = set()
            for a in assets:
                if a.url:
                    host = extract_normalized_host(a.url)
                    if host:
                        sub_set.add(host)
                if a.open_ports:
                    for p in str(a.open_ports).split(","):
                        if p.strip():
                            port_set.add(p.strip())
                ts = a.tech_stack or {}
                if a.is_api:
                    api_endpoints.append({
                        "url": a.url,
                        "status_code": ts.get("status_code", 200),
                        "path": ts.get("path", urlparse(a.url).path),
                        "content_type": ts.get("content_type", "application/json"),
                    })
                else:
                    active_urls.append({
                        "url": a.url,
                        "status_code": ts.get("status_code", 200),
                        "title": ts.get("title", ""),
                        "webserver": ts.get("webserver", ""),
                        "tech": ts.get("tech", []),
                    })
            subdomains = sorted(list(sub_set))
            ports = sorted(list(port_set))
    except Exception as e:
        print(f"[!] Warning: DB query error in export_scan_json: {e}", flush=True)

    # Fallback to files if DB assets were empty
    if not subdomains and os.path.exists(session_dir):
        sub_file = os.path.join(session_dir, "subdomains.txt")
        if os.path.exists(sub_file):
            with open(sub_file, "r", encoding="utf-8") as f:
                subdomains = [line.strip() for line in f if line.strip()]

    if not ports and os.path.exists(session_dir):
        ports_file = os.path.join(session_dir, "ports.txt")
        if os.path.exists(ports_file):
            with open(ports_file, "r", encoding="utf-8") as f:
                ports = [line.strip() for line in f if line.strip()]

    if not active_urls and os.path.exists(session_dir):
        urls_file = os.path.join(session_dir, "active_urls.json")
        if os.path.exists(urls_file):
            with open(urls_file, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.strip():
                        try:
                            active_urls.append(json.loads(line.strip()))
                        except Exception:
                            pass

    if not api_endpoints and os.path.exists(session_dir):
        api_file = os.path.join(session_dir, "api_endpoints.json")
        if os.path.exists(api_file):
            with open(api_file, "r", encoding="utf-8") as f:
                try:
                    api_endpoints = json.load(f)
                except Exception:
                    pass

    # 2. Vulnerabilities from DB
    vulns = []
    try:
        rows = (
            db.query(VulnerabilityFindings, VulnerabilityCatalog)
            .outerjoin(VulnerabilityCatalog, VulnerabilityFindings.catalog_id == VulnerabilityCatalog.id)
            .filter(VulnerabilityFindings.scan_id == scan_id)
            .all()
        )
        if rows:
            for finding, catalog in rows:
                vulns.append(_serialize_finding_with_catalog(finding, catalog, db=db))
    except Exception as e:
        print(f"[!] Warning: DB query error for vulns in export_scan_json: {e}", flush=True)

    if not vulns and os.path.exists(session_dir):
        vuln_file = os.path.join(session_dir, "unified_vulnerabilities.json")
        if os.path.exists(vuln_file):
            try:
                with open(vuln_file, "r", encoding="utf-8", errors="replace") as f:
                    vulns = json.load(f)
            except Exception:
                pass

    # 3. Cached Reports from DB
    reports = {}
    try:
        db_rep = db.query(AIReports).filter(AIReports.scan_id == scan_id).first()
        if db_rep:
            if db_rep.executive_report:
                reports["executive"] = db_rep.executive_report
            if db_rep.technical_report:
                reports["technical"] = db_rep.technical_report
    except Exception:
        pass

    for rt in ["executive", "technical"]:
        if rt not in reports and os.path.exists(session_dir):
            rf = os.path.join(session_dir, f"ai_report_{rt}.md")
            if os.path.exists(rf):
                try:
                    with open(rf, "r", encoding="utf-8") as f:
                        reports[rt] = f.read()
                except Exception:
                    pass

    target_domain = status.get("target_domain")
    if not target_domain:
        try:
            s_rec = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
            if s_rec and s_rec.target:
                target_domain = s_rec.target.domain_name
        except Exception:
            pass
    target_domain = target_domain or ""

    waf_info = {}
    try:
        from core.origin_recon import load_waf_bypass_info
        waf_info = load_waf_bypass_info(session_dir)
    except Exception:
        pass

    cat_counts = _summarize_finding_categories(vulns)
    export_data = {
        "assessment_meta": {
            "platform": "YemenScan Cyber Security Platform",
            "version": "2.0.0",
            "scan_id": scan_id,
            "target_domain": target_domain,
            "created_at": status.get("created_at", ""),
            "exported_at": datetime.now().isoformat(),
            "status": status.get("current_stage", ""),
            "is_completed": status.get("is_completed", False)
        },
        "waf_bypass": waf_info,
        "stats": status.get("stats", {
            "subdomains_count": len(subdomains),
            "open_ports_count": len(ports),
            "live_urls_count": len(active_urls),
            "api_endpoints_count": len(api_endpoints),
            "vulnerabilities_count": cat_counts["vulnerability_count"],
            "technology_detection_count": cat_counts["technology_detection_count"],
            "informational_count": cat_counts["informational_count"],
            "unknown_severity_count": cat_counts["unknown_severity_count"],
            "vulnerabilities_with_verified_cvss_count": cat_counts["vulnerabilities_with_verified_cvss_count"],
            "vulnerabilities_without_verified_cvss_count": cat_counts["vulnerabilities_without_verified_cvss_count"],
            "cvss_coverage_percentage": cat_counts["cvss_coverage_percentage"],
            "total_observations": cat_counts["total_observations"],
        }),
        "surface_discovery": {
            "subdomains_count": len(subdomains),
            "subdomains": subdomains,
            "open_ports_count": len(ports),
            "open_ports": ports
        },
        "web_probing": {
            "live_services_count": len(active_urls),
            "live_services": active_urls,
            "api_endpoints_count": len(api_endpoints),
            "api_endpoints": api_endpoints
        },
        "vulnerabilities": {
            "total_count": cat_counts["vulnerability_count"],
            **cat_counts,
            "findings": vulns
        },
        "reports": reports
    }
    
    filename = f"YemenScan_Full_Assessment_{scan_id}.json"
    return Response(
        content=json.dumps(export_data, ensure_ascii=False, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@app.get("/api/enrichment/status", tags=["2. نتائج واستخراج الأصول والثغرات (Findings & Assets)"])
def get_enrichment_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Returns operational telemetry for the Reference Security Enrichment subsystem:
    per-source sync metadata (CISA KEV, FIRST EPSS, MITRE CWE, OWASP 2025/2021/API 2023,
    NIST NVD), CWE catalog size, active/withdrawn KEV counts, and catalog verification
    state breakdown. Never exposes any user-owned scan findings.
    """
    from core.cvss_validator import CVSS_SELECTION_POLICY
    from core.cwe_owasp_kb import CWE_CONTENT_DATE, CWE_CONTENT_VERSION
    from core.threat_intel_client import get_nvd_api_key

    cwe_count = db.query(CWEDefinition).count()
    kev_active_count = db.query(CISAKEVEntry).filter(CISAKEVEntry.is_active.is_(True)).count()
    kev_withdrawn_count = db.query(CISAKEVEntry).filter(CISAKEVEntry.is_active.is_(False)).count()
    total_catalog = db.query(VulnerabilityCatalog).count()
    quarantined_test_count = db.query(VulnerabilityCatalog).filter(
        VulnerabilityCatalog.enrichment_status == "QUARANTINED_TEST"
    ).count()
    operational_total = total_catalog - quarantined_test_count

    status_breakdown: Dict[str, int] = {}
    for st in ("VERIFIED", "PENDING", "PARTIAL", "UNAVAILABLE", "NOT_APPLICABLE", "STALE", "CONFLICT", "REJECTED", "ERROR", "QUARANTINED_TEST"):
        cnt = db.query(VulnerabilityCatalog).filter(VulnerabilityCatalog.enrichment_status == st).count()
        status_breakdown[st] = cnt

    kev_catalog_true = db.query(VulnerabilityCatalog).filter(VulnerabilityCatalog.is_cisa_kev.is_(True)).count()
    kev_catalog_false = db.query(VulnerabilityCatalog).filter(VulnerabilityCatalog.is_cisa_kev.is_(False)).count()
    kev_catalog_null = db.query(VulnerabilityCatalog).filter(VulnerabilityCatalog.is_cisa_kev.is_(None)).count()

    sync_sources: Dict[str, Any] = {}
    for rec in db.query(EnrichmentSyncMetadata).all():
        sync_sources[rec.source_name] = {
            "source_url": rec.source_url,
            "source_version": rec.source_version,
            "source_published_at": rec.source_published_at,
            "last_successful_sync": rec.last_successful_sync.isoformat() if rec.last_successful_sync else None,
            "last_attempt_at": rec.last_attempt_at.isoformat() if rec.last_attempt_at else None,
            "record_count": rec.record_count,
            "status": rec.status,
            "last_error": rec.last_error,
        }

    latest_kev = (
        db.query(CISAKEVEntry)
        .filter(CISAKEVEntry.is_active.is_(True))
        .order_by(CISAKEVEntry.synced_at.desc())
        .first()
    )
    nvd_key_configured = bool(get_nvd_api_key())

    return {
        "status": "success",
        "policy": "Official Reference Data First — No Fabricated Scores, No Custom Risk Formulas",
        "cvss_selection_policy": CVSS_SELECTION_POLICY,
        "database_dialect": db.get_bind().dialect.name if db.get_bind() is not None else "unknown",
        "nvd_api_key_configured": nvd_key_configured,
        "nvd_rate_tier": "50 req / 30s (API Key)" if nvd_key_configured else "5 req / 30s (Public)",
        "cwe_reference_version": CWE_CONTENT_VERSION,
        "cwe_reference_date": CWE_CONTENT_DATE,
        "cwe_definitions_count": cwe_count,
        "cisa_kev_entries_count": kev_active_count,
        "cisa_kev_withdrawn_count": kev_withdrawn_count,
        "cisa_kev_catalog_version": latest_kev.catalog_version if latest_kev else None,
        "cisa_kev_last_synced_at": latest_kev.synced_at.isoformat() if latest_kev and latest_kev.synced_at else None,
        "sources": sync_sources,
        "vulnerability_catalog": {
            "total": operational_total,
            "total_including_quarantined_test": total_catalog,
            "quarantined_test_count": quarantined_test_count,
            "by_status": status_breakdown,
            "kev_true": kev_catalog_true,
            "kev_false": kev_catalog_false,
            "kev_unknown_or_na": kev_catalog_null,
        },
    }


@app.post("/api/enrichment/sync-kev", tags=["2. نتائج واستخراج الأصول والثغرات (Findings & Assets)"])
def sync_cisa_kev_endpoint(
    async_mode: bool = Query(False, description="Run synchronization asynchronously in Celery"),
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["admin"])),
):
    """
    [Admin Only] Atomically synchronizes official MITRE CWE definitions and the
    CISA KEV JSON feed into global PostgreSQL reference tables.
    Never exposes or modifies user scan ownership.
    """
    from core.celery_app import is_celery_broker_reachable
    from core.tasks import celery_sync_cisa_kev

    if async_mode and is_celery_broker_reachable():
        task = celery_sync_cisa_kev.apply_async(ignore_result=True)
        return {
            "status": "scheduled",
            "mode": "celery",
            "task_id": task.id,
            "triggered_by": current_user.username,
            "message": "تمت جدولة مزامنة قائمة CISA KEV الرسمية في الخلفية.",
        }

    from core.enrichment_service import seed_cwe_definitions_to_db, sync_cisa_kev_to_db

    try:
        cwe_seeded = seed_cwe_definitions_to_db(db)
        kev_result = sync_cisa_kev_to_db(db)
        return {
            "status": "success",
            "mode": "synchronous",
            "triggered_by": current_user.username,
            "cwe_definitions_seeded": cwe_seeded,
            **kev_result,
        }
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"تعذر مزامنة تغذية CISA KEV الرسمية: {exc}")


@app.post("/api/enrichment/sync-epss", tags=["2. نتائج واستخراج الأصول والثغرات (Findings & Assets)"])
def sync_first_epss_endpoint(
    async_mode: bool = Query(False, description="Run FIRST EPSS sync asynchronously in Celery"),
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["admin"])),
):
    """
    [Admin Only] Independently synchronizes FIRST.org EPSS scores/percentiles
    for all active CVE entries in the global reference catalog.
    """
    from core.celery_app import is_celery_broker_reachable
    from core.tasks import celery_sync_first_epss

    if async_mode and is_celery_broker_reachable():
        task = celery_sync_first_epss.apply_async(ignore_result=True)
        return {
            "status": "scheduled",
            "mode": "celery",
            "task_id": task.id,
            "triggered_by": current_user.username,
        }

    from core.enrichment_service import sync_epss_for_catalog

    try:
        res = sync_epss_for_catalog(db)
        return {
            "status": "success",
            "mode": "synchronous",
            "triggered_by": current_user.username,
            **res,
        }
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"تعذر مزامنة FIRST EPSS: {exc}")


@app.post("/api/enrichment/check-cwe-version", tags=["2. نتائج واستخراج الأصول والثغرات (Findings & Assets)"])
def check_cwe_version_endpoint(
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["admin"])),
):
    """[Admin Only] Checks upstream MITRE CWE REST API version against local reference dataset."""
    from core.enrichment_service import check_mitre_cwe_release_version

    return {
        "triggered_by": current_user.username,
        **check_mitre_cwe_release_version(db),
    }


@app.post("/api/enrichment/sync-cwe-owasp", tags=["2. نتائج واستخراج الأصول والثغرات (Findings & Assets)"])
def sync_cwe_owasp_endpoint(
    async_mode: bool = Query(False, description="Run CWE/OWASP atomic sync asynchronously in Celery"),
    db: Session = Depends(get_db),
    current_user: User = Depends(RoleChecker(["admin"])),
):
    """
    [Admin Only] Safely validates and atomically updates the official MITRE CWE & OWASP
    (Top 10:2025 Final, Top 10:2021 Final, API Security Top 10:2023) dataset and
    PostgreSQL `cwe_definitions`. Aborts without mutation if upstream validation fails.
    """
    from core.celery_app import is_celery_broker_reachable
    from core.tasks import celery_sync_cwe_owasp

    if async_mode and is_celery_broker_reachable():
        task = celery_sync_cwe_owasp.apply_async(ignore_result=True)
        return {
            "status": "scheduled",
            "mode": "celery",
            "task_id": task.id,
            "triggered_by": current_user.username,
        }

    from core.enrichment_service import sync_official_cwe_owasp_dataset

    try:
        res = sync_official_cwe_owasp_dataset(db)
        return {
            "status": "success",
            "mode": "synchronous",
            "triggered_by": current_user.username,
            **res,
        }
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"تعذر تحديث مجموعة بيانات MITRE CWE / OWASP الرسمية: {exc}")


@app.post("/api/scans/{scan_id}/enrich", tags=["2. نتائج واستخراج الأصول والثغرات (Findings & Assets)"])
def enrich_scan_cves_endpoint(
    scan_id: str,
    force_refresh: bool = Query(False),
    async_mode: bool = Query(True),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    [Authenticated Owner Only] Enriches all CVE records associated with `scan_id`
    (including multi-CVE findings via `finding_cve_links`) from NIST NVD API v2.0,
    MITRE CVE Services v5, FIRST.org EPSS, MITRE CWE, and CISA KEV.
    Strictly enforces per-user ownership isolation (an admin cannot access or enrich
    another user's owned scan).
    """
    session_rec = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
    if session_rec is None:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة في قاعدة البيانات.")

    verify_strict_scan_ownership(session_rec.owner_id, current_user)

    rows = (
        db.query(VulnerabilityFindings, VulnerabilityCatalog)
        .outerjoin(VulnerabilityCatalog, VulnerabilityFindings.catalog_id == VulnerabilityCatalog.id)
        .filter(VulnerabilityFindings.scan_id == scan_id)
        .all()
    )
    if not rows:
        raise HTTPException(status_code=404, detail="لا توجد ثغرات مسجلة لهذه الجلسة في قاعدة البيانات.")

    cve_list: List[str] = []
    finding_ids = [f.id for f, _ in rows]
    for finding, catalog in rows:
        if catalog and catalog.cve_id and catalog.cve_id not in cve_list:
            cve_list.append(str(catalog.cve_id).strip().upper())

    if finding_ids:
        link_cves = (
            db.query(FindingCVELink.cve_id)
            .filter(FindingCVELink.finding_id.in_(finding_ids))
            .all()
        )
        for (l_cve,) in link_cves:
            if l_cve:
                u = str(l_cve).strip().upper()
                if u not in cve_list:
                    cve_list.append(u)

    if not cve_list:
        return {
            "status": "success",
            "scan_id": scan_id,
            "cve_count": 0,
            "message": "لا توجد ثغرات تحمل أرقام CVE في هذه الجلسة؛ تبقى الحقول المرجعية غير المنطبقة بحالة UNAVAILABLE/NOT_APPLICABLE.",
        }

    from core.celery_app import is_celery_broker_reachable
    from core.tasks import celery_enrich_cves

    if async_mode and is_celery_broker_reachable():
        task = celery_enrich_cves.apply_async(
            args=[cve_list, scan_id, force_refresh],
            ignore_result=True,
        )
        return {
            "status": "scheduled",
            "mode": "celery",
            "scan_id": scan_id,
            "cve_count": len(cve_list),
            "cves": cve_list,
            "task_id": task.id,
        }

    from core.enrichment_service import enrich_cve_batch

    res = enrich_cve_batch(db, cve_list, force_refresh=force_refresh)
    return {
        "status": "success",
        "mode": "synchronous",
        "scan_id": scan_id,
        "cve_count": len(cve_list),
        **res,
    }





