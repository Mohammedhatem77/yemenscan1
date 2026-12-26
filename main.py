import os
import json
import re
import shutil
import uuid
from typing import Optional, List, Dict, Any, Set, Final
from urllib.parse import urlparse, urlsplit
from fastapi import FastAPI, BackgroundTasks, HTTPException, Query, Depends
from fastapi.responses import HTMLResponse, FileResponse, Response, JSONResponse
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
)
from core.dependencies import (
    RoleChecker,
    get_current_user,
    require_authenticated_user,
    require_admin,
    filter_by_ownership,
    verify_strict_scan_ownership,
)
from core.scan_access import (
    authorize_scan_access,
    get_latest_owned_scan_session,
    resolve_owned_scan_session,
)
from core.log_sanitizer import redact_target_ref, sanitize_log_text
from core.db_service import (
    create_target_and_session,
    save_discovered_assets,
    ingest_vulnerabilities,
    complete_scan_session,
    ingest_scan_from_directory,
)
from core.session import (
    create_scan_session,
    get_status,
    get_session_dir,
    list_all_scans,
    resume_scan_session
)
from core.pipeline import run_full_pipeline
from core.target_validator import validate_target_domain, validate_standalone_target, TargetValidationError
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

from core.execution_engine import (
    run_stage1_pipeline,
    run_stage2_pipeline,
    run_stage3_pipeline,
    run_tool_in_session,
)
from core.standalone_tools.common import get_tools_readiness_status

tags_metadata = [
    {
        "name": "0. المصادقة وإدارة الصلاحيات (Authentication & RBAC)",
        "description": "تسجيل الحسابات، تسجيل الدخول والخروج عبر الجلسات المركزية (Redis Server-Side Sessions) وHttpOnly Cookies، الحماية من CSRF، والتحقق من صلاحيات المستخدمين وعزل البيانات."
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
from routers.admin_users import router as admin_users_router
from routers.admin_ops import router as admin_ops_router
from core.audit_service import record_audit_event
from core.platform_settings import WorkerConcurrencyLimitError, enforce_worker_concurrency_limit
from routers.ai_analysis import router as ai_analysis_router
from routers.ai_reports import router as ai_reports_router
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
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]

# Register Authentication & RBAC Router
app.include_router(auth_router, prefix="/api/auth")

# Register Admin User Management & Operations Routers
app.include_router(admin_users_router)
app.include_router(admin_ops_router)

# Register Independent Nuclei Scanning Router (mounted before legacy router)
app.include_router(standalone_nuclei_router)

# Register Standalone Independent Security Tools Router
app.include_router(standalone_tools_router)

# Register Phase 11 ISAE Security Analysis Router (production-blocked by default)
app.include_router(ai_analysis_router)

# Register Phase 12 ISAE Reporting Router (production-blocked by default)
app.include_router(ai_reports_router)


@app.exception_handler(WorkerConcurrencyLimitError)
async def worker_concurrency_limit_exception_handler(request, exc: WorkerConcurrencyLimitError):
    del request
    return JSONResponse(
        status_code=409,
        content={
            "detail": str(exc),
            "error_code": "WORKER_CONCURRENCY_LIMIT_REACHED",
            "active_scans": exc.active_count,
            "max_concurrency": exc.limit,
        },
    )

_CSRF_EXEMPT_PATHS = frozenset({"/api/auth/login", "/api/auth/register"})
_UNSAFE_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


@app.middleware("http")
async def csrf_and_origin_protection_middleware(request, call_next):
    """
    IAM.3.4 CSRF Protection Middleware (Fail-Closed):
    - Enforces `X-CSRF-Token` verification against the server-side Redis session's bound
      CSRF token (and matching double-submit cookie when present) on all state-changing
      requests authenticated via session cookie.
    - Rejects cross-origin state-changing requests whose `Origin` header is not in `_allowed_origins`.
    - Fails closed (`503`) if Redis cannot validate the session.
    """
    if request.method.upper() in _UNSAFE_HTTP_METHODS and request.url.path.startswith("/api/"):
        origin = (request.headers.get("origin") or "").strip()
        if origin and origin not in _allowed_origins:
            record_audit_event(
                category="Security Events",
                event_type="CSRF_DENIED",
                severity="Warning",
                component="CSRFMiddleware",
                outcome="Denied",
                summary=f"Blocked cross-origin {request.method.upper()} request to {request.url.path}.",
                details={"reason": "disallowed_origin"},
            )
            return JSONResponse(
                status_code=403,
                content={"detail": "Cross-origin state-changing request denied."},
            )

        if request.url.path not in _CSRF_EXEMPT_PATHS:
            from core.session_store import (
                CSRF_COOKIE_NAME,
                CSRF_HEADER_NAME,
                SESSION_COOKIE_NAME,
                SessionStoreUnavailableError,
                get_session,
                verify_csrf_token,
            )

            sid = request.cookies.get(SESSION_COOKIE_NAME)
            if sid:
                try:
                    sess = get_session(sid, touch=False)
                except SessionStoreUnavailableError:
                    return JSONResponse(
                        status_code=503,
                        content={"detail": "Session validation service is temporarily unavailable."},
                    )
                if sess is not None:
                    hdr_token = request.headers.get(CSRF_HEADER_NAME)
                    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
                    if not verify_csrf_token(sess, hdr_token, cookie_token=cookie_token):
                        record_audit_event(
                            category="Security Events",
                            event_type="CSRF_DENIED",
                            severity="Warning",
                            actor_user_id=sess.get("user_id"),
                            actor_username=sess.get("username"),
                            actor_role=sess.get("role"),
                            component="CSRFMiddleware",
                            outcome="Denied",
                            summary=f"Blocked {request.method.upper()} request to {request.url.path} with invalid CSRF token.",
                            details={"reason": "invalid_csrf_token"},
                        )
                        return JSONResponse(
                            status_code=403,
                            content={"detail": "CSRF token missing or invalid."},
                        )

    return await call_next(request)


app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-CSRF-Token", "Accept", "X-Requested-With"],
    expose_headers=["X-CSRF-Token", "Content-Disposition", "X-YemScan-Report-Hash", "X-YemScan-Report-Origin"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")
FRONTEND_DIST = os.path.join(BASE_DIR, "frontend", "dist")
FRONTEND_ASSETS = os.path.join(FRONTEND_DIST, "assets")

os.makedirs(STATIC_DIR, exist_ok=True)
os.makedirs(TEMPLATES_DIR, exist_ok=True)

# Mount local self-hosted static vendor assets (DOMPurify, marked, html2pdf)
if os.path.exists(STATIC_DIR):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static-assets")

# Mount compiled React frontend assets if built
if os.path.exists(FRONTEND_ASSETS):
    app.mount("/assets", StaticFiles(directory=FRONTEND_ASSETS), name="frontend-assets")

class ScanRequest(BaseModel):
    domain: Optional[str] = None
    target: Optional[str] = None
    scan_profile: Optional[str] = "safe"  # 'safe' | 'dast_light' | 'deep'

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

def _serve_modern_react_app() -> HTMLResponse:
    """Serves the compiled modern React Vite frontend (`frontend/dist/index.html`)."""
    react_index = os.path.join(FRONTEND_DIST, "index.html")
    if os.path.exists(react_index):
        with open(react_index, "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    return HTMLResponse(
        content="<h1>YemScan Frontend Build Not Found</h1><p>Run <code>npm run build</code> inside <code>frontend/</code>.</p>",
        status_code=503,
    )


@app.get("/", response_class=HTMLResponse)
def read_dashboard():
    """Serves the modern YemScan React Security Dashboard."""
    return _serve_modern_react_app()


@app.get("/react", response_class=HTMLResponse)
def read_react_dashboard():
    """Compatibility alias serving the modern YemScan React frontend."""
    return _serve_modern_react_app()

_TERMINAL_SCAN_STATUSES: Final[Set[str]] = {
    "completed",
    "failed",
    "stopped",
    "cancelled",
    "canceled",
    "partial",
    "partially_completed",
    "blocked",
    "blocked_no_targets",
    "scheduling_failed",
    "interrupted",
}
_ORPHANED_SCAN_MAX_AGE_SECONDS: Final[int] = 4200  # Exceeds Celery 3600s hard task_time_limit


def _reconcile_orphaned_scans_on_startup() -> None:
    """
    Safely closes orphaned non-terminal scan sessions older than Celery's hard task_time_limit
    (70 minutes) so stale sessions from previous crashes/restarts do not appear as active scans
    or trigger endless polling on startup. Preserves all findings, assets, and logs.
    """
    from datetime import timedelta, timezone
    from core.fs_utils import atomic_replace
    from core.session import SCANS_DIR

    now_utc = datetime.now(timezone.utc)
    cutoff_utc = now_utc - timedelta(seconds=_ORPHANED_SCAN_MAX_AGE_SECONDS)
    cutoff_ts = cutoff_utc.timestamp()

    # 1. Reconcile stale DB scan_sessions rows
    try:
        with SessionLocal() as db:
            stale_rows = (
                db.query(ScanSessions)
                .filter(
                    ScanSessions.started_at < cutoff_utc,
                    ~ScanSessions.status.in_(tuple(_TERMINAL_SCAN_STATUSES)),
                )
                .all()
            )
            if stale_rows:
                for row in stale_rows:
                    row.status = "stopped"
                    row.current_stage = "stopped"
                    if row.completed_at is None:
                        row.completed_at = now_utc
                db.commit()
                print(
                    f"[*] Startup reconciliation closed {len(stale_rows)} orphaned DB scan session(s).",
                    flush=True,
                )
    except Exception as db_rec_err:
        print(f"[!] Note: DB orphaned-scan reconciliation skipped: {db_rec_err}", flush=True)

    # 2. Reconcile stale disk scans/*/status.json files
    try:
        if os.path.isdir(SCANS_DIR):
            reconciled_disk = 0
            for entry in os.listdir(SCANS_DIR):
                status_path = os.path.join(SCANS_DIR, entry, "status.json")
                if not os.path.isfile(status_path):
                    continue
                try:
                    if os.path.getmtime(status_path) >= cutoff_ts:
                        continue
                    with open(status_path, "r", encoding="utf-8") as fh:
                        data = json.load(fh)
                    if not isinstance(data, dict):
                        continue
                    raw_status = str(data.get("status") or "").lower().strip()
                    if data.get("is_completed") and raw_status in _TERMINAL_SCAN_STATUSES:
                        continue
                    data["status"] = "stopped"
                    data["current_stage"] = "stopped"
                    data["is_completed"] = True
                    data["updated_at"] = datetime.now().isoformat()
                    tmp_path = f"{status_path}.reconcile.tmp"
                    with open(tmp_path, "w", encoding="utf-8") as fh:
                        json.dump(data, fh, ensure_ascii=False, indent=2)
                    atomic_replace(tmp_path, status_path)
                    reconciled_disk += 1
                except Exception:
                    continue
            if reconciled_disk:
                print(
                    f"[*] Startup reconciliation closed {reconciled_disk} orphaned disk scan session(s).",
                    flush=True,
                )
    except Exception as disk_rec_err:
        print(f"[!] Note: Disk orphaned-scan reconciliation skipped: {disk_rec_err}", flush=True)


@app.on_event("startup")
def on_startup():
    """Ensure database tables exist, seed reference tables, and close orphaned scans on startup."""
    try:
        Base.metadata.create_all(bind=engine)
        try:
            with SessionLocal() as db:
                updated_roles = (
                    db.query(User)
                    .filter(~User.role.in_(("admin", "user")))
                    .update({User.role: "user"}, synchronize_session=False)
                )
                if updated_roles:
                    db.commit()
                    print(f"[*] Normalized {updated_roles} legacy user role(s) to 'user'.", flush=True)
                if db.query(CWEDefinition).count() == 0:
                    from core.enrichment_service import seed_cwe_definitions_to_db
                    seed_cwe_definitions_to_db(db)
        except Exception as seed_err:
            print(f"[!] Note: Enrichment seed skipped on startup: {seed_err}", flush=True)
        _reconcile_orphaned_scans_on_startup()
        print("[*] Database tables verified/created successfully.", flush=True)
    except Exception as e:
        print(f"[!] Warning: Database connection error on startup: {sanitize_log_text(e)}", flush=True)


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
    request: Optional[TargetValidationRequest] = None,
    current_user: User = Depends(require_authenticated_user),
):
    del current_user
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

    try:
        clean_domain, resolved_ips = validate_target_domain(raw_target, check_dns=True)
        return {
            "status": "valid",
            "valid": True,
            "target_raw": raw_target,
            "clean_domain": clean_domain,
            "resolved_ips": resolved_ips,
            "primary_ip": resolved_ips[0] if resolved_ips else None,
            "message": f"النطاق '{clean_domain}' صالح ونشط على شبكة الإنترنت ويمتلك سجلات DNS موثوقة ({len(resolved_ips)} IP).",
            "ready_to_scan": True
        }
    except TargetValidationError as ve:
        return {
            "status": "invalid",
            "valid": False,
            "target_raw": raw_target,
            "error": ve.message,
            "error_code": ve.code,
            "ready_to_scan": False
        }
    except Exception as exc:
        return {
            "status": "invalid",
            "valid": False,
            "target_raw": raw_target,
            "error": f"خطأ أثناء فحص النطاق عبر خوادم DNS: {str(exc)}",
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


@app.post("/api/scans/start", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
@app.post("/api/scan/start", include_in_schema=False)
def start_scan(
    background_tasks: BackgroundTasks,
    domain: Optional[str] = Query(None),
    scan_profile: Optional[str] = Query(None),
    request: Optional[ScanRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """
    Starts an end-to-end security assessment across Phase 1, Phase 2, and Phase 3.
    Accepts target domain via query parameter ?domain=... OR JSON body {"domain": "..."}.
    Enforces strict RFC syntax, public TLD validation, and active DNS resolution before starting.

    scan_profile: 'safe' (default) | 'dast_light' | 'deep'
      - safe:       Passive checks only. No form submission. Fast.
      - dast_light: Adds CSRF + open-redirect form testing. Medium depth.
      - deep:       Full non-destructive injection suite (SQLi, XSS, LFI, SSRF, CRLF, LDAP).
                    For authorised/benchmark targets ONLY. Extended timeouts.
    """
    _VALID_PROFILES = {"safe", "dast_light", "deep"}
    target_raw = None
    # Resolve scan_profile from query or body
    effective_profile = "safe"
    if isinstance(scan_profile, str) and scan_profile.strip() in _VALID_PROFILES:
        effective_profile = scan_profile.strip()

    if isinstance(domain, str) and domain.strip():
        target_raw = domain.strip()
    elif request:
        if isinstance(request.domain, str) and request.domain.strip():
            target_raw = request.domain.strip()
        elif isinstance(request.target, str) and request.target.strip():
            target_raw = request.target.strip()
        if isinstance(request.scan_profile, str) and request.scan_profile.strip() in _VALID_PROFILES:
            effective_profile = request.scan_profile.strip()
        
    if not target_raw:
        raise HTTPException(
            status_code=400,
            detail="يرجى تحديد النطاق المستهدف عبر query parameter ?domain=... أو داخل الـ JSON body."
        )

    # 1. Strict Target Validation (Syntax, TLD, and Live DNS Resolution)
    try:
        clean_domain, resolved_ips = validate_target_domain(target_raw, check_dns=True)
    except TargetValidationError as ve:
        raise HTTPException(status_code=ve.status_code, detail=ve.message)

    # 2. Initialize Scan Session & Authoritative PostgreSQL Ownership BEFORE Scheduling (IAM.2.3)
    # Note: Queuing remains enabled at HTTP dispatch; worker_queue_concurrency is atomically gated in worker.
    scan_id = create_scan_session(clean_domain, owner_id=current_user.id)

    try:
        create_target_and_session(
            db,
            clean_domain,
            scan_id,
            owner_id=current_user.id,
            initial_status="queued",
            current_stage="queued",
            stats_summary={
                "_exec_spec": {
                    "mode": "sequential",
                    "scan_profile": effective_profile,
                }
            },
        )
    except Exception as e:
        try:
            shutil.rmtree(get_session_dir(scan_id), ignore_errors=True)
        except Exception:
            pass
        print(f"[!] Error: Could not register scan session in PostgreSQL: {sanitize_log_text(e)}", flush=True)
        raise HTTPException(
            status_code=500,
            detail="تعذر تسجيل جلسة الفحص وملكيتها في قاعدة البيانات قبل الجدولة.",
        )

    print(
        f"\n[*] تم التحقق بنجاح من النطاق ({redact_target_ref(clean_domain)}, ips={len(resolved_ips)}). "
        f"تشغيل أدوات الفحص في الخلفية (profile={effective_profile})...",
        flush=True,
    )
    
    # 3. Pass to distributed execution (Celery worker with BackgroundTasks fallback)
    dispatch_scan_pipeline(clean_domain, scan_id, scan_profile=effective_profile, background_tasks=background_tasks)
    
    return {
        "status": "success",
        "scan_id": scan_id,
        "target_domain": clean_domain,
        "resolved_ips": resolved_ips,
        "scan_profile": effective_profile,
        "message": f"تم التحقق بنجاح من النطاق '{clean_domain}'. بدأت منظومة الفحص الأمني العمل في الخلفية.",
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
    current_user: User = Depends(require_authenticated_user),
):
    """
    إيقاف عملية الفحص الجارية فوراً وإنهاء كافة العمليات والأدوات والحاويات التابعة لها.
    """
    if not scan_id:
        latest = get_latest_owned_scan_session(db, current_user, exclude_terminal=True)
        if latest is not None:
            scan_id = latest.scan_id
        else:
            raise HTTPException(status_code=404, detail="لا توجد عمليات فحص مسجلة.")

    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    from core.session import stop_scan_session
    stop_scan_session(scan_id)

    try:
        complete_scan_session(db, scan_id, status="stopped")
    except Exception as e:
        print(f"[!] Warning: failed to mark session stopped in DB: {e}", flush=True)

    return {
        "status": "success",
        "scan_id": scan_id,
        "message": f"تم إيقاف عملية الفحص '{scan_id}' بنجاح."
    }


@app.post("/api/scans/{scan_id}/resume", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
@app.post("/api/scan/{scan_id}/resume", include_in_schema=False)
@app.post("/api/scan/resume", include_in_schema=False)
def resume_scan_endpoint(
    background_tasks: BackgroundTasks,
    scan_id: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """
    استئناف عملية فحص متوقفة أو مقاطعة من نقطة التوقف مباشرة دون إعادة تنفيذ الأدوات المكتملة مسبقاً.
    """
    if not scan_id:
        latest = get_latest_owned_scan_session(
            db,
            current_user,
            preferred_statuses=("stopped", "cancelled", "partial", "failed"),
        )
        if latest is not None:
            scan_id = latest.scan_id
        else:
            raise HTTPException(status_code=404, detail="لا توجد عمليات فحص مسجلة.")

    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    if status.get("session_type") == "standalone" or str(scan_id).startswith("standalone_"):
        raise HTTPException(
            status_code=409,
            detail="لا يمكن استئناف فحص أداة مستقلة؛ الاستئناف متاح للفحص المتسلسل فقط.",
        )

    current_status = str(status.get("status") or status.get("current_stage") or "").lower().strip()
    if current_status in ("running", "queued", "resuming"):
        return {
            "status": "already_running",
            "scan_id": scan_id,
            "message": "عملية الفحص قيد التشغيل بالفعل."
        }
    if current_status == "completed":
        raise HTTPException(status_code=409, detail="عملية الفحص مكتملة بالفعل ولا تحتاج إلى استئناف.")

    target_domain = status.get("target_domain")
    if not target_domain:
        session_record = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        if session_record and session_record.target:
            target_domain = session_record.target.domain_name
        else:
            raise HTTPException(status_code=400, detail="تعذر تحديد النطاق المستهدف لجلسة الفحص.")

    # 1. Safely reset session status to running and clear cancellation
    resume_scan_session(scan_id)

    # 2. Update DB scan session status if present
    try:
        session_record = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        if session_record:
            session_record.status = "running"
            session_record.current_stage = "resuming"
            session_record.completed_at = None
            db.commit()
    except Exception as e:
        print(f"[!] Warning: failed to update DB session status on resume: {e}", flush=True)

    # 3. Determine scan_profile from metadata if available
    session_dir = get_session_dir(scan_id)
    scan_profile = "safe"
    unified_meta_path = os.path.join(session_dir, "scan_metadata.json")
    if os.path.exists(unified_meta_path):
        try:
            with open(unified_meta_path, "r", encoding="utf-8") as mf:
                mdata = json.load(mf)
                if mdata.get("scan_profile"):
                    scan_profile = mdata["scan_profile"]
        except Exception:
            pass

    # 4. Dispatch scan pipeline with resume=True
    dispatch_scan_pipeline(target_domain, scan_id, scan_profile=scan_profile, background_tasks=background_tasks, resume=True)

    return {
        "status": "success",
        "scan_id": scan_id,
        "target_domain": target_domain,
        "message": f"تم استئناف عملية الفحص '{scan_id}' بنجاح من نقطة التوقف."
    }



@app.delete("/api/scans/{scan_id}", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
def delete_scan_endpoint(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """حذف جلسة فحص وكافة بياناتها وأصولها المكتشفة وثغراتها وملفاتها المرتبطة (للمالك فقط)."""
    session = resolve_owned_scan_session(db, scan_id, current_user)

    db.delete(session)
    db.commit()

    try:
        sess_dir = get_session_dir(scan_id)
        if os.path.isdir(sess_dir):
            shutil.rmtree(sess_dir, ignore_errors=True)
    except Exception:
        pass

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
    current_user: User = Depends(require_authenticated_user),
):
    """تشغيل المرحلة الأولى فقط (Subfinder + Naabu) لجلسة الفحص المحددة."""
    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    domain = (req.domain if req and req.domain else None) or status.get("target_domain")
    if not domain:
        raise HTTPException(status_code=400, detail="يرجى إرسال النطاق المستهدف للمرحلة الأولى.")

    dispatch_stage1(scan_id, domain, background_tasks=background_tasks)
    return {
        "status": "started",
        "scan_id": scan_id,
        "stage": "stage1_discovery",
        "target_domain": domain,
        "message": "بدأ تنفيذ المرحلة الأولى (الاستكشاف وفحص المنافذ) في الخلفية."
    }


@app.post("/api/scans/{scan_id}/stages/stage2", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
def run_stage2_endpoint(
    scan_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """تشغيل المرحلة الثانية فقط (HTTPX + Kiterunner) لجلسة الفحص المحددة."""
    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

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
    scan_profile: Optional[str] = Query("safe", description="'safe' | 'dast_light' | 'deep'"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """تشغيل المرحلة الثالثة فقط (Nuclei + Wapiti) لجلسة الفحص المحددة.
    
    scan_profile: 'safe' (افتراضي) | 'dast_light' | 'deep'
      - safe:       فحص سلبي فقط — رؤوس وإعدادات. بدون إرسال نماذج. سريع.
      - dast_light: يضيف اختبار CSRF + Open Redirect للنماذج. عمق متوسط.
      - deep:       مجموعة حقن كاملة غير مدمرة (SQLi, XSS, LFI, SSRF, CRLF, LDAP).
                    للأهداف المرخصة وبيئات الاختبار القياسية فقط. مهلات ممتدة.
    """
    _VALID_PROFILES = {"safe", "dast_light", "deep"}
    effective_profile = scan_profile if scan_profile in _VALID_PROFILES else "safe"

    authorize_scan_access(db, scan_id, current_user)
    status = get_status(scan_id)
    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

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
    current_user: User = Depends(require_authenticated_user),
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
    current_user: User = Depends(require_authenticated_user),
):
    """
    Returns ONLY the authenticated user's own scan sessions using PostgreSQL
    as the sole official authority (IAM.2.1). Untracked filesystem directories
    are never listed or revived.
    """
    from sqlalchemy import func, case
    from sqlalchemy.orm import joinedload

    scans_list = []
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

    owned_scan_ids = [s.scan_id for s in db_sessions]

    # Pre-aggregate findings and assets strictly for owned scan_ids in 2 SQL queries
    vuln_counts: Dict[str, Dict[str, int]] = {}
    asset_counts: Dict[str, Dict[str, int]] = {}
    if owned_scan_ids:
        for scan_id_val, sev_val, cnt in (
            db.query(
                VulnerabilityFindings.scan_id,
                func.lower(func.coalesce(VulnerabilityFindings.severity, "info")),
                func.count(VulnerabilityFindings.id),
            )
            .filter(VulnerabilityFindings.scan_id.in_(owned_scan_ids))
            .group_by(VulnerabilityFindings.scan_id, func.lower(func.coalesce(VulnerabilityFindings.severity, "info")))
            .all()
        ):
            bucket = vuln_counts.setdefault(
                scan_id_val, {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "_total": 0}
            )
            bucket["_total"] += cnt
            if sev_val in bucket:
                bucket[sev_val] += cnt

        for scan_id_val, live_cnt, api_cnt in (
            db.query(
                Assets.scan_id,
                func.sum(case((Assets.is_api == False, 1), else_=0)),
                func.sum(case((Assets.is_api == True, 1), else_=0)),
            )
            .filter(Assets.scan_id.in_(owned_scan_ids))
            .group_by(Assets.scan_id)
            .all()
        ):
            asset_counts[scan_id_val] = {
                "live_urls_count": int(live_cnt or 0),
                "api_endpoints_count": int(api_cnt or 0),
            }

    for s in db_sessions:
        disk_info = get_status(s.scan_id) or {}
        resolved_status = disk_info.get("status") or s.status or disk_info.get("current_stage") or s.current_stage
        is_completed = (
            bool(disk_info.get("is_completed", False))
            if disk_info
            else (str(s.status or "").lower() in _TERMINAL_SCAN_STATUSES)
        )
        current_stage = disk_info.get("current_stage") or s.current_stage or resolved_status
        progress = disk_info.get(
            "progress_percentage",
            s.progress if s.progress is not None else (100 if s.status == "completed" else (0 if s.status == "pending" else 50)),
        )

        exec_spec = (s.stats_summary.get("_exec_spec") if isinstance(s.stats_summary, dict) else None) or {}
        is_standalone_scan = (
            exec_spec.get("mode") == "standalone"
            or disk_info.get("session_type") == "standalone"
            or str(s.scan_id or "").startswith("standalone_")
        )
        inferred_tool = exec_spec.get("tool") or disk_info.get("tool")
        if not inferred_tool and str(s.scan_id or "").startswith("standalone_"):
            parts = str(s.scan_id).split("_")
            if len(parts) >= 2 and parts[1]:
                inferred_tool = parts[1]

        raw_db_stats = {
            k: v for k, v in (s.stats_summary or {}).items() if k != "_exec_spec"
        } if isinstance(s.stats_summary, dict) else None
        stats = disk_info.get("stats") or raw_db_stats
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
            "mode": "independent" if is_standalone_scan else "sequential",
            "tool": inferred_tool,
            "created_at": s.started_at.isoformat() if s.started_at else disk_info.get("created_at", ""),
            "status": resolved_status,
            "current_stage": current_stage,
            "progress": progress,
            "is_completed": is_completed,
            "has_error": disk_info.get("has_error", resolved_status in ("failed", "partial")),
            "stats": stats,
        })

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
    current_user: User = Depends(require_authenticated_user),
):
    """Retrieves real-time execution progress, current tool, and metrics (owner only)."""
    if not scan_id:
        latest_session = get_latest_owned_scan_session(db, current_user)
        if latest_session is not None:
            scan_id = latest_session.scan_id
        else:
            raise HTTPException(status_code=404, detail="لا توجد عمليات فحص مسجلة حتى الآن.")

    authorize_scan_access(db, scan_id, current_user)

    status = get_status(scan_id)
    if not status:
        try:
            db_session = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
            if db_session:
                stats = db_session.stats_summary
                if not stats:
                    subdomains = {urlparse(a.url).netloc.split(":")[0] for a in db_session.assets if a.url}
                    stats = {
                        "subdomains_count": len(subdomains),
                        "live_urls_count": len([a for a in db_session.assets if not a.is_api]),
                        "api_endpoints_count": len([a for a in db_session.assets if a.is_api]),
                        "vulnerabilities_count": len(db_session.findings),
                    }
                status = {
                    "scan_id": db_session.scan_id,
                    "target_domain": db_session.target.domain_name if db_session.target else "unknown",
                    "current_stage": db_session.current_stage or db_session.status,
                    "progress_percentage": db_session.progress,
                    "is_completed": db_session.status in ("completed", "failed", "stopped"),
                    "status": db_session.status,
                    "stats": stats,
                    "created_at": db_session.started_at.isoformat() if db_session.started_at else "",
                    "logs": db_session.execution_logs or [],
                }
        except Exception as e:
            print(f"[!] Warning: DB status query error: {e}", flush=True)

    if not status:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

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
    current_user: User = Depends(require_authenticated_user),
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
        latest = get_latest_owned_scan_session(db, current_user)
        if latest is not None:
            active_scan_id = latest.scan_id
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
    current_user: User = Depends(require_authenticated_user),
):
    """
    Unified Vulnerability Findings (Nuclei + Wapiti) queried DB-first from PostgreSQL
    (`VulnerabilityFindings` + `VulnerabilityCatalog` + `FindingCVELink`), exposing
    independent official reference signals (CVE, CWE, CVSS, OWASP 2025/2021/API 2023,
    CISA KEV, FIRST EPSS) with filtering and sorting (ZERO custom risk formulas).
    """
    active_scan_id = scan_id
    if not active_scan_id:
        latest = get_latest_owned_scan_session(db, current_user)
        if latest is not None:
            active_scan_id = latest.scan_id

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
    current_user: User = Depends(require_authenticated_user),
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
                    parsed = urlparse(a.url)
                    host = parsed.hostname or (parsed.netloc.split(":")[0] if parsed.netloc else "")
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
    current_user: User = Depends(require_authenticated_user),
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
                        "method": ts.get("method"),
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


@app.get("/api/nuclei/info", include_in_schema=False)
def get_nuclei_info(
    current_user: User = Depends(require_authenticated_user),
):
    """Returns Nuclei engine status and installed templates breakdown."""
    del current_user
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
    current_user: User = Depends(require_authenticated_user),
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
    current_user: User = Depends(require_authenticated_user),
):
    """Executes an on-demand targeted Nuclei scan on a URL or endpoint via Celery."""
    if not req.target or len(req.target.strip()) < 3:
        raise HTTPException(status_code=400, detail="يرجى إدخال رابط هدف صالح للفحص.")
    
    try:
        clean_target = validate_standalone_target("nuclei", req.target.strip())
    except TargetValidationError as ve:
        raise HTTPException(status_code=400, detail=str(ve))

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
def get_templates_status_endpoint(
    current_user: User = Depends(require_authenticated_user),
):
    """عرض إحصائيات وحالة قوالب Nuclei المتاحة وتاريخ آخر تحديث."""
    del current_user
    from core.template_updater import get_template_status
    return get_template_status()


@app.post("/api/templates/update", tags=["4. إدارة وتحديث القوالب (Template Management)"])
def update_templates_endpoint(
    background_tasks: BackgroundTasks,
    current_user: User = Depends(require_admin),
):
    """إطلاق مهمة تحديث القوالب في الخلفية عبر سيليري مع بيئة التحقق والفرز."""
    from core.tasks import dispatch_template_update
    result = dispatch_template_update(background_tasks=background_tasks)
    record_audit_event(
        category="Administrative Actions",
        event_type="TEMPLATE_UPDATE_TRIGGERED",
        severity="Info",
        actor_user_id=int(current_user.id),
        actor_username=current_user.username,
        actor_role=current_user.role,
        target_type="nuclei_repository",
        target_id="templates_sync",
        component="TemplateRepository",
        outcome="Success",
        summary=f"Administrator '@{current_user.username}' triggered Nuclei template update via /api/templates/update.",
        details={"dispatch_mode": result.get("mode"), "status": result.get("status")},
    )
    return result




_SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]")


def _safe_export_filename(name: str) -> str:
    """Sanitizes a Content-Disposition filename to prevent header injection."""
    cleaned = _SAFE_FILENAME_RE.sub("_", str(name or "report"))
    return cleaned[:150] or "report"




@app.get("/api/scans/{scan_id}/export/json", include_in_schema=False)
@app.get("/api/scan/{scan_id}/export/json", include_in_schema=False)
def export_scan_json(
    scan_id: str,
    report_type: Optional[str] = Query(None, description="Optional filter: 'executive' or 'technical'"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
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
                    parsed = urlparse(a.url)
                    host = parsed.hostname or (parsed.netloc.split(":")[0] if parsed.netloc else "")
                    if host:
                        sub_set.add(host)
                if a.open_ports:
                    for p in str(a.open_ports).split(","):
                        if p.strip():
                            port_set.add(p.strip())
                raw_ts = a.tech_stack
                ts = raw_ts if isinstance(raw_ts, dict) else {}
                tech_list = ts.get("tech", []) if isinstance(raw_ts, dict) else (raw_ts if isinstance(raw_ts, list) else [])
                if a.is_api:
                    api_endpoints.append({
                        "url": a.url,
                        "status_code": ts.get("status_code", a.status_code or 200),
                        "path": ts.get("path", urlparse(a.url).path),
                        "content_type": ts.get("content_type", "application/json"),
                    })
                else:
                    active_urls.append({
                        "url": a.url,
                        "status_code": ts.get("status_code", a.status_code or 200),
                        "title": ts.get("title", ""),
                        "webserver": ts.get("webserver", ""),
                        "tech": tech_list,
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
    }
    
    filename = _safe_export_filename(f"YemenScan_Full_Assessment_{scan_id}.json")
    return Response(
        content=json.dumps(export_data, ensure_ascii=False, indent=2),
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        }
    )


@app.get("/api/enrichment/status", tags=["2. نتائج واستخراج الأصول والثغرات (Findings & Assets)"])
def get_enrichment_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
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
    current_user: User = Depends(require_admin),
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
        record_audit_event(
            category="Administrative Actions",
            event_type="ENRICHMENT_SYNC_TRIGGERED",
            severity="Info",
            actor_user_id=int(current_user.id),
            actor_username=current_user.username,
            actor_role=current_user.role,
            target_type="reference_enrichment",
            target_id="cisa_kev",
            component="ReferenceEnrichment",
            outcome="Success",
            summary=f"Administrator '@{current_user.username}' scheduled CISA KEV reference synchronization.",
            details={"mode": "celery"},
        )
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
        record_audit_event(
            category="Administrative Actions",
            event_type="ENRICHMENT_SYNC_TRIGGERED",
            severity="Info",
            actor_user_id=int(current_user.id),
            actor_username=current_user.username,
            actor_role=current_user.role,
            target_type="reference_enrichment",
            target_id="cisa_kev",
            component="ReferenceEnrichment",
            outcome="Success",
            summary=f"Administrator '@{current_user.username}' synchronized CISA KEV & CWE reference catalog.",
            details={"mode": "synchronous"},
        )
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
    current_user: User = Depends(require_admin),
):
    """
    [Admin Only] Independently synchronizes FIRST.org EPSS scores/percentiles
    for all active CVE entries in the global reference catalog.
    """
    from core.celery_app import is_celery_broker_reachable
    from core.tasks import celery_sync_first_epss

    if async_mode and is_celery_broker_reachable():
        task = celery_sync_first_epss.apply_async(ignore_result=True)
        record_audit_event(
            category="Administrative Actions",
            event_type="ENRICHMENT_SYNC_TRIGGERED",
            severity="Info",
            actor_user_id=int(current_user.id),
            actor_username=current_user.username,
            actor_role=current_user.role,
            target_type="reference_enrichment",
            target_id="first_epss",
            component="ReferenceEnrichment",
            outcome="Success",
            summary=f"Administrator '@{current_user.username}' scheduled FIRST EPSS synchronization.",
            details={"mode": "celery"},
        )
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
    current_user: User = Depends(require_admin),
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
    current_user: User = Depends(require_admin),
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
        record_audit_event(
            category="Administrative Actions",
            event_type="ENRICHMENT_SYNC_TRIGGERED",
            severity="Info",
            actor_user_id=int(current_user.id),
            actor_username=current_user.username,
            actor_role=current_user.role,
            target_type="reference_enrichment",
            target_id="cwe_owasp",
            component="ReferenceEnrichment",
            outcome="Success",
            summary=f"Administrator '@{current_user.username}' scheduled MITRE CWE/OWASP synchronization.",
            details={"mode": "celery"},
        )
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
    current_user: User = Depends(require_authenticated_user),
):
    """
    [Authenticated Owner Only] Enriches all CVE records associated with `scan_id`
    (including multi-CVE findings via `finding_cve_links`) from NIST NVD API v2.0,
    MITRE CVE Services v5, FIRST.org EPSS, MITRE CWE, and CISA KEV.
    Strictly enforces per-user ownership isolation (an admin cannot access or enrich
    another user's owned scan).
    """
    resolve_owned_scan_session(db, scan_id, current_user)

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





