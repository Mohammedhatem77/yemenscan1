import os
import json
import re
import shutil
import uuid
from typing import Optional, List, Dict, Any, Set, Final
from urllib.parse import urlparse, urlsplit
from fastapi import FastAPI, BackgroundTasks, HTTPException, Query, Depends
from fastapi.responses import HTMLResponse, FileResponse, Response, JSONResponse, StreamingResponse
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
    resolve_execution_owner_id,
    save_discovered_assets,
    ingest_vulnerabilities,
    complete_scan_session,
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
from core.scope_classifier import build_scope_badge, classify_scope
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
    _validate_session_override_items,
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

    response = await call_next(request)
    refresh_session = getattr(request.state, "refresh_session_cookies", None)
    if (
        isinstance(refresh_session, dict)
        and 200 <= response.status_code < 400
    ):
        from core.session_store import response_has_session_cookie_header, set_session_cookies

        if not response_has_session_cookie_header(response):
            set_session_cookies(response, refresh_session, request=request)
    return response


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
    Runs lifecycle-aware reconciliation for all tracked scans and orphaned ephemeral
    containers first, then falls back to closing legacy untracked scans (without
    `execution_manifest.json`) older than `_ORPHANED_SCAN_MAX_AGE_SECONDS`.
    """
    if os.getenv("YEMENSCAN_DISABLE_STARTUP_RECONCILE", "").strip().lower() in ("1", "true", "yes"):
        return
    if os.getenv("PYTEST_CURRENT_TEST"):
        return

    from datetime import timedelta, timezone
    from core.fs_utils import atomic_replace
    from core.session import _STATUS_LOCK, SCANS_DIR, get_session_dir

    try:
        from core.scan_lifecycle import (
            ExecutionManifestStore,
            ScanExecutionLease,
            reconcile_all_stranded_scans,
        )
    except Exception:
        ExecutionManifestStore = None  # type: ignore[assignment]
        ScanExecutionLease = None  # type: ignore[assignment]
        reconcile_all_stranded_scans = None  # type: ignore[assignment]

    if reconcile_all_stranded_scans is not None:
        try:
            summary = reconcile_all_stranded_scans(
                SCANS_DIR,
                db_session_factory=SessionLocal,
                ingest_fn=ingest_scan_from_directory,
            )
            if (
                summary.get("reconciled")
                or summary.get("healed_non_running")
                or summary.get("db_synced")
                or summary.get("cleaned_containers")
            ):
                print(
                    "[*] Lifecycle startup reconcile: "
                    f"reconciled={len(summary.get('reconciled') or [])}, "
                    f"healed={len(summary.get('healed_non_running') or [])}, "
                    f"db_synced={len(summary.get('db_synced') or [])}, "
                    f"cleaned_containers={len(summary.get('cleaned_containers') or [])}.",
                    flush=True,
                )
        except Exception as lc_err:
            print(f"[!] Note: Lifecycle startup reconciliation skipped: {redact_target_string(str(lc_err))}", flush=True)

    def _has_active_lease(sid: str, sdir: str) -> bool:
        if ScanExecutionLease is None:
            return False
        try:
            return bool(ScanExecutionLease.is_actively_locked(sid, sdir))
        except Exception:
            return False

    def _has_manifest(sdir: str) -> bool:
        if ExecutionManifestStore is None:
            return os.path.isfile(os.path.join(sdir, "execution_manifest.json"))
        return os.path.isfile(ExecutionManifestStore.path_for(sdir))

    protected_terminal = frozenset(set(_TERMINAL_SCAN_STATUSES) | {"timed_out"})
    reconcilable_active = frozenset({"running", "queued", "pending", "resuming"})

    now_utc = datetime.now(timezone.utc)
    cutoff_utc = now_utc - timedelta(seconds=_ORPHANED_SCAN_MAX_AGE_SECONDS)
    cutoff_ts = cutoff_utc.timestamp()

    # 1. Fallback: reconcile stale UNTRACKED DB scan_sessions rows only
    try:
        with SessionLocal() as db:
            stale_rows = (
                db.query(ScanSessions)
                .filter(
                    ScanSessions.started_at < cutoff_utc,
                    ~ScanSessions.status.in_(tuple(protected_terminal)),
                )
                .all()
            )
            reconciled_db = 0
            for row in stale_rows:
                row_st = str(row.status or "").strip().lower()
                if row_st in protected_terminal or row_st not in reconcilable_active:
                    continue
                sdir = get_session_dir(row.scan_id)
                if _has_manifest(sdir):
                    continue
                if _has_active_lease(row.scan_id, sdir):
                    continue
                status_path = os.path.join(sdir, "status.json")
                try:
                    if os.path.isfile(status_path) and os.path.getmtime(status_path) >= cutoff_ts:
                        continue
                except Exception:
                    continue
                row.status = "stopped"
                row.current_stage = "stopped"
                if row.completed_at is None:
                    row.completed_at = now_utc
                reconciled_db += 1
            if reconciled_db > 0:
                db.commit()
                print(
                    f"[*] Startup reconciliation closed {reconciled_db} untracked orphaned DB scan session(s).",
                    flush=True,
                )
    except Exception as db_rec_err:
        print(f"[!] Note: DB orphaned-scan reconciliation skipped: {redact_target_string(str(db_rec_err))}", flush=True)

    # 2. Fallback: reconcile stale UNTRACKED disk scans/*/status.json files only
    try:
        if os.path.isdir(SCANS_DIR):
            reconciled_disk = 0
            for entry in os.listdir(SCANS_DIR):
                entry_dir = os.path.join(SCANS_DIR, entry)
                if _has_manifest(entry_dir):
                    continue
                status_path = os.path.join(entry_dir, "status.json")
                if not os.path.isfile(status_path):
                    continue
                tmp_path = f"{status_path}.reconcile.tmp"
                try:
                    if os.path.getmtime(status_path) >= cutoff_ts:
                        continue
                    if _has_active_lease(entry, entry_dir):
                        continue
                    with _STATUS_LOCK:
                        if os.path.getmtime(status_path) >= cutoff_ts:
                            continue
                        with open(status_path, "r", encoding="utf-8") as fh:
                            data = json.load(fh)
                        if not isinstance(data, dict):
                            continue
                        raw_status = str(data.get("status") or "").lower().strip()
                        if raw_status in protected_terminal or raw_status not in reconcilable_active:
                            continue
                        if data.get("active_attempt_id") and not data.get("last_attempt_id"):
                            data["last_attempt_id"] = data["active_attempt_id"]
                        data["active_attempt_id"] = None
                        data["status"] = "stopped"
                        data["current_stage"] = "stopped"
                        data["current_tool"] = "none"
                        data["is_completed"] = True
                        data["execution_finished"] = True
                        data["finalization_in_progress"] = False
                        data["resume_eligible"] = True
                        if isinstance(data.get("tool_statuses"), dict):
                            data["tool_statuses"] = {
                                k: ("stopped" if str(v or "").strip().lower() == "running" else v)
                                for k, v in data["tool_statuses"].items()
                            }
                        data["updated_at"] = datetime.now().isoformat()
                        with open(tmp_path, "w", encoding="utf-8") as fh:
                            json.dump(data, fh, ensure_ascii=False, indent=2)
                        atomic_replace(tmp_path, status_path)
                        reconciled_disk += 1
                except Exception:
                    if os.path.exists(tmp_path):
                        try:
                            os.remove(tmp_path)
                        except Exception:
                            pass
                    continue
            if reconciled_disk:
                print(
                    f"[*] Startup reconciliation closed {reconciled_disk} untracked orphaned disk scan session(s).",
                    flush=True,
                )
    except Exception as disk_rec_err:
        print(f"[!] Note: Disk orphaned-scan reconciliation skipped: {redact_target_string(str(disk_rec_err))}", flush=True)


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
                if not os.getenv("PYTEST_CURRENT_TEST"):
                    active_kev_count = (
                        db.query(CISAKEVEntry)
                        .filter(CISAKEVEntry.is_active.is_(True))
                        .count()
                    )
                    if active_kev_count == 0:
                        from core.celery_app import is_celery_broker_reachable
                        if is_celery_broker_reachable():
                            from core.tasks import celery_sync_cisa_kev
                            celery_sync_cisa_kev.apply_async(ignore_result=True)
                            print("[*] Scheduled non-blocking initial CISA KEV mirror sync via Celery.", flush=True)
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


@app.get("/api/system/target-policy", include_in_schema=False)
def get_system_target_policy(
    current_user: User = Depends(require_authenticated_user),
):
    """
    Returns safe, read-only target validation policy metadata for the UI.
    Never exposes platform infrastructure hostnames, DB/Redis URLs, Docker internals, or secrets.
    In production (`local_lab_enabled=False`), `registered_lab_targets` is always empty.
    """
    from core.target_validator import get_lab_environment_config

    cfg = get_lab_environment_config()
    lab_targets: List[Dict[str, Any]] = []
    if cfg.is_local_lab_active:
        for entry in cfg.registered_targets:
            scheme = entry.allowed_schemes[0] if entry.allowed_schemes else "http"
            port = entry.authorized_ports[0] if entry.authorized_ports else None
            display_target = f"{scheme}://{entry.destination_host}:{port}" if port is not None else f"{scheme}://{entry.destination_host}"
            lab_targets.append({
                "id": entry.registration_id,
                "description": entry.description,
                "aliases": list(entry.input_aliases),
                "allowed_schemes": list(entry.allowed_schemes),
                "authorized_ports": list(entry.authorized_ports),
                "display_target": display_target,
            })

    return {
        "environment": cfg.environment,
        "local_lab_enabled": bool(cfg.is_local_lab_active),
        "registered_lab_targets": lab_targets,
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
    current_user: User = Depends(require_authenticated_user),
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

    trusted_owner_id: int = int(current_user.id)
    if isinstance(target_spec.get("authorization"), dict):
        target_spec["authorization"]["owner_id"] = str(trusted_owner_id)

    # 2. Initialize Scan Session & Authoritative PostgreSQL Ownership BEFORE Scheduling (IAM.2.3)
    # Note: Queuing remains enabled at HTTP dispatch; worker_queue_concurrency is atomically gated in worker.
    scan_id = create_scan_session(clean_domain, owner_id=trusted_owner_id, target_spec=target_spec)

    try:
        create_target_and_session(
            db,
            clean_domain,
            scan_id,
            owner_id=trusted_owner_id,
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
        f"\n[*] Target validated ({redact_target_ref(clean_domain)}, ips={len(resolved_ips)}, mode={decision.authorization.authorization_mode}). "
        f"Starting background scan pipeline (profile={effective_profile})...",
        flush=True,
    )
    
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
            target_domain = getattr(session_record.target, "domain_name", None) or getattr(session_record.target, "domain", None)
        if not target_domain:
            raise HTTPException(status_code=400, detail="تعذر تحديد النطاق المستهدف لجلسة الفحص.")

    session_dir = get_session_dir(scan_id)
    try:
        get_session_execution_context(session_dir)
        validate_target_decision(target_domain, check_dns=False, verify_lab_network=True)
    except TargetValidationError as ve:
        raise HTTPException(status_code=ve.status_code, detail=redact_target_string(ve.message))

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

    prev_db_stage = None
    try:
        session_record = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
        if session_record:
            prev_db_stage = session_record.current_stage
            session_record.status = "running"
            session_record.current_stage = "resuming"
            session_record.completed_at = None
            db.commit()
    except Exception as e:
        print(f"[!] Warning: failed to update DB session status on resume: {redact_target_string(str(e))}", flush=True)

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
                restored_status = str(decision.get("previous_status") or "stopped")
                session_record.status = restored_status
                session_record.current_stage = prev_db_stage or restored_status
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
    current_user: User = Depends(require_authenticated_user),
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
    current_user: User = Depends(require_authenticated_user),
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


# --- BEGIN scan view helpers (pure, no I/O) ---
# Display-only semantics shared by GET /api/scans and GET /api/scans/{id}/status.
# The global _TERMINAL_SCAN_STATUSES is intentionally NOT modified; these are local derivations.
_FINISHED_DISPLAY_STATUSES: Final[frozenset] = frozenset(set(_TERMINAL_SCAN_STATUSES) | {"timed_out"})
# "interrupted" is resumable: execution finished, but never counted as completed.
_COMPLETED_DISPLAY_STATUSES: Final[frozenset] = frozenset(_FINISHED_DISPLAY_STATUSES - {"interrupted"})
# Only these may be terminal while cleanup/publication is still in flight (stop requested).
_FINALIZABLE_DISPLAY_STATUSES: Final[frozenset] = frozenset({"stopped", "cancelled", "canceled"})
_SEVERITY_KEYS: Final[tuple] = ("critical", "high", "medium", "low", "info")
_NUCLEI_SUMMARY_INT_KEYS: Final[tuple] = (
    "eligible_templates_count", "planned_templates_count", "blocked_templates_count",
    "submitted_templates_count", "verified_executed_templates_count",
    "verified_errored_templates_count", "unverified_execution_templates_count",
    "runtime_blocked_templates_count", "matched_templates_count", "detected_findings_count",
    "loaded_by_engine_aggregate", "planned_pairs_count", "submitted_pairs_count",
    "unprocessed_batches_count", "retained_errors_count", "total_errors_count",
    "omitted_errors_count",
)
_NUCLEI_SUMMARY_BOOL_KEYS: Final[tuple] = ("execution_evidence_complete", "errors_truncated")

# Keys never exposed in public stats (execution ownership / credentials), regardless of value type.
_STAT_ALWAYS_DROP_KEY_RE: Final = re.compile(
    r"(fencing|(^|_)lease(_|$)|(^|_)owner(_|$)|(^|_)holder(_|$)|secret|passw|credential|"
    r"api[_-]?key|authorization|cookie|bearer|private[_-]?key)",
    re.IGNORECASE,
)
# Raw-text carriers (errors, tracebacks, paths): dropped unless the value is a plain number/bool
# (so counters such as total_errors_count / has_error stay visible).
_STAT_RAW_TEXT_KEY_RE: Final = re.compile(
    r"((^|_)(error|errors|exception|traceback|stderr|stdout|detail|details|message|messages|token|tokens)(_|$)"
    r"|(^|_)(path|paths|dir|directory|file|filepath|filename|cwd)(_|$))",
    re.IGNORECASE,
)
_STAT_INTERNAL_PATH_RE: Final = re.compile(
    r"^\s*(?:[A-Za-z]:[\\/]|\\\\|/(?:app|home|tmp|var|usr|etc|root|opt|mnt|data|srv|proc)(?:/|$))"
)


def _coerce_optional_bool(value: Any) -> Optional[bool]:
    """Strict tri-state bool: real bools, 0/1, and well-known strings. Unknown -> None (never bool('false'))."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value) if value in (0, 1) else None
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "1", "yes", "y", "t"):
            return True
        if v in ("false", "0", "no", "n", "f"):
            return False
    return None


def _clean_attempt_id(value: Any) -> Optional[str]:
    if isinstance(value, str):
        v = value.strip()
        if v and len(v) <= 200:
            return v
    return None


def _safe_public_text(value: Any, max_len: int = 200) -> Optional[str]:
    """Short reason codes only; path-like or oversized text is never exposed."""
    if not isinstance(value, str):
        return None
    v = value.strip()
    if not v or len(v) > max_len or _STAT_INTERNAL_PATH_RE.match(v):
        return None
    return v


def _resolve_scan_display_state(status_value: Any, flags: Optional[Dict[str, Any]] = None) -> Dict[str, bool]:
    """
    Single source of the three distinct display booleans, derived from ONE resolved status.
      execution_finished : the run is over (includes interrupted / failed / partial ...).
      is_completed       : finished AND not resumable-interrupted.
      scan_completed_fully: status == 'completed' (and not explicitly downgraded) - never true otherwise.
    `flags` (same source as the status) may carry explicit execution_finished / scan_completed_fully /
    finalization_in_progress; strings like "false" are parsed strictly.
    """
    st = str(status_value or "").strip().lower()
    flags = flags if isinstance(flags, dict) else {}
    if st not in _FINISHED_DISPLAY_STATUSES:
        return {"is_completed": False, "execution_finished": False, "scan_completed_fully": False}

    exec_flag = _coerce_optional_bool(flags.get("execution_finished"))
    fin_flag = _coerce_optional_bool(flags.get("finalization_in_progress"))
    exec_finished = True if exec_flag is None else exec_flag
    if fin_flag is True:
        exec_finished = False
    if st not in _FINALIZABLE_DISPLAY_STATUSES:
        exec_finished = True  # only a stop request can legitimately be mid-finalization

    is_completed = bool(exec_finished and st in _COMPLETED_DISPLAY_STATUSES)
    fully_flag = _coerce_optional_bool(flags.get("scan_completed_fully"))
    fully = bool(st == "completed" and exec_finished and fully_flag is not False)
    return {"is_completed": is_completed, "execution_finished": bool(exec_finished), "scan_completed_fully": fully}


def _sanitize_nuclei_summary_view(raw: Any) -> Optional[Dict[str, Any]]:
    """Allow-list of known counters/flags + attempt_id; error text, URLs, secrets never pass."""
    if not isinstance(raw, dict):
        return None
    out: Dict[str, Any] = {}
    for key in _NUCLEI_SUMMARY_INT_KEYS:
        val = raw.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            out[key] = val
    for key in _NUCLEI_SUMMARY_BOOL_KEYS:
        if isinstance(raw.get(key), bool):
            out[key] = raw[key]
    att = _clean_attempt_id(raw.get("attempt_id"))
    if att:
        out["attempt_id"] = att
    return out or None


def _scope_nuclei_summary(raw: Any, displayed_attempt_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """
    Keep a nuclei summary only if provably produced by the displayed attempt.
    - displayed attempt known: summary.attempt_id must equal it (a summary without attempt_id is unprovable).
    - displayed attempt unknown (historical record): keep only summaries that also carry no attempt_id.
    """
    clean = _sanitize_nuclei_summary_view(raw)
    if clean is None:
        return None
    summary_att = clean.get("attempt_id")
    if displayed_attempt_id:
        return clean if summary_att == displayed_attempt_id else None
    return clean if not summary_att else None


def _sanitize_public_value(value: Any, depth: int = 0) -> Any:
    """Recursive filter; returns a sentinel-free copy, dropping internal paths/secrets/raw errors."""
    if depth > 4:
        return None
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            ks = str(k)
            if _STAT_ALWAYS_DROP_KEY_RE.search(ks):
                continue
            numeric_or_bool = isinstance(v, (bool, int, float)) or v is None
            if _STAT_RAW_TEXT_KEY_RE.search(ks) and not numeric_or_bool:
                continue
            if isinstance(v, str) and _STAT_INTERNAL_PATH_RE.match(v):
                continue
            if isinstance(v, (dict, list)):
                cleaned = _sanitize_public_value(v, depth + 1)
                out[ks] = cleaned
            else:
                out[ks] = v
        return out
    if isinstance(value, list):
        items: List[Any] = []
        for item in value:
            if isinstance(item, str) and _STAT_INTERNAL_PATH_RE.match(item):
                continue
            if isinstance(item, (dict, list)):
                items.append(_sanitize_public_value(item, depth + 1))
            else:
                items.append(item)
        return items
    return value


def _sanitize_public_stats(stats: Any) -> Dict[str, Any]:
    """Public copy of stats: keeps UI/report fields, drops secrets, internal paths, execution ownership, raw errors."""
    if not isinstance(stats, dict):
        return {}
    cleaned = _sanitize_public_value(stats) or {}
    if "nuclei_execution_summary" in stats:
        # Rebuilt through the strict allow-list (attempt scoping is applied separately).
        nes = _sanitize_nuclei_summary_view(stats.get("nuclei_execution_summary"))
        if nes is None:
            cleaned.pop("nuclei_execution_summary", None)
        else:
            cleaned["nuclei_execution_summary"] = nes
    return cleaned


def _compose_scan_view(
    disk_status: Optional[Dict[str, Any]],
    db_status: Any = None,
    db_stage: Any = None,
    db_stats: Any = None,
) -> Dict[str, Any]:
    """
    Pure display composition for one session (no I/O, no writes).

    Source rules:
      * status: disk status.json status (live attempt) -> DB status -> disk stage -> DB stage.
        A DB status can never override or cancel a status taken from disk (and vice versa the
        execution flags are only ever read from the SAME source as the status they describe).
      * flags: disk flags are used only when the status itself came from disk; DB-sourced status
        derives flags from the status (+ an explicit scan_completed_fully=False downgrade in DB stats).
      * stats: disk stats when present. DB stats are used only when their published attempt is
        provably the displayed attempt (equal ids, or both sides are historical with no ids).
      * nuclei_execution_summary is kept only if it belongs to the displayed attempt.
    """
    disk = disk_status if isinstance(disk_status, dict) else None
    d_stats = disk.get("stats") if disk and isinstance(disk.get("stats"), dict) else {}
    dbs = db_stats if isinstance(db_stats, dict) else {}

    disk_state = str(disk.get("status") or "").strip() if disk else ""
    from_disk = bool(disk_state)
    resolved_status = (
        disk_state
        or (str(db_status).strip() if db_status else "")
        or (str(disk.get("current_stage") or "").strip() if disk else "")
        or (str(db_stage).strip() if db_stage else "")
        or None
    )

    if from_disk:
        flags = disk
    else:
        flags = {"scan_completed_fully": dbs.get("scan_completed_fully")}
    state = _resolve_scan_display_state(resolved_status, flags)

    # Three distinct identities (never substituted for one another):
    #   displayed = attempt the view describes; active = running attempt; published = attempt whose
    #   results/stats were published. last_attempt_id is NOT evidence of publication.
    db_pub = _clean_attempt_id(dbs.get("published_attempt_id"))
    db_active = _clean_attempt_id(dbs.get("active_attempt_id"))
    db_last = _clean_attempt_id(dbs.get("last_attempt_id"))
    # Disk attempt identities are read whenever a disk record exists (even without a disk status) so
    # that provenance checks and the historical test never ignore ids that are actually present.
    disk_active = _clean_attempt_id(disk.get("active_attempt_id")) if disk else None
    disk_last = _clean_attempt_id(disk.get("last_attempt_id")) if disk else None
    disk_pub = _clean_attempt_id(disk.get("published_attempt_id")) if disk else None
    if from_disk:
        displayed_attempt = disk_active or disk_last
    else:
        displayed_attempt = db_active or db_last or disk_active or disk_last
    # Published identity: a single provable id only (conflicting disk/DB values -> unknown).
    _pubs = {p for p in (db_pub, disk_pub) if p}
    known_published = next(iter(_pubs)) if len(_pubs) == 1 else None
    # Historical record: provably free of every attempt identifier on both sides.
    historical = not any((db_pub, db_active, db_last, disk_active, disk_last, disk_pub))
    # DB-sourced stats/aggregates describe the published attempt: usable only when that attempt is
    # the displayed one (both known and equal) or the record is provably historical.
    db_matches_displayed = historical or (
        displayed_attempt is not None and db_pub is not None and displayed_attempt == db_pub
    )

    # Disk stats provenance. status.json stats are merged live across attempts without a per-attempt
    # tag, so they are attributable only by (a) an explicit attempt marker inside the stats, or
    # (b) the absence of any other published attempt that could own them.
    _nes_att = None
    if isinstance(d_stats.get("nuclei_execution_summary"), dict):
        _nes_att = _clean_attempt_id(d_stats["nuclei_execution_summary"].get("attempt_id"))
    _markers = {
        m for m in (
            _clean_attempt_id(d_stats.get("attempt_id")),
            _clean_attempt_id(d_stats.get("published_attempt_id")),
            _nes_att,
        ) if m
    }
    if not d_stats:
        disk_stats_ok = False
    elif _markers:
        target = displayed_attempt or known_published
        disk_stats_ok = len(_markers) == 1 and target is not None and next(iter(_markers)) == target
    elif displayed_attempt is None:
        disk_stats_ok = True
    elif known_published is None:
        disk_stats_ok = True  # live stats of the only attempt seen so far
    else:
        # Displayed attempt differs from a known published one (or equals it): equal -> its own stats.
        disk_stats_ok = displayed_attempt == known_published

    # Statistics source selection (never borrow another attempt's data).
    if disk_stats_ok:
        base: Dict[str, Any] = dict(d_stats)
    elif dbs and db_matches_displayed:  # rejected disk stats (other attempt) never leak; DB only if proven
        base = dict(dbs)
    else:
        base = {}
    base = _sanitize_public_stats(base)
    if "nuclei_execution_summary" in base:
        scoped = _scope_nuclei_summary(base.get("nuclei_execution_summary"), displayed_attempt)
        if scoped is None:
            base.pop("nuclei_execution_summary", None)
        else:
            base["nuclei_execution_summary"] = scoped

    # DB-aggregated counters describe the PUBLISHED attempt: allowed only if that is the displayed one.
    # Requires DB-side evidence: a disk publish id alone is not proof that DB rows belong to it.
    aggregates_ok = historical or (
        displayed_attempt is not None
        and db_pub is not None
        and displayed_attempt == db_pub
        and disk_pub in (None, db_pub)
    )

    nes = base.get("nuclei_execution_summary")
    has_error_flag = _coerce_optional_bool(disk.get("has_error")) if from_disk else None
    res_lower = str(resolved_status or "").strip().lower()
    terminal_reason = (
        _safe_public_text(disk.get("terminal_reason")) if from_disk else None
    ) or _safe_public_text(base.get("terminal_reason"))
    return {
        "status": resolved_status,
        "from_disk": from_disk,
        "is_completed": state["is_completed"],
        "execution_finished": state["execution_finished"],
        "scan_completed_fully": state["scan_completed_fully"],
        "execution_evidence_complete": nes.get("execution_evidence_complete") if isinstance(nes, dict) else None,
        "terminal_reason": terminal_reason,
        "has_error": has_error_flag if has_error_flag is not None else res_lower in ("failed", "partial"),
        "stats": base,
        "displayed_attempt_id": displayed_attempt,
        "active_attempt_id": disk_active or db_active,
        "published_attempt_id": known_published,
        "aggregates_ok": aggregates_ok,
    }


def _fill_missing_stats(
    stats: Dict[str, Any],
    vuln_bucket: Optional[Dict[str, int]],
    asset_bucket: Optional[Dict[str, int]],
) -> Dict[str, Any]:
    """
    Independently completes MISSING (None/absent) keys on a copy of `stats`. Explicit 0 is preserved,
    existing keys (incl. Task 04.6 execution metadata) are never replaced, and nothing is invented:
    keys without an authoritative source (e.g. subdomains_count) stay absent.
    """
    out = dict(stats) if isinstance(stats, dict) else {}
    if isinstance(asset_bucket, dict):
        for key in ("live_urls_count", "api_endpoints_count"):
            if out.get(key) is None and key in asset_bucket:
                out[key] = int(asset_bucket[key] or 0)
    if isinstance(vuln_bucket, dict):
        if out.get("vulnerabilities_count") is None:
            out["vulnerabilities_count"] = int(vuln_bucket.get("_total", 0) or 0)
        sev = out.get("vuln_by_severity")
        sev_copy = dict(sev) if isinstance(sev, dict) else {}
        changed = not isinstance(sev, dict)
        for key in _SEVERITY_KEYS:
            if sev_copy.get(key) is None:
                sev_copy[key] = int(vuln_bucket.get(key, 0) or 0)
                changed = True
        if changed:
            out["vuln_by_severity"] = sev_copy
    return out
# --- END scan view helpers ---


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

    # Read disk scan statuses once to avoid duplicate filesystem scans
    disk_scans: List[Dict[str, Any]] = []
    disk_by_id: Dict[str, Dict[str, Any]] = {}
    try:
        disk_scans = _owned_disk_scans(current_user)
        disk_by_id = {ds["scan_id"]: ds for ds in disk_scans if ds.get("scan_id")}
    except Exception as disk_err:
        print(f"[!] Warning: failed to list disk scans: {disk_err}", flush=True)

    def _maybe_reconcile_listed_scan(sid: str) -> bool:
        try:
            from core.scan_lifecycle import reconcile_stranded_scan_status
            from core.db_service import ingest_scan_from_directory
            _rec = reconcile_stranded_scan_status(
                get_session_dir(sid),
                sid,
                db_session_factory=SessionLocal,
                ingest_fn=ingest_scan_from_directory,
            )
            return bool(isinstance(_rec, dict) and _rec.get("reconciled"))
        except Exception:
            return False

    reconciled_ids: Set[str] = set()
    for ds in disk_scans:
        sid = ds.get("scan_id")
        if sid and str(ds.get("status") or "").strip().lower() in ("running", "queued", "pending"):
            if _maybe_reconcile_listed_scan(sid):
                reconciled_ids.add(sid)
                refreshed = get_status(sid)
                if isinstance(refreshed, dict):
                    ds["status"] = refreshed.get("status", ds.get("status"))
                    ds["current_stage"] = refreshed.get("current_stage", ds.get("current_stage"))
                    ds["progress"] = refreshed.get("progress_percentage", ds.get("progress"))
                    ds["is_completed"] = refreshed.get("is_completed", ds.get("is_completed"))
                    ds["has_error"] = refreshed.get("has_error", ds.get("has_error"))
                    ds["stats"] = refreshed.get("stats", ds.get("stats"))

    def _read_disk_full(sid: str, summary: Dict[str, Any]) -> Dict[str, Any]:
        """Full status.json (read-only) so execution flags / attempt ids are available; summary as fallback."""
        try:
            full = get_status(sid)
        except Exception:
            full = None
        if isinstance(full, dict):
            return full
        return {
            "status": summary.get("status"),
            "current_stage": summary.get("current_stage"),
            "stats": summary.get("stats"),
            "has_error": summary.get("has_error"),
        }

    scans_list = []
    db_listed_ids: Set[str] = set()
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
        db_listed_ids = {s.scan_id for s in db_sessions}

        # Pre-aggregate findings and assets in a constant number of SQL queries (no N+1),
        # strictly limited to the sessions this user is authorized to read.
        vuln_counts: Dict[str, Dict[str, int]] = {}
        asset_counts: Dict[str, Dict[str, int]] = {}
        owned_ids = list(db_listed_ids)
        for i in range(0, len(owned_ids), 500):
            id_chunk = owned_ids[i:i + 500]
            for scan_id_val, sev_val, cnt in (
                db.query(
                    VulnerabilityFindings.scan_id,
                    func.lower(func.coalesce(VulnerabilityFindings.severity, "info")),
                    func.count(VulnerabilityFindings.id),
                )
                .filter(VulnerabilityFindings.scan_id.in_(id_chunk))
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
                .filter(Assets.scan_id.in_(id_chunk))
                .group_by(Assets.scan_id)
                .all()
            ):
                asset_counts[scan_id_val] = {
                    "live_urls_count": int(live_cnt or 0),
                    "api_endpoints_count": int(api_cnt or 0),
                }

        for s in db_sessions:
            if s.scan_id in reconciled_ids or (
                str(s.status or "").strip().lower() in ("running", "queued", "pending")
                and _maybe_reconcile_listed_scan(s.scan_id)
            ):
                try:
                    db.refresh(s)
                except Exception:
                    pass
            disk_info = disk_by_id.get(s.scan_id)
            disk_full = _read_disk_full(s.scan_id, disk_info) if disk_info else None
            db_stats_raw = (
                {k: v for k, v in s.stats_summary.items() if k != "_exec_spec"}
                if isinstance(s.stats_summary, dict)
                else None
            )
            view = _compose_scan_view(disk_full, s.status, s.current_stage, db_stats_raw)
            resolved_status = view["status"]
            current_stage = (disk_info or {}).get("current_stage") or s.current_stage or resolved_status
            disk_info = disk_info or {}
            progress = disk_info.get(
                "progress",
                s.progress if s.progress is not None else (100 if s.status == "completed" else (0 if s.status == "pending" else 50)),
            )

            exec_spec = (s.stats_summary.get("_exec_spec") if isinstance(s.stats_summary, dict) else None) or {}
            is_standalone_scan = (
                exec_spec.get("mode") == "standalone"
                or disk_info.get("mode") == "independent"
                or disk_info.get("session_type") == "standalone"
                or str(s.scan_id or "").startswith("standalone_")
            )
            inferred_tool = exec_spec.get("tool") or disk_info.get("tool")
            if not inferred_tool and str(s.scan_id or "").startswith("standalone_"):
                parts = str(s.scan_id).split("_")
                if len(parts) >= 2 and parts[1]:
                    inferred_tool = parts[1]

            # Independent completion of genuinely MISSING keys only (explicit 0 preserved, dict copied,
            # Task 04.6 execution metadata kept); DB aggregates only when they belong to the displayed attempt.
            stats = view["stats"]
            if view["aggregates_ok"]:
                ac_for_stats = asset_counts.get(s.scan_id, {"live_urls_count": 0, "api_endpoints_count": 0})
                if is_standalone_scan and inferred_tool in ("subfinder", "naabu", "kiterunner"):
                    ac_for_stats = {**ac_for_stats, "live_urls_count": 0}
                stats = _fill_missing_stats(
                    stats,
                    vuln_counts.get(s.scan_id, {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "_total": 0}),
                    ac_for_stats,
                )

            scans_list.append({
                "scan_id": s.scan_id,
                "target_domain": s.target.domain_name if s.target else "unknown",
                "mode": "independent" if is_standalone_scan else "sequential",
                "tool": inferred_tool,
                "created_at": s.started_at.isoformat() if s.started_at else disk_info.get("created_at", ""),
                "status": resolved_status,
                "current_stage": current_stage,
                "progress": progress,
                "is_completed": view["is_completed"],
                "execution_finished": view["execution_finished"],
                "scan_completed_fully": view["scan_completed_fully"],
                "execution_evidence_complete": view["execution_evidence_complete"],
                "terminal_reason": view["terminal_reason"],
                "has_error": view["has_error"],
                "stats": stats,
            })
    except Exception as e:
        print(f"[!] Warning: failed to retrieve scans from DB: {e}", flush=True)

    # Disk-only sessions: same display semantics, strictly owned (owner_id == user, via _owned_disk_scans).
    # PostgreSQL is authoritative for ownership: any scan_id that has a DB row but was not in this
    # user's owned listing belongs to someone else / is unowned and must never surface from disk.
    existing_ids = {s["scan_id"] for s in scans_list}
    disk_only = [ds for ds in disk_scans if ds.get("scan_id") and ds["scan_id"] not in existing_ids]
    if disk_only:
        verified_free = False
        db_rows_for_disk: Set[str] = set()
        try:
            candidate_ids = [ds["scan_id"] for ds in disk_only]
            for i in range(0, len(candidate_ids), 500):
                db_rows_for_disk.update(
                    r[0] for r in db.query(ScanSessions.scan_id)
                    .filter(ScanSessions.scan_id.in_(candidate_ids[i:i + 500]))
                    .all()
                )
            verified_free = True
        except Exception as own_err:
            print(f"[!] Warning: disk-only ownership verification failed (fail-closed): {own_err}", flush=True)
        if verified_free:
            for ds in disk_only:
                if ds["scan_id"] in db_rows_for_disk:
                    continue
                view = _compose_scan_view(_read_disk_full(ds["scan_id"], ds))
                entry = {k: v for k, v in ds.items() if k != "stats"}
                entry.update({
                    "status": view["status"],
                    "is_completed": view["is_completed"],
                    "execution_finished": view["execution_finished"],
                    "scan_completed_fully": view["scan_completed_fully"],
                    "execution_evidence_complete": view["execution_evidence_complete"],
                    "terminal_reason": view["terminal_reason"],
                    "has_error": view["has_error"],
                    "stats": view["stats"],
                })
                scans_list.append(entry)

    scans_list.sort(
        key=lambda item: str(item.get("created_at") or "").replace(" ", "T"),
        reverse=True,
    )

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
    if isinstance(status, dict) and str(status.get("status") or "").strip().lower() in ("running", "queued", "pending"):
        try:
            from core.scan_lifecycle import reconcile_stranded_scan_status
            from core.db_service import ingest_scan_from_directory
            _rec = reconcile_stranded_scan_status(
                get_session_dir(scan_id),
                scan_id,
                db_session_factory=SessionLocal,
                ingest_fn=ingest_scan_from_directory,
            )
            if isinstance(_rec, dict) and _rec.get("reconciled"):
                status = get_status(scan_id) or status
        except Exception:
            pass
    from_db_fallback = False
    db_view_status: Any = None
    db_view_stage: Any = None
    db_view_stats: Any = None
    if not status:
        try:
            db_session = db.query(ScanSessions).filter(ScanSessions.scan_id == scan_id).first()
            if db_session:
                from_db_fallback = True
                db_view_status = db_session.status
                db_view_stage = db_session.current_stage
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
                db_view_stats = stats if isinstance(stats, dict) else None
                _db_state = _resolve_scan_display_state(
                    db_session.status,
                    {"scan_completed_fully": stats.get("scan_completed_fully") if isinstance(stats, dict) else None},
                )
                is_term_db = _db_state["execution_finished"]
                status = {
                    "scan_id": db_session.scan_id,
                    "target_domain": db_session.target.domain_name if db_session.target else "unknown",
                    "current_stage": db_session.current_stage or db_session.status,
                    "current_tool": "none" if is_term_db else (stats.get("current_tool") if isinstance(stats, dict) else "none"),
                    "progress_percentage": db_session.progress,
                    "is_completed": _db_state["is_completed"],
                    "execution_finished": _db_state["execution_finished"],
                    "scan_completed_fully": _db_state["scan_completed_fully"],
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

    # Unify display semantics/stat selection with the sessions list (read-only; response shaping only).
    try:
        if not from_db_fallback:
            _disk_stats = status.get("stats")
            if not (isinstance(_disk_stats, dict) and _disk_stats):
                # Only consult the DB (one indexed read) when disk has no stats of its own.
                try:
                    _row = db.query(ScanSessions.status, ScanSessions.current_stage, ScanSessions.stats_summary).filter(
                        ScanSessions.scan_id == scan_id
                    ).first()
                    if _row:
                        db_view_status, db_view_stage = _row[0], _row[1]
                        db_view_stats = _row[2] if isinstance(_row[2], dict) else None
                except Exception:
                    pass
        _view = _compose_scan_view(
            None if from_db_fallback else status, db_view_status, db_view_stage, db_view_stats
        )
        if _view["status"]:
            # Status and every derived flag come from the same displayed status.
            status["status"] = _view["status"]
            status["is_completed"] = _view["is_completed"]
            status["execution_finished"] = _view["execution_finished"]
            status["scan_completed_fully"] = _view["scan_completed_fully"]
        status["execution_evidence_complete"] = _view["execution_evidence_complete"]
        # Sanitized value only; a rejected reason is never kept in its original form.
        status["terminal_reason"] = _view["terminal_reason"]
        status["stats"] = _view["stats"]
    except Exception:
        # Fail closed: never return raw stats / raw terminal_reason; no internal details exposed.
        status["stats"] = {}
        status["terminal_reason"] = None
        status["execution_evidence_complete"] = None

    # Normalize terminal identity/tool consistency on read without mutating non-terminal scans
    try:
        st_name = str(status.get("status") or "").strip().lower()
        if st_name in _FINISHED_DISPLAY_STATUSES:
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

    # Attach sequential-only stage diagnostics (reasons, coverage, per-asset breakdown, evidence, artifact counts)
    try:
        is_indep_id = str(scan_id or "").startswith(("standalone_", "indep_", "tool_"))
        is_indep_type = str(status.get("session_type") or status.get("mode") or "").lower() in ("standalone", "independent")
        if not is_indep_id and not is_indep_type:
            from core.sequential_stage_diagnostics import build_sequential_stage_diagnostics
            status["stage_diagnostics"] = build_sequential_stage_diagnostics(get_session_dir(scan_id), status)
    except Exception:
        pass

    return {
        "status": "success",
        "data": status
    }


@app.get("/api/scans/{scan_id}/artifacts", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
def list_sequential_scan_artifacts_endpoint(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """Lists allowlisted sequential stage artifacts (raw outputs, manifests, metadata) for an owned scan."""
    if str(scan_id or "").startswith(("standalone_", "indep_", "tool_")):
        raise HTTPException(status_code=400, detail="هذه الواجهة مخصصة لمخرجات الفحص المتسلسل فقط.")
    authorize_scan_access(db, scan_id, current_user)
    from core.sequential_stage_diagnostics import list_sequential_scan_artifacts
    items = list_sequential_scan_artifacts(get_session_dir(scan_id), scan_id)
    return {"status": "success", "scan_id": scan_id, "artifacts": items}


@app.get("/api/scans/{scan_id}/artifacts/{artifact_id}/preview", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
def preview_sequential_artifact_endpoint(
    scan_id: str,
    artifact_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """Returns a bounded (64 KB) secret-redacted preview of an allowlisted sequential stage artifact."""
    if str(scan_id or "").startswith(("standalone_", "indep_", "tool_")):
        raise HTTPException(status_code=400, detail="هذه الواجهة مخصصة لمخرجات الفحص المتسلسل فقط.")
    authorize_scan_access(db, scan_id, current_user)
    from core.sequential_stage_diagnostics import read_sequential_artifact_preview
    try:
        preview = read_sequential_artifact_preview(get_session_dir(scan_id), artifact_id)
    except (ValueError, FileNotFoundError):
        raise HTTPException(status_code=404, detail="الدليل المطلوب غير متوفر لهذه الجلسة.")
    return {"status": "success", **preview}


@app.get("/api/scans/{scan_id}/artifacts/{artifact_id}/download", tags=["1. خط الفحص المتسلسل ومراحله (Sequential Pipeline & Stages)"])
def download_sequential_artifact_endpoint(
    scan_id: str,
    artifact_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """Streams an allowlisted sequential stage artifact with secret/path redaction."""
    if str(scan_id or "").startswith(("standalone_", "indep_", "tool_")):
        raise HTTPException(status_code=400, detail="هذه الواجهة مخصصة لمخرجات الفحص المتسلسل فقط.")
    authorize_scan_access(db, scan_id, current_user)
    from core.sequential_stage_diagnostics import stream_sequential_artifact_download
    try:
        download_name, media_type, chunk_iter = stream_sequential_artifact_download(
            get_session_dir(scan_id), scan_id, artifact_id
        )
    except (ValueError, FileNotFoundError):
        raise HTTPException(status_code=404, detail="الدليل المطلوب غير متوفر للتنزيل.")
    safe_dl_name = _safe_export_filename(download_name)
    return StreamingResponse(
        chunk_iter,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_dl_name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )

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
        results = _filter_historical_tls_port_http_leaks(results)
        if target_domain:
            results = [_reclassify_external_redirect_record(r, target_domain) for r in results]
        results = prioritize_dict_records(results, target_domain, key="url")

        in_scope_count = sum(
            1 for r in results if str(r.get("scope_tag") or "in_scope_full") == "in_scope_full"
        )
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
        NUCLEI_DAST_CWE_REVIEW_NOTES,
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
    approved_review_ser = None
    if str(cwe_mapping_source or "").startswith("wapiti_") or "wapiti" in str(finding.source or "").lower():
        approved_review_ser = set(WAPITI_CWE_REVIEW_NOTES.keys())
    elif cwe_mapping_source == "nuclei_dast_verified_definition":
        approved_review_ser = set(NUCLEI_DAST_CWE_REVIEW_NOTES.keys())

    cwe_policy = evaluate_cwe_mapping_policy(
        raw_cwe_ids,
        mapping_source=cwe_mapping_source,
        approved_review_cwes=approved_review_ser,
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

def _filter_historical_tls_port_http_leaks(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Removes plain-HTTP-to-TLS-port noise (`http://host:443` / `http://host:8443`)
    such as Apache `400` or Vercel `308 -> https://` protocol upgrade shims when an
    HTTPS endpoint is confirmed on that same (host, port).
    """
    if not records:
        return []
    https_endpoints = set()
    for rec in records:
        if not isinstance(rec, dict):
            continue
        raw_u = str(rec.get("url") or "").strip()
        if not raw_u.lower().startswith("https://"):
            continue
        try:
            p = urlsplit(raw_u)
            h = (p.hostname or "").lower().rstrip(".")
            port = p.port or 443
            if h:
                https_endpoints.add((h, port))
        except Exception:
            continue

    cleaned: List[Dict[str, Any]] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        raw_u = str(rec.get("url") or "").strip()
        if raw_u.lower().startswith("http://"):
            try:
                p = urlsplit(raw_u)
                h = (p.hostname or "").lower().rstrip(".")
                port = p.port or 80
                if port in (443, 8443) and (h, port) in https_endpoints:
                    sc = rec.get("status_code")
                    is_400_no_tls = (sc == 400) and not isinstance(rec.get("tls"), dict)
                    redir_dest = str(
                        rec.get("redirect_url") or rec.get("final_url") or rec.get("location") or ""
                    ).strip().lower()
                    is_https_upgrade = (
                        bool(rec.get("has_redirect"))
                        or redir_dest.startswith("https://")
                        or (isinstance(sc, int) and sc in (301, 302, 303, 307, 308))
                    )
                    if is_400_no_tls or is_https_upgrade:
                        continue
            except Exception:
                pass
        cleaned.append(rec)
    return cleaned


def _reclassify_external_redirect_record(
    rec: Dict[str, Any], target_domain: str
) -> Dict[str, Any]:
    """
    Ensures records whose `final_url`, `location`, or `redirect_url` resolves outside
    `target_domain` carry `external_redirect` scope classification even on older sessions.
    """
    if not isinstance(rec, dict) or not target_domain:
        return rec
    cur_tag = str(rec.get("scope_tag") or "").strip().lower()
    if cur_tag in ("external_redirect", "third_party_passive"):
        return rec
    url_str = str(rec.get("url") or "").strip()
    dest = rec.get("final_url") or rec.get("location") or rec.get("redirect_url")
    if not url_str or not dest:
        return rec
    dest_str = str(dest).strip()
    if not dest_str.lower().startswith(("http://", "https://")):
        return rec
    host = urlsplit(url_str).hostname or str(rec.get("host") or "").split(":")[0]
    fresh = classify_scope(
        url=url_str,
        host=host,
        root_domain=target_domain,
        cname_list=rec.get("cname") if isinstance(rec.get("cname"), list) else None,
        asn_info=rec.get("asn") if isinstance(rec.get("asn"), dict) else None,
        cdn_name=rec.get("cdn_name"),
        status_code=rec.get("status_code"),
        location=rec.get("location") or rec.get("redirect_url"),
        tls_info=rec.get("tls") if isinstance(rec.get("tls"), dict) else None,
        final_url=rec.get("final_url"),
    )
    if fresh.get("scope_tag") == "external_redirect":
        updated = dict(rec)
        updated.update({
            "scope_tag": fresh["scope_tag"],
            "has_redirect": fresh["has_redirect"],
            "redirect_type": fresh["redirect_type"],
            "redirect_url": fresh["redirect_url"],
            "scope_badge": fresh["scope_badge"],
        })
        return updated
    return rec


@app.get("/api/scans/{scan_id}/discovery", tags=["2. نتائج واستخراج الأصول والثغرات (Findings & Assets)"])
@app.get("/api/scan/{scan_id}/discovery", include_in_schema=False)
def get_discovery_results(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_authenticated_user),
):
    """Phase 1 results: Complete Subdomains (subdomains.txt) and Open Ports (ports.txt), falling back to DB Assets (owner only)."""
    authorize_scan_access(db, scan_id, current_user)
    subdomains: List[str] = []
    ports: List[str] = []

    session_dir = get_session_dir(scan_id)
    has_session_dir = os.path.exists(session_dir)
    sub_file = os.path.join(session_dir, "subdomains.txt")
    ports_file = os.path.join(session_dir, "ports.txt")
    read_subs_from_disk = has_session_dir and os.path.isfile(sub_file)
    read_ports_from_disk = has_session_dir and os.path.isfile(ports_file)

    if read_subs_from_disk:
        try:
            with open(sub_file, "r", encoding="utf-8", errors="replace") as f:
                subdomains = [line.strip() for line in f if line.strip()]
        except Exception as e:
            print(f"[!] Warning reading subdomains.txt: {e}", flush=True)
            read_subs_from_disk = False

    if read_ports_from_disk:
        try:
            with open(ports_file, "r", encoding="utf-8", errors="replace") as f:
                ports = [line.strip() for line in f if line.strip()]
        except Exception as e:
            print(f"[!] Warning reading ports.txt: {e}", flush=True)
            read_ports_from_disk = False

    assets: List[Assets] = []
    if not read_subs_from_disk or not read_ports_from_disk:
        try:
            assets = db.query(Assets).filter(Assets.scan_id == scan_id).all()
            if assets:
                sub_set: Set[str] = set()
                port_set: Set[str] = set()
                for a in assets:
                    host = extract_normalized_host(a.url) if a.url else ""
                    if host:
                        sub_set.add(host)
                    if a.open_ports:
                        for p in str(a.open_ports).split(","):
                            p_clean = p.strip()
                            if not p_clean:
                                continue
                            if ":" not in p_clean and p_clean.isdigit() and host:
                                fmt_h = f"[{host}]" if ":" in host else host
                                port_set.add(f"{fmt_h}:{p_clean}")
                            else:
                                port_set.add(p_clean)
                if not read_subs_from_disk:
                    subdomains = sorted(sub_set)
                if not read_ports_from_disk:
                    ports = sorted(port_set)
        except Exception as e:
            print(f"[!] Warning: DB query error in get_discovery_results: {e}", flush=True)

    if not has_session_dir and not assets and not subdomains and not ports:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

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
    """Phase 2 results: Active Web URLs, Scope Classifications, Tech Stack, and Discovered API Routes (owner only)."""
    authorize_scan_access(db, scan_id, current_user)
    active_urls: List[Dict[str, Any]] = []
    api_endpoints: List[Dict[str, Any]] = []

    session_dir = get_session_dir(scan_id)
    has_session_dir = os.path.exists(session_dir)
    urls_file = os.path.join(session_dir, "active_urls.json")
    api_file = os.path.join(session_dir, "api_endpoints.json")
    read_urls_from_disk = has_session_dir and os.path.isfile(urls_file)
    read_apis_from_disk = has_session_dir and os.path.isfile(api_file)

    if read_urls_from_disk:
        try:
            with open(urls_file, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.strip():
                        try:
                            rec = json.loads(line.strip())
                            if isinstance(rec, dict):
                                if "scope_badge" not in rec:
                                    rec["scope_badge"] = build_scope_badge(
                                        scope_tag=rec.get("scope_tag"),
                                        is_third_party=bool(rec.get("is_third_party", False)),
                                        provider=rec.get("provider"),
                                        redirect_url=rec.get("redirect_url"),
                                        hosting_type=rec.get("hosting_type"),
                                    )
                                active_urls.append(rec)
                        except Exception:
                            pass
        except Exception as e:
            print(f"[!] Warning reading active_urls.json: {e}", flush=True)
            read_urls_from_disk = False

    if read_apis_from_disk:
        try:
            with open(api_file, "r", encoding="utf-8", errors="replace") as f:
                raw_eps = json.load(f)
                if isinstance(raw_eps, list):
                    api_endpoints = [
                        ep for ep in raw_eps
                        if isinstance(ep, dict) and ep.get("classification") != "Rejected"
                    ]
        except Exception as e:
            print(f"[!] Warning reading api_endpoints.json: {e}", flush=True)
            read_apis_from_disk = False

    db_assets: List[Assets] = []
    if not read_urls_from_disk or not read_apis_from_disk:
        try:
            db_assets = db.query(Assets).filter(Assets.scan_id == scan_id).all()
            for a in db_assets:
                ts = a.tech_stack or {}
                is_api_row = bool(
                    a.is_api
                    or getattr(a, "asset_type", "") in ("api_endpoint", "api_candidate_uncertain")
                    or ts.get("classification") in ("Confirmed", "Uncertain")
                )
                if is_api_row:
                    if read_apis_from_disk:
                        continue
                    cls_val = ts.get("classification")
                    if cls_val == "Rejected":
                        continue
                    if not cls_val:
                        cls_val = "Confirmed" if a.is_api else "Uncertain"
                    api_endpoints.append({
                        "url": a.url,
                        "origin": ts.get("origin"),
                        "method": ts.get("method"),
                        "status_code": ts.get("status_code", 200),
                        "path": ts.get("path", urlparse(a.url).path),
                        "content_type": ts.get("content_type", "application/json"),
                        "content_length": ts.get("content_length", 0),
                        "classification": cls_val,
                        "confidence": ts.get("confidence"),
                        "classification_reason": ts.get("classification_reason"),
                        "is_swagger_or_doc": ts.get("is_swagger_or_doc", False),
                        "is_auth_endpoint": ts.get("is_auth_endpoint", False),
                        "is_actuator": ts.get("is_actuator", False),
                    })
                else:
                    if read_urls_from_disk:
                        continue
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
                        redirect_url=redirect_url,
                        hosting_type=hosting_type,
                    )

                    active_urls.append({
                        "url": a.url,
                        "status_code": ts.get("status_code", 200),
                        "title": ts.get("title", ""),
                        "webserver": ts.get("webserver", ""),
                        "tech": ts.get("tech", []),
                        "content_length": ts.get("content_length", 0),
                        "host": urlparse(a.url).netloc,
                        "cname": ts.get("cname", []),
                        "asn": ts.get("asn", {}),
                        "location": ts.get("location"),
                        "final_url": ts.get("final_url"),
                        "scope_tag": scope_tag,
                        "is_third_party": is_tp,
                        "provider": provider,
                        "hosting_type": hosting_type,
                        "has_redirect": has_redirect,
                        "redirect_url": redirect_url,
                        "scope_badge": scope_badge,
                    })
        except Exception as e:
            print(f"[!] Warning: DB query error in get_endpoints_results: {e}", flush=True)

    if not has_session_dir and not db_assets and not active_urls and not api_endpoints:
        raise HTTPException(status_code=404, detail="جلسة الفحص غير موجودة.")

    stat = get_status(scan_id) if scan_id else {}
    target_domain = (stat or {}).get("target_domain", "")
    active_urls = _filter_historical_tls_port_http_leaks(active_urls)
    if target_domain:
        active_urls = [_reclassify_external_redirect_record(u, target_domain) for u in active_urls]
    active_urls = prioritize_dict_records(active_urls, target_domain, key="url")
    api_endpoints = prioritize_dict_records(api_endpoints, target_domain, key="url")

    diagnostic_reason = ""
    if has_session_dir:
        meta_file = os.path.join(session_dir, "kiterunner_metadata.json")
        if os.path.exists(meta_file):
            try:
                with open(meta_file, "r", encoding="utf-8") as mf:
                    diagnostic_reason = json.load(mf).get("diagnostic_reason", "")
            except Exception:
                pass

    in_scope_count = sum(
        1 for u in active_urls if str(u.get("scope_tag") or "in_scope_full") == "in_scope_full"
    )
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
                    host = extract_normalized_host(a.url)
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
    import core.cwe_owasp_kb as cwe_kb
    from core.threat_intel_client import get_nvd_api_key

    cwe_kb.ensure_official_dataset_fresh()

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
        "cwe_reference_version": cwe_kb.CWE_CONTENT_VERSION,
        "cwe_reference_date": cwe_kb.CWE_CONTENT_DATE,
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
            "message": "تمت جدولة التحديث الذري لقاعدة MITRE CWE / OWASP في الخلفية.",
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
            "message": "تمت جدولة التحديث الذري لقاعدة MITRE CWE / OWASP في الخلفية.",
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





