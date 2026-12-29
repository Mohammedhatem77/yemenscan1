"""
Standalone Nuclei Catalog, Selection, Preview, Readiness & Lifecycle Service.

Bridges the shared TemplateSelectionService (PostgreSQL 17-column catalog) and
version management registry with the Independent Nuclei Scanning APIs while
strictly respecting team ownership boundaries and staging restrictions.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import threading
import time
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy.orm import Session

from core.db_service import complete_scan_session, create_target_and_session
from core.dependencies import verify_ownership
from core.fs_utils import atomic_write_json
from core.nuclei_repository_service import list_versions
from core.runner import mark_scan_cancelled
from core.scan_access import resolve_owned_scan_session
from core.session import SCANS_DIR, get_session_dir, get_status, update_status, validate_scan_id
from core.log_sanitizer import install_operational_log_sanitizer
from core.target_validator import TargetValidationError, validate_standalone_target
from core.tasks import BrokerConnectionError, is_celery_broker_reachable
from core.template_selection_service import (
    ALLOWED_PROTOCOLS,
    ALLOWED_SEVERITIES,
    AvailableFilters,
    EnvironmentCapabilities,
    MAX_PAGE_SIZE,
    MAX_SELECTION_SIZE,
    PaginatedTagsResult,
    PaginationParams,
    ScanMode,
    SelectionPreview,
    SelectionState,
    SelectionStats,
    SortField,
    TargetReadinessEvaluation,
    TemplateFilter,
    TemplateQueryResult,
    TemplateRecord,
    TemplateSelectionService,
    ValidationResult,
    VersionInfo,
)
from models.scan import ScanSessions
from models.user import User, UserRole

logger = logging.getLogger("yemenscan.standalone_nuclei_service")
install_operational_log_sanitizer(logger)

_SELECTIONS_DIR = os.path.join(SCANS_DIR, "_nuclei_selections")
_SELECTION_LOCK = threading.Lock()
_SELECTION_TTL_SECONDS = 86400
_SELECTION_PRUNE_INTERVAL_SECONDS = 600
_LAST_SELECTION_PRUNE_TS = 0.0
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.\-]{0,254}$")


class StandaloneNucleiApiError(Exception):
    """Structured HTTP-mappable service error."""

    def __init__(self, status_code: int, message: str, details: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.details = details or {}


# ---------------------------------------------------------------------------
# Sanitization & Filter Helpers
# ---------------------------------------------------------------------------

def sanitize_template_id(raw_id: str) -> str:
    """Rejects filesystem paths, traversal sequences, YAML filenames, and shell chars."""
    tid = str(raw_id or "").strip()
    if (
        not tid
        or "/" in tid
        or "\\" in tid
        or ".." in tid
        or tid.lower().endswith((".yaml", ".yml"))
        or not _SAFE_ID_RE.match(tid)
    ):
        raise StandaloneNucleiApiError(
            400,
            f"معرف القالب '{raw_id}' غير صالح أمنياً (يُمنع تمرير مسارات الملفات أو الرموز الخاصة).",
        )
    return tid


def sanitize_template_ids(raw_ids: Optional[List[str]]) -> List[str]:
    if not raw_ids:
        return []
    seen: Set[str] = set()
    cleaned: List[str] = []
    for item in raw_ids:
        sid = sanitize_template_id(item)
        if sid not in seen:
            seen.add(sid)
            cleaned.append(sid)
    if len(cleaned) > MAX_SELECTION_SIZE:
        raise StandaloneNucleiApiError(
            400,
            f"عدد القوالب يتجاوز الحد الأقصى المسموح به ({MAX_SELECTION_SIZE}).",
        )
    return cleaned


def build_template_filter(
    template_ids: Optional[List[str]] = None,
    name_search: Optional[List[str]] = None,
    cve_ids: Optional[List[str]] = None,
    tags: Optional[List[str]] = None,
    severities: Optional[List[str]] = None,
    protocols: Optional[List[str]] = None,
    exclude_requires_headless: bool = False,
    exclude_requires_interactsh: bool = False,
    exclude_requires_authentication: bool = False,
    exclude_requires_variables: bool = False,
) -> TemplateFilter:
    """Validates API filter inputs and builds a TemplateFilter for TemplateSelectionService."""
    clean_tids = sanitize_template_ids(template_ids)
    clean_names = [s.strip() for s in (name_search or []) if isinstance(s, str) and s.strip()]
    clean_cves = [c.strip().upper() for c in (cve_ids or []) if isinstance(c, str) and c.strip()]
    clean_tags = [t.strip().lower() for t in (tags or []) if isinstance(t, str) and t.strip()]
    clean_sevs = [s.strip().lower() for s in (severities or []) if isinstance(s, str) and s.strip()]
    clean_protos = [p.strip().lower() for p in (protocols or []) if isinstance(p, str) and p.strip()]

    for t in clean_tags:
        if any(ch in t for ch in (";", "|", "&", "$", "`", "<", ">", "\\", "\x00")):
            raise StandaloneNucleiApiError(400, f"تنسيق الوسم '{t}' غير صالح.")

    flt = TemplateFilter(
        template_ids=clean_tids,
        name_search=clean_names,
        cve_ids=clean_cves,
        tags=clean_tags,
        severities=clean_sevs,
        protocols=clean_protos,
        exclude_requires_headless=bool(exclude_requires_headless),
        exclude_requires_interactsh=bool(exclude_requires_interactsh),
        exclude_requires_authentication=bool(exclude_requires_authentication),
        exclude_requires_variables=bool(exclude_requires_variables),
    )
    errs = flt.validate()
    if errs:
        raise StandaloneNucleiApiError(400, "قيم الفلتر غير صالحة.", {"validation_errors": errs})
    return flt


def parse_sort_field(sort_by: Optional[str]) -> SortField:
    if not sort_by:
        return SortField.SEVERITY
    try:
        return SortField(sort_by.strip().lower())
    except ValueError:
        allowed = [sf.value for sf in SortField]
        raise StandaloneNucleiApiError(400, f"حقل الترتيب غير صالح. القيم المسموحة: {allowed}")


# ---------------------------------------------------------------------------
# Serialization Helpers (Consistent Section 6 / 9 / 10 / 13 Payloads)
# ---------------------------------------------------------------------------

def serialize_template_record(
    rec: TemplateRecord,
    selected_set: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Serializes TemplateRecord with all Section 6 UI fields and requirements."""
    is_dast = rec.relative_path.startswith("dast/") or "dast" in (rec.tags or [])
    req_labels: List[str] = []
    if rec.requires_headless:
        req_labels.append("headless")
    if rec.requires_interactsh:
        req_labels.append("oast_interactsh")
    if rec.requires_authentication:
        req_labels.append("authentication")
    if rec.requires_variables:
        req_labels.append("required_variables")
    if is_dast:
        req_labels.append("dast_inputs")

    return {
        "id": rec.id,
        "template_id": rec.template_id,
        "name": rec.name or rec.template_id,
        "description": rec.description,
        "severity": rec.severity,
        "protocols": list(rec.protocols or []),
        "tags": list(rec.tags or []),
        "cve_ids": list(rec.cve_ids or []),
        "cwe_ids": list(rec.cwe_ids or []),
        "cvss_score": rec.cvss_score,
        "cvss_vector": rec.cvss_vector,
        "author": rec.author,
        "references": list(rec.references or []),
        "remediation": rec.remediation,
        "relative_path": rec.relative_path,
        "content_hash": rec.content_hash,
        "security_status": rec.security_status,
        "sequential_eligible": rec.sequential_eligible,
        "independent_eligible": rec.independent_eligible,
        "eligibility_reasons": list(rec.eligibility_reasons or []),
        "execution_requirements": {
            "requires_headless": rec.requires_headless,
            "requires_interactsh": rec.requires_interactsh,
            "requires_authentication": rec.requires_authentication,
            "requires_variables": list(rec.requires_variables or []),
            "is_dast": is_dast,
            "labels": req_labels,
        },
        "policy_version": rec.policy_version,
        "indexed_at": rec.indexed_at,
        "engine_validation_status": rec.engine_validation_status,
        "engine_validation_reason": rec.engine_validation_reason,
        "selected": (rec.template_id in selected_set) if selected_set is not None else False,
    }


def serialize_version_info(v: VersionInfo) -> Dict[str, Any]:
    return asdict(v)


# ---------------------------------------------------------------------------
# Dynamic Repository Version Resolution
# ---------------------------------------------------------------------------

def resolve_version_info(
    db: Session,
    requested_version_id: Optional[str] = None,
) -> VersionInfo:
    """Resolves requested version or selects active -> newest staging dynamically."""
    svc = TemplateSelectionService(session=db)
    if requested_version_id:
        v_info = svc.get_version_info(requested_version_id.strip())
        if not v_info:
            raise StandaloneNucleiApiError(
                404,
                f"إصدار مستودع القوالب '{requested_version_id}' غير موجود.",
            )
        return v_info

    versions = list_versions(db=db)
    if not versions:
        raise StandaloneNucleiApiError(
            404,
            "لا توجد إصدارات مفهرسة لمستودع القوالب في قاعدة البيانات.",
        )

    active = [v for v in versions if v.status == "active"]
    staging = [v for v in versions if v.status == "staging"]
    chosen = active[0] if active else (staging[0] if staging else versions[0])
    v_info = svc.get_version_info(chosen.id)
    if not v_info:
        raise StandaloneNucleiApiError(404, "تعذر قراءة بيانات إصدار المستودع.")
    return v_info


def list_all_repository_versions(db: Session) -> Dict[str, Any]:
    """Lists all available repository versions dynamically with recommended default."""
    svc = TemplateSelectionService(session=db)
    versions = list_versions(db=db)
    items: List[Dict[str, Any]] = []
    default_version_id: Optional[str] = None
    active_version_id: Optional[str] = None

    for ver in versions:
        v_info = svc.get_version_info(ver.id)
        if not v_info:
            continue
        items.append(serialize_version_info(v_info))
        if ver.status == "active" and active_version_id is None:
            active_version_id = ver.id
        if default_version_id is None and ver.status in ("active", "staging"):
            default_version_id = ver.id

    if default_version_id is None and items:
        default_version_id = items[0]["version_id"]

    return {
        "versions": items,
        "total_versions": len(items),
        "default_version_id": active_version_id or default_version_id,
        "active_version_id": active_version_id,
    }


# ---------------------------------------------------------------------------
# Authoritative Server-Side Selection Store (User-Isolated & Version-Bound)
# ---------------------------------------------------------------------------

def _get_redis_client():
    try:
        import redis
        from core.celery_app import REDIS_URL

        client = redis.Redis.from_url(REDIS_URL, socket_connect_timeout=0.5, decode_responses=True)
        client.ping()
        return client
    except Exception:
        return None


def _selection_redis_key(selection_id: str) -> str:
    return f"yemenscan:nuclei_sel:{selection_id}"


def _selection_file_path(selection_id: str) -> str:
    safe_sid = re.sub(r"[^a-zA-Z0-9_-]", "", selection_id)
    return os.path.join(_SELECTIONS_DIR, f"{safe_sid}.json")


def _is_selection_record_expired(record: Dict[str, Any], fpath: Optional[str] = None) -> bool:
    """Enforces `_SELECTION_TTL_SECONDS` consistently for disk-backed selection records."""
    now_ts = time.time()
    updated_raw = record.get("updated_at")
    if isinstance(updated_raw, str) and updated_raw.strip():
        try:
            dt = datetime.fromisoformat(updated_raw.strip().replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return (now_ts - dt.timestamp()) > _SELECTION_TTL_SECONDS
        except Exception:
            pass
    if fpath and os.path.isfile(fpath):
        try:
            return (now_ts - os.path.getmtime(fpath)) > _SELECTION_TTL_SECONDS
        except OSError:
            pass
    return False


def _prune_expired_selection_files() -> None:
    """Opportunistically cleans up expired selection JSON files on disk (rate-limited)."""
    global _LAST_SELECTION_PRUNE_TS
    now_m = time.monotonic()
    if (now_m - _LAST_SELECTION_PRUNE_TS) < _SELECTION_PRUNE_INTERVAL_SECONDS:
        return
    _LAST_SELECTION_PRUNE_TS = now_m
    if not os.path.isdir(_SELECTIONS_DIR):
        return
    now_ts = time.time()
    try:
        for fname in os.listdir(_SELECTIONS_DIR):
            if not fname.endswith(".json"):
                continue
            fp = os.path.join(_SELECTIONS_DIR, fname)
            try:
                if (now_ts - os.path.getmtime(fp)) > _SELECTION_TTL_SECONDS:
                    os.remove(fp)
            except OSError:
                pass
    except OSError:
        pass


def _load_selection_record(selection_id: str) -> Optional[Dict[str, Any]]:
    r_client = _get_redis_client()
    if r_client is not None:
        try:
            raw = r_client.get(_selection_redis_key(selection_id))
            if raw:
                return json.loads(raw)
        except Exception:
            pass

    fpath = _selection_file_path(selection_id)
    with _SELECTION_LOCK:
        if os.path.exists(fpath):
            try:
                with open(fpath, "r", encoding="utf-8") as fh:
                    rec = json.load(fh)
                if not isinstance(rec, dict) or _is_selection_record_expired(rec, fpath):
                    try:
                        os.remove(fpath)
                    except OSError:
                        pass
                    return None
                return rec
            except Exception:
                return None
    return None


def _save_selection_record(record: Dict[str, Any]) -> None:
    selection_id = record["selection_id"]

    r_client = _get_redis_client()
    if r_client is not None:
        try:
            payload = json.dumps(record, ensure_ascii=False)
            r_client.setex(_selection_redis_key(selection_id), _SELECTION_TTL_SECONDS, payload)
        except Exception:
            pass

    os.makedirs(_SELECTIONS_DIR, exist_ok=True)
    fpath = _selection_file_path(selection_id)
    with _SELECTION_LOCK:
        atomic_write_json(
            fpath,
            record,
            indent=None,
            ensure_ascii=False,
            prefix=f".{selection_id}.",
            suffix=".tmp",
        )
        _prune_expired_selection_files()


def get_owned_selection(
    selection_id: str,
    current_user: User,
    expected_version_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Loads selection state after verifying strict ownership and version binding."""
    clean_sid = re.sub(r"[^a-zA-Z0-9_-]", "", str(selection_id or "").strip())
    if not clean_sid:
        raise StandaloneNucleiApiError(400, "معرف جلسة الاختيار غير صالح.")

    rec = _load_selection_record(clean_sid)
    if not rec:
        raise StandaloneNucleiApiError(404, f"جلسة الاختيار '{clean_sid}' غير موجودة أو انتهت صلاحيتها.")

    rec_owner = rec.get("owner_id")
    if rec_owner is None or int(rec_owner) != int(current_user.id):
        # IAM.4.8: Return 404 Not Found for private selection outside caller's ownership
        raise StandaloneNucleiApiError(404, f"جلسة الاختيار '{clean_sid}' غير موجودة أو انتهت صلاحيتها.")

    if expected_version_id and rec.get("repository_version_id") != expected_version_id:
        raise StandaloneNucleiApiError(
            409,
            "لا يمكن خلط قوالب من إصدارات مستودع مختلفة داخل نفس الاختيار.",
            {
                "selection_version_id": rec.get("repository_version_id"),
                "requested_version_id": expected_version_id,
            },
        )
    return rec


def resolve_selected_ids(
    db: Session,
    current_user: User,
    version_id: str,
    selection_id: Optional[str] = None,
    template_ids: Optional[List[str]] = None,
) -> List[str]:
    """Resolves validated template IDs from either a user-owned selection_id or explicit list."""
    if selection_id:
        rec = get_owned_selection(selection_id, current_user, expected_version_id=version_id)
        return list(rec.get("selected_ids") or [])
    if template_ids is not None:
        return sanitize_template_ids(template_ids)
    return []


def manage_user_selection(
    db: Session,
    current_user: User,
    version_id: str,
    selection_id: Optional[str] = None,
    current_selected_ids: Optional[List[str]] = None,
    add_ids: Optional[List[str]] = None,
    remove_ids: Optional[List[str]] = None,
    select_all_matching: bool = False,
    clear_all: bool = False,
    filters: Optional[TemplateFilter] = None,
) -> Dict[str, Any]:
    """
    Server-side selection management wrapped around TemplateSelectionService.manage_selection:
    - Enforces ownership if updating an existing selection_id.
    - Blocks cross-version mixing.
    - Rejects direct API attempts to add ineligible or nonexistent template IDs.
    """
    existing_rec: Optional[Dict[str, Any]] = None
    if selection_id:
        existing_rec = get_owned_selection(selection_id, current_user, expected_version_id=version_id)
        base_ids = [] if clear_all else list(existing_rec.get("selected_ids") or [])
    else:
        base_ids = [] if clear_all else sanitize_template_ids(current_selected_ids)

    clean_add = sanitize_template_ids(add_ids)
    clean_remove = sanitize_template_ids(remove_ids)

    svc = TemplateSelectionService(session=db)
    state: SelectionState = svc.manage_selection(
        repository_version_id=version_id,
        scan_mode=ScanMode.INDEPENDENT,
        current_selected_ids=base_ids,
        add_ids=[] if clear_all else clean_add,
        remove_ids=[] if clear_all else clean_remove,
        select_all_matching=False if clear_all else bool(select_all_matching),
        filters=filters,
    )

    if state.rejected_ineligible or state.rejected_nonexistent:
        raise StandaloneNucleiApiError(
            400,
            "تم رفض الطلب: يحتوي على قوالب غير مؤهلة للفحص المستقل أو غير موجودة في هذا الإصدار.",
            {
                "rejected_ineligible": state.rejected_ineligible,
                "rejected_nonexistent": state.rejected_nonexistent,
                "warnings": state.warnings,
            },
        )

    final_sid = existing_rec["selection_id"] if existing_rec else f"sel_{uuid.uuid4().hex[:12]}"
    new_rec = {
        "selection_id": final_sid,
        "owner_id": existing_rec["owner_id"] if existing_rec else current_user.id,
        "repository_version_id": version_id,
        "scan_mode": ScanMode.INDEPENDENT.value,
        "selected_ids": state.selected_ids,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    _save_selection_record(new_rec)

    return {
        "selection_id": final_sid,
        "repository_version_id": state.repository_version_id,
        "scan_mode": state.scan_mode,
        "total_selected": state.total_selected,
        "added_count": len(state.added_ids),
        "removed_count": len(state.removed_ids),
        "added_ids": state.added_ids[:200],
        "removed_ids": state.removed_ids[:200],
        "selected_ids_preview": state.selected_ids[:200],
        "selected_ids_truncated": len(state.selected_ids) > 200,
        "warnings": state.warnings,
    }


# ---------------------------------------------------------------------------
# Server-Side Environment Capabilities & Target Readiness Separation
# ---------------------------------------------------------------------------

def resolve_server_environment_capabilities() -> EnvironmentCapabilities:
    """
    Computes authoritative runtime capabilities from server environment configuration.
    Never trusts client-supplied readiness flags (Section 10).
    """
    headless_ok = os.getenv("YEMENSCAN_HEADLESS_ENABLED", "false").strip().lower() in ("1", "true", "yes")
    oast_ok = os.getenv("YEMENSCAN_INTERACTSH_ENABLED", "false").strip().lower() in ("1", "true", "yes")
    dast_ok = os.getenv("YEMENSCAN_DAST_INPUTS_ENABLED", "false").strip().lower() in ("1", "true", "yes")

    raw_scopes = os.getenv("YEMENSCAN_AUTHORIZED_SCOPES", "").strip()
    scopes = [s.strip().lower() for s in raw_scopes.split(",") if s.strip()] if raw_scopes else []

    raw_vars = os.getenv("YEMENSCAN_TEMPLATE_VARIABLES_JSON", "").strip()
    variables_provided: Dict[str, str] = {}
    if raw_vars:
        try:
            parsed = json.loads(raw_vars)
            if isinstance(parsed, dict):
                variables_provided = {str(k): str(v) for k, v in parsed.items()}
        except Exception:
            variables_provided = {}

    auth_ok = os.getenv("YEMENSCAN_AUTH_CREDENTIALS_CONFIGURED", "false").strip().lower() in ("1", "true", "yes")

    return EnvironmentCapabilities(
        headless_available=headless_ok,
        interactsh_available=oast_ok,
        auth_credentials_provided=auth_ok,
        variables_provided=variables_provided,
        dast_inputs_available=dast_ok,
        authorized_scopes=scopes,
    )


def evaluate_target_and_readiness_detailed(
    db: Session,
    version_id: str,
    target: str,
    template_ids: List[str],
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    """
    Validates target security and evaluates all 5 separated concepts:
    Policy Eligibility, Engine Validation, Target Compatibility, Scope Authorization, Execution Readiness.
    """
    try:
        clean_target = validate_standalone_target("nuclei", target)
    except TargetValidationError as ve:
        raise StandaloneNucleiApiError(ve.status_code, str(ve))

    svc = TemplateSelectionService(session=db)
    caps = resolve_server_environment_capabilities()
    eval_res: TargetReadinessEvaluation = svc.evaluate_target_and_readiness(
        repository_version_id=version_id,
        template_ids=template_ids,
        target=clean_target,
        scan_mode=ScanMode.INDEPENDENT,
        environment_caps=caps,
    )

    total_items = len(eval_res.templates)
    p = max(1, page)
    ps = min(max(1, page_size), MAX_PAGE_SIZE)
    total_pages = max(1, (total_items + ps - 1) // ps)
    offset = (p - 1) * ps
    sliced = eval_res.templates[offset : offset + ps]

    # Fetch engine_validation metadata only for the current page so pagination never truncates
    validation_map: Dict[str, Tuple[Optional[str], Optional[str]]] = {}
    page_tids = [item.template_id for item in sliced]
    if page_tids:
        q_res = svc.query_templates(
            repository_version_id=version_id,
            scan_mode=ScanMode.INDEPENDENT,
            filters=TemplateFilter(template_ids=page_tids),
            pagination=PaginationParams(page=1, page_size=len(page_tids)),
        )
        for rec in q_res.templates:
            validation_map[rec.template_id] = (rec.engine_validation_status, rec.engine_validation_reason)

    serialized_items: List[Dict[str, Any]] = []
    for item in sliced:
        eng_status, eng_reason = validation_map.get(item.template_id, (None, None))
        serialized_items.append({
            "template_id": item.template_id,
            "policy_eligible": item.eligible,
            "engine_validation_status": eng_status or "not_yet_validated",
            "engine_validation_reason": eng_reason,
            "target_compatible": item.target_compatible,
            "in_scope": item.in_scope,
            "execution_ready": item.execution_ready,
            "overall_ready": item.overall_ready,
            "blocking_reasons": list(item.blocking_reasons or []),
            "required_execution": dict(item.required_execution or {}),
        })

    return {
        "repository_version_id": eval_res.repository_version_id,
        "target": eval_res.target,
        "target_type": eval_res.target_type,
        "server_capabilities": {
            "headless_available": caps.headless_available,
            "interactsh_available": caps.interactsh_available,
            "auth_credentials_provided": caps.auth_credentials_provided,
            "dast_inputs_available": caps.dast_inputs_available,
            "authorized_scopes_configured": bool(caps.authorized_scopes),
        },
        "summary": {
            "total_evaluated": eval_res.total_evaluated,
            "ready_count": eval_res.ready_count,
            "compatible_but_not_ready_count": eval_res.compatible_but_not_ready_count,
            "incompatible_target_count": eval_res.incompatible_target_count,
            "ineligible_count": eval_res.ineligible_count,
            "out_of_scope_count": eval_res.out_of_scope_count,
            "readiness_breakdown": dict(eval_res.readiness_breakdown),
        },
        "page": p,
        "page_size": ps,
        "total_pages": total_pages,
        "templates": serialized_items,
    }


# ---------------------------------------------------------------------------
# Paginated Preview Helper (Sections 6 & 9)
# ---------------------------------------------------------------------------

def build_paginated_preview(
    db: Session,
    current_user: User,
    version_id: str,
    template_ids: List[str],
    target: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    """
    Returns full Scan Preview summary (Section 9) with paginated template list and
    optional target compatibility/readiness summary without silently dropping anything.
    """
    if not template_ids:
        raise StandaloneNucleiApiError(400, "لا توجد قوالب مختارة لمعاينتها. يرجى اختيار قالب واحد على الأقل.")

    svc = TemplateSelectionService(session=db)
    v_info = resolve_version_info(db, version_id)
    preview: SelectionPreview = svc.preview_selection(
        repository_version_id=version_id,
        template_ids=template_ids,
        scan_mode=ScanMode.INDEPENDENT,
    )

    p = max(1, page)
    ps = min(max(1, page_size), MAX_PAGE_SIZE)
    total_templates = len(preview.templates)
    total_pages = max(1, (total_templates + ps - 1) // ps)
    offset = (p - 1) * ps
    paged_templates = [serialize_template_record(t) for t in preview.templates[offset : offset + ps]]

    target_evaluation: Optional[Dict[str, Any]] = None
    if target and target.strip():
        target_evaluation = evaluate_target_and_readiness_detailed(
            db=db,
            version_id=version_id,
            target=target,
            template_ids=template_ids,
            page=p,
            page_size=ps,
        )

    return {
        "target": target.strip() if target and target.strip() else None,
        "repository_version_id": preview.repository_version_id,
        "repository_version": preview.repository_version,
        "policy_version": v_info.policy_version,
        "repository_status": v_info.status,
        "is_staging": preview.is_staging,
        "is_usable_for_scan": v_info.is_usable_for_scan,
        "scan_mode": preview.scan_mode,
        "total_selected": preview.total_selected,
        "page": p,
        "page_size": ps,
        "total_pages": total_pages,
        "templates": paged_templates,
        "by_severity": preview.by_severity,
        "by_protocol": preview.by_protocol,
        "execution_requirements_summary": {
            "requires_headless_count": preview.requires_headless_count,
            "requires_interactsh_count": preview.requires_interactsh_count,
            "requires_authentication_count": preview.requires_authentication_count,
            "requires_variables_count": preview.requires_variables_count,
        },
        "incompatible_templates": preview.incompatible_templates,
        "warnings": preview.warnings,
        "target_evaluation": target_evaluation,
    }


# ---------------------------------------------------------------------------
# Independent Nuclei Scan Scheduling, Ownership & Lifecycle Tracking
# ---------------------------------------------------------------------------

def _extract_domain_for_db(clean_target: str) -> str:
    """Safely extracts hostname/IP for DB target storage (supports URL, domain, IPv4, IPv6)."""
    dom = str(clean_target or "").strip().lower()
    if not dom:
        return "standalone-target"
    try:
        ipaddress.ip_address(dom)
        return dom
    except ValueError:
        pass
    from urllib.parse import urlparse
    parsed = urlparse(dom if "://" in dom else f"http://{dom}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    return host or "standalone-target"


def enqueue_independent_nuclei_task(
    scan_id: str,
    clean_target: str,
    repository_version_id: str,
    frozen_template_ids: List[str],
    rate_limit: int,
    concurrency: int,
) -> str:
    """
    Isolated Celery enqueue hook for verified independent Nuclei scans.
    IAM.2.7: Passes ONLY `scan_id` via Celery broker arguments; target, version,
    and frozen template manifest are loaded from PostgreSQL and server-side
    session storage inside the worker.
    """
    del clean_target, repository_version_id, frozen_template_ids, rate_limit, concurrency
    from core.tasks import celery_run_standalone_tool

    task = celery_run_standalone_tool.apply_async(
        args=[scan_id],
        task_id=f"standalone_{scan_id}",
    )
    return str(task.id)


def start_independent_nuclei_scan(
    db: Session,
    current_user: User,
    target: str,
    version_id: str,
    template_ids: List[str],
    rate_limit: int = 150,
    concurrency: int = 25,
    allow_partial_ready: bool = False,
) -> Dict[str, Any]:
    """
    Validates target, repository version (blocking staging), template eligibility,
    target compatibility, execution readiness, freezes selection snapshot, binds owner_id,
    and dispatches asynchronously via Celery.
    """
    # 1. Target security validation
    try:
        clean_target = validate_standalone_target("nuclei", target)
    except TargetValidationError as ve:
        raise StandaloneNucleiApiError(ve.status_code, str(ve))

    # 2. Version & Staging Gate (Section 16)
    v_info = resolve_version_info(db, version_id)
    if v_info.status != "active" or not v_info.is_usable_for_scan:
        raise StandaloneNucleiApiError(
            409,
            f"لا يمكن تشغيل فحص فعلي على إصدار المستودع '{v_info.upstream_version}' لأنه ما زال في حالة '{v_info.status}'. يُسمح فقط بالإصدارات المعتمدة (active).",
            {"repository_version_id": v_info.version_id, "status": v_info.status},
        )

    # 3. Re-validate template selection strictly (no cached/UI trust)
    svc = TemplateSelectionService(session=db)
    val: ValidationResult = svc.validate_selection(
        repository_version_id=v_info.version_id,
        template_ids=template_ids,
        scan_mode=ScanMode.INDEPENDENT,
    )
    if not val.valid or not val.eligible_ids:
        raise StandaloneNucleiApiError(
            400,
            "فشل التحقق من القوالب المختارة: تأكد من اختيار قوالب مؤهلة من نفس الإصدار.",
            {
                "invalid_ids": val.invalid_ids,
                "ineligible_ids": val.ineligible_ids,
                "errors": val.errors,
            },
        )

    # 4. Re-evaluate Target Compatibility & Server Readiness ONCE directly before dispatch
    # (avoids duplicate full-catalog evaluation when > MAX_PAGE_SIZE templates are selected)
    caps = resolve_server_environment_capabilities()
    full_eval: TargetReadinessEvaluation = svc.evaluate_target_and_readiness(
        repository_version_id=v_info.version_id,
        template_ids=val.eligible_ids,
        target=clean_target,
        scan_mode=ScanMode.INDEPENDENT,
        environment_caps=caps,
    )
    ready_ids = [t.template_id for t in full_eval.templates if t.overall_ready]
    summary = {
        "total_evaluated": full_eval.total_evaluated,
        "ready_count": full_eval.ready_count,
        "compatible_but_not_ready_count": full_eval.compatible_but_not_ready_count,
        "incompatible_target_count": full_eval.incompatible_target_count,
        "ineligible_count": full_eval.ineligible_count,
        "out_of_scope_count": full_eval.out_of_scope_count,
        "readiness_breakdown": dict(full_eval.readiness_breakdown),
    }

    if not ready_ids:
        raise StandaloneNucleiApiError(
            422,
            "لا توجد قوالب جاهزة ومتوافقة للتنفيذ على هذا الهدف وفق قدرات البيئة الحالية.",
            {"readiness_summary": summary},
        )

    non_ready_count = summary["total_evaluated"] - len(ready_ids)
    if non_ready_count > 0 and not allow_partial_ready:
        raise StandaloneNucleiApiError(
            422,
            f"يوجد {non_ready_count} قالب غير متوافق أو غير جاهز للتنفيذ. راجع المعاينة أو أكّد تشغيل القوالب الجاهزة فقط.",
            {"readiness_summary": summary},
        )

    # 5. Check Celery broker reachability before persisting/running
    if not is_celery_broker_reachable():
        raise StandaloneNucleiApiError(
            503,
            "تعذر الاتصال بخادم الرسائل (Redis). لا يمكن جدولة الفحص المستقل حالياً.",
        )

    # 6. Create isolated standalone scan session with opaque scan_id, frozen selection & owner_id
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    rand_suffix = uuid.uuid4().hex[:12]
    clean_dom = _extract_domain_for_db(clean_target)
    scan_id = f"standalone_nuclei_{timestamp}_{rand_suffix}"

    session_dir = get_session_dir(scan_id)
    os.makedirs(session_dir, exist_ok=True)

    compatible_count = summary["total_evaluated"] - summary.get("incompatible_target_count", 0)
    template_lifecycle = {
        "selected": len(val.eligible_ids),
        "compatible": max(0, compatible_count),
        "ready": len(ready_ids),
        "dispatched": 0,
        "executed": 0,
        "failed": 0,
        "with_findings": 0,
    }

    from core.nuclei_standalone import verify_and_stage_template_bundle
    from models.template_catalog import NucleiTemplate

    db_rows = []
    for idx in range(0, len(ready_ids), 500):
        chunk = ready_ids[idx : idx + 500]
        db_rows.extend(
            db.query(NucleiTemplate)
            .filter(
                NucleiTemplate.repository_version_id == v_info.version_id,
                NucleiTemplate.template_id.in_(chunk),
            )
            .all()
        )
    template_hashes: Dict[str, Dict[str, Any]] = {
        r.template_id: {
            "relative_path": r.relative_path,
            "content_hash": r.content_hash,
            "protocols": list(r.protocols or []),
        }
        for r in db_rows
    }

    from core.nuclei_shared import BASE_DIR
    bundle_staged = False
    repo_source_dir = ""
    if v_info.repository_path:
        cand_repo = (
            v_info.repository_path
            if os.path.isabs(v_info.repository_path)
            else os.path.join(BASE_DIR, v_info.repository_path)
        )
        if os.path.isdir(cand_repo):
            repo_source_dir = cand_repo
        elif os.path.isdir(v_info.repository_path):
            repo_source_dir = v_info.repository_path
    if repo_source_dir:
        try:
            verify_and_stage_template_bundle(
                repo_source_dir,
                os.path.join(session_dir, "nuclei_bundle"),
                template_hashes,
            )
            bundle_staged = True
        except Exception as bundle_err:
            import shutil
            shutil.rmtree(session_dir, ignore_errors=True)
            raise StandaloneNucleiApiError(
                500,
                f"فشل التحقق الفيزيائي من ملفات القوالب في لقطة المستودع: {bundle_err}",
            )

    # IAM.5.5 / IAM.6.5: Enforce server-approved Nuclei execution ceilings (task queuing remains enabled;
    # worker_queue_concurrency is atomically enforced by try_acquire_worker_execution_slot inside Celery worker).
    from core.platform_settings import apply_nuclei_platform_ceilings
    rate_limit, concurrency = apply_nuclei_platform_ceilings(rate_limit, concurrency, db=db)

    frozen_manifest = {
        "scan_id": scan_id,
        "tool": "nuclei",
        "owner_id": current_user.id,
        "owner_username": current_user.username,
        "target": clean_target,
        "repository_version_id": v_info.version_id,
        "upstream_version": v_info.upstream_version,
        "policy_version": v_info.policy_version,
        "frozen_selected_ids": list(val.eligible_ids),
        "frozen_ready_ids": list(ready_ids),
        "template_hashes": template_hashes,
        "bundle_staged": bundle_staged,
        "rate_limit": rate_limit,
        "concurrency": concurrency,
        "template_lifecycle": template_lifecycle,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    status_payload = {
        "scan_id": scan_id,
        "session_type": "standalone",
        "tool": "nuclei",
        "owner_id": current_user.id,
        "target": clean_target,
        "target_domain": clean_dom,
        "repository_version_id": v_info.version_id,
        "policy_version": v_info.policy_version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "status": "queued",
        "current_stage": "queued_nuclei",
        "current_tool": "nuclei",
        "progress_percentage": 0,
        "tool_statuses": {"nuclei": "queued"},
        "template_lifecycle": template_lifecycle,
        "stats": {"selected_templates": len(val.eligible_ids), "ready_templates": len(ready_ids)},
        "logs": [f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] تم تجميد اختيار {len(ready_ids)} قالب جاهز لبدء الفحص المستقل."],
        "results": None,
        "is_completed": False,
        "has_error": False,
        "error_message": None,
    }

    atomic_write_json(
        os.path.join(session_dir, "nuclei_frozen_selection.json"),
        frozen_manifest,
        indent=2,
        ensure_ascii=False,
        prefix=".frozen.",
        suffix=".tmp",
    )
    atomic_write_json(
        os.path.join(session_dir, "status.json"),
        status_payload,
        indent=2,
        ensure_ascii=False,
        prefix=".status.",
        suffix=".tmp",
    )

    create_target_and_session(
        db,
        clean_dom,
        scan_id,
        owner_id=current_user.id,
        initial_status="queued",
        current_stage="queued_nuclei",
        stats_summary={
            "selected_templates": len(val.eligible_ids),
            "ready_templates": len(ready_ids),
            "_exec_spec": {
                "mode": "standalone",
                "tool": "nuclei",
                "target": clean_target,
                "options": {
                    "profile": "independent_catalog",
                    "targets": list(ready_ids),
                },
                "repository_version_id": v_info.version_id,
            },
        },
    )

    try:
        task_id = enqueue_independent_nuclei_task(
            scan_id=scan_id,
            clean_target=clean_target,
            repository_version_id=v_info.version_id,
            frozen_template_ids=ready_ids,
            rate_limit=rate_limit,
            concurrency=concurrency,
        )
    except Exception as exc:
        err_msg = f"فشل إرسال مهمة Nuclei إلى Celery: {exc}"
        update_status(
            scan_id,
            status="scheduling_failed",
            stage="scheduling_failed",
            is_completed=True,
            has_error=True,
            error=err_msg,
        )
        complete_scan_session(db, scan_id, status="failed")
        raise StandaloneNucleiApiError(503, err_msg)

    return {
        "status": "scheduled",
        "scan_id": scan_id,
        "task_id": task_id,
        "tool": "nuclei",
        "target": clean_target,
        "repository_version_id": v_info.version_id,
        "policy_version": v_info.policy_version,
        "template_lifecycle": template_lifecycle,
        "status_endpoint": f"/api/tools/nuclei/scans/{scan_id}/status",
        "results_endpoint": f"/api/tools/nuclei/scans/{scan_id}/results",
    }


def _resolve_owned_nuclei_session(
    db: Session,
    scan_id: str,
    current_user: User,
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """
    Resolves standalone Nuclei scan status & frozen metadata using PostgreSQL as the
    sole official authority for existence and ownership (IAM.2.1 & IAM.2.5).
    """
    from fastapi import HTTPException

    try:
        db_sess = resolve_owned_scan_session(db, scan_id, current_user)
    except HTTPException as exc:
        if exc.status_code == 400:
            raise StandaloneNucleiApiError(400, str(exc.detail)) from exc
        if exc.status_code == 404:
            raise StandaloneNucleiApiError(404, f"جلسة فحص Nuclei المستقل '{scan_id}' غير موجودة.") from exc
        raise

    status = get_status(scan_id)
    if status and status.get("tool") not in (None, "nuclei"):
        raise StandaloneNucleiApiError(404, f"الجلسة '{scan_id}' لا تخص أداة Nuclei.")

    frozen_path = os.path.join(get_session_dir(scan_id), "nuclei_frozen_selection.json")
    frozen: Optional[Dict[str, Any]] = None
    if os.path.exists(frozen_path):
        try:
            with open(frozen_path, "r", encoding="utf-8") as fh:
                frozen = json.load(fh)
        except Exception:
            frozen = None

    resolved_status = status or {
        "scan_id": scan_id,
        "tool": "nuclei",
        "target": db_sess.target.domain_name if db_sess.target else None,
        "status": db_sess.status,
        "current_stage": db_sess.current_stage or db_sess.status,
        "progress_percentage": db_sess.progress,
        "is_completed": db_sess.status in ("completed", "failed", "stopped", "partial"),
        "has_error": db_sess.status in ("failed", "partial"),
        "error_message": None,
        "logs": [],
    }
    return resolved_status, frozen


def list_user_nuclei_scans(db: Session, current_user: User) -> Dict[str, Any]:
    """Lists standalone Nuclei scans owned by current_user strictly from PostgreSQL (IAM.2.1)."""
    q = (
        db.query(ScanSessions)
        .filter(
            ScanSessions.scan_id.like("standalone_nuclei_%"),
            ScanSessions.owner_id == current_user.id,
        )
    )
    db_rows = q.order_by(ScanSessions.started_at.desc()).limit(100).all()

    items: List[Dict[str, Any]] = []
    for row in db_rows:
        st = get_status(row.scan_id) or {}
        items.append({
            "scan_id": row.scan_id,
            "target": st.get("target") or (row.target.domain_name if row.target else None),
            "status": st.get("status") or row.status,
            "progress_percentage": st.get("progress_percentage", row.progress),
            "repository_version_id": st.get("repository_version_id"),
            "template_lifecycle": st.get("template_lifecycle"),
            "created_at": st.get("created_at") or (row.started_at.isoformat() if row.started_at else None),
            "is_completed": st.get("is_completed", row.status in ("completed", "failed", "stopped", "partial")),
        })

    return {"scans": items, "total": len(items)}


def get_owned_nuclei_scan_status(db: Session, scan_id: str, current_user: User) -> Dict[str, Any]:
    st, frozen = _resolve_owned_nuclei_session(db, scan_id, current_user)
    lifecycle = st.get("template_lifecycle") or (frozen.get("template_lifecycle") if frozen else None)
    return {
        "scan_id": scan_id,
        "tool": "nuclei",
        "status": st.get("status"),
        "target": st.get("target"),
        "current_stage": st.get("current_stage"),
        "progress_percentage": st.get("progress_percentage", 0),
        "repository_version_id": st.get("repository_version_id") or (frozen.get("repository_version_id") if frozen else None),
        "policy_version": st.get("policy_version") or (frozen.get("policy_version") if frozen else None),
        "template_lifecycle": lifecycle,
        "is_completed": st.get("is_completed", False),
        "has_error": st.get("has_error", False),
        "error_message": st.get("error_message"),
        "logs": st.get("logs", []),
    }


def get_owned_nuclei_scan_results(db: Session, scan_id: str, current_user: User) -> Dict[str, Any]:
    st, frozen = _resolve_owned_nuclei_session(db, scan_id, current_user)
    lifecycle = st.get("template_lifecycle") or (frozen.get("template_lifecycle") if frozen else None)
    repo_ver = st.get("repository_version_id") or (frozen.get("repository_version_id") if frozen else None)

    if not st.get("is_completed"):
        return {
            "scan_id": scan_id,
            "tool": "nuclei",
            "status": st.get("status", "running"),
            "repository_version_id": repo_ver,
            "template_lifecycle": lifecycle,
            "is_completed": False,
            "findings": [],
            "message": "عملية الفحص ما زالت قيد التنفيذ.",
        }

    results = st.get("results")
    if not results:
        results_file = os.path.join(get_session_dir(scan_id), "results.json")
        if os.path.exists(results_file):
            try:
                with open(results_file, "r", encoding="utf-8") as rf:
                    results = json.load(rf)
            except Exception:
                results = None

    if not results:
        if st.get("has_error") or st.get("status") == "failed":
            raise StandaloneNucleiApiError(
                500,
                st.get("error_message") or "فشل تشغيل أداة Nuclei.",
                {"template_lifecycle": lifecycle, "repository_version_id": repo_ver},
            )
        recovered_findings: List[Dict[str, Any]] = []
        raw_jsonl_path = os.path.join(get_session_dir(scan_id), "nuclei_raw.jsonl")
        if os.path.isfile(raw_jsonl_path) and os.path.getsize(raw_jsonl_path) > 0:
            try:
                from core.nuclei_shared import parse_nuclei_json_output
                recovered_findings, _ = parse_nuclei_json_output(raw_jsonl_path)
            except Exception:
                recovered_findings = []
        results = {
            "tool": "nuclei",
            "status": st.get("status", "completed"),
            "target": st.get("target") or (frozen.get("target") if frozen else None),
            "upstream_version": frozen.get("upstream_version") if frozen else None,
            "policy_version": frozen.get("policy_version") if frozen else None,
            "total_findings": len(recovered_findings),
            "findings": recovered_findings,
        }

    eff_status = str(results.get("status") or st.get("status") or "completed").lower()
    if eff_status == "failed" and not (results.get("findings") or []):
        raise StandaloneNucleiApiError(
            500,
            results.get("error_message") or st.get("error_message") or "فشل تشغيل أداة Nuclei.",
            {"template_lifecycle": lifecycle, "repository_version_id": repo_ver},
        )

    enriched = dict(results)
    enriched.setdefault("scan_id", scan_id)
    enriched.setdefault("tool", "nuclei")
    enriched.setdefault("status", eff_status)
    enriched.setdefault("repository_version_id", repo_ver)
    enriched.setdefault("template_lifecycle", lifecycle)
    enriched.setdefault("is_completed", True)
    if st.get("error_message") and not enriched.get("error_message"):
        enriched["error_message"] = st.get("error_message")

    # Overlay authoritative PostgreSQL NVD/EPSS/CISA KEV/OWASP enrichment onto returned findings when available
    raw_findings = enriched.get("findings")
    if isinstance(raw_findings, list) and raw_findings:
        try:
            from models import VulnerabilityFindings
            db_findings = (
                db.query(VulnerabilityFindings)
                .filter(VulnerabilityFindings.scan_id == scan_id)
                .all()
            )
            cat_by_key: Dict[Tuple[str, str], Any] = {}
            cat_by_cve: Dict[str, Any] = {}
            for row in db_findings:
                cat = getattr(row, "catalog_entry", None)
                if not cat:
                    continue
                r_raw = row.raw_output if isinstance(row.raw_output, dict) else {}
                tid = str(r_raw.get("template_id") or r_raw.get("id") or "").strip()
                url_k = str(row.affected_url or "").strip().rstrip("/")
                if tid:
                    cat_by_key[(tid, url_k)] = cat
                if getattr(cat, "cve_id", None):
                    cat_by_cve[str(cat.cve_id).strip().upper()] = cat

            if cat_by_key or cat_by_cve:
                merged_findings: List[Dict[str, Any]] = []
                for item in raw_findings:
                    if not isinstance(item, dict):
                        merged_findings.append(item)
                        continue
                    f_copy = dict(item)
                    tid = str(f_copy.get("template_id") or f_copy.get("id") or "").strip()
                    url_k = str(f_copy.get("affected_url") or f_copy.get("url") or f_copy.get("matched_at") or "").strip().rstrip("/")
                    cve_k = str(f_copy.get("cve_id") or "").strip().upper()
                    cat = cat_by_key.get((tid, url_k)) or (cat_by_cve.get(cve_k) if cve_k else None)
                    if cat is not None:
                        enr_st = str(getattr(cat, "enrichment_status", "") or "").upper()
                        f_copy["enrichment_status"] = enr_st or f_copy.get("enrichment_status")
                        if getattr(cat, "owasp_category", None):
                            f_copy["owasp_category"] = cat.owasp_category
                        if enr_st in ("VERIFIED", "STALE", "REJECTED"):
                            if getattr(cat, "cvss_score", None) is not None:
                                f_copy["cvss_score"] = cat.cvss_score
                                f_copy["cvss_vector"] = getattr(cat, "cvss_vector", None)
                                f_copy["cvss_version"] = getattr(cat, "cvss_version", None)
                                f_copy["cvss_source"] = getattr(cat, "cvss_source", None)
                                f_copy["cvss_status"] = getattr(cat, "cvss_status", None) or enr_st
                                f_copy["cvss_is_stale"] = (enr_st == "STALE")
                            if getattr(cat, "epss_score", None) is not None:
                                f_copy["epss_score"] = cat.epss_score
                                f_copy["epss_percentile"] = getattr(cat, "epss_percentile", None)
                            if getattr(cat, "is_cisa_kev", None) is not None:
                                f_copy["is_cisa_kev"] = cat.is_cisa_kev
                                f_copy["kev_status"] = getattr(cat, "kev_status", None)
                    merged_findings.append(f_copy)
                enriched["findings"] = merged_findings
        except Exception as overlay_err:
            logger.debug("Skipped live DB enrichment overlay for %s: %s", scan_id, overlay_err)

    return enriched


def stop_owned_nuclei_scan(db: Session, scan_id: str, current_user: User) -> Dict[str, Any]:
    _resolve_owned_nuclei_session(db, scan_id, current_user)
    mark_scan_cancelled(scan_id)
    # Revoke pending Celery task cleanly without abruptly SIGKILLing active cleanup
    try:
        from core.celery_app import celery_app
        celery_app.control.revoke(f"standalone_{scan_id}", terminate=False)
    except Exception:
        pass
    update_status(
        scan_id,
        status="stopped",
        stage="stopped",
        tool="nuclei",
        is_completed=True,
        log_message="🛑 تم إيقاف فحص Nuclei المستقل بواسطة المستخدم.",
    )
    try:
        complete_scan_session(db, scan_id, status="stopped")
    except Exception:
        pass
    return {"status": "stopped", "scan_id": scan_id, "message": f"تم إيقاف الفحص '{scan_id}' بنجاح."}
